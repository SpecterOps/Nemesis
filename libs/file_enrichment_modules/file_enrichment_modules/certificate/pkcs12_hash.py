"""Inspect a PKCS#12 (PFX) file without a password: is it protected, and what is its hashcat hash?

The hash is a port of hashcat's tools/pkcs12_to_hashcat.py
(https://github.com/hashcat/hashcat/blob/master/tools/pkcs12_to_hashcat.py, MIT license, Copyright (c) hashcat
contributors): `$pkcs12$<mac>$<iterations>$<salt len>$<salt hex>$<data len>$<data hex>$<mac hex>`, where the data is
the authSafe content the MAC is computed over. It uses the bounded BER reader from kdf_limits instead of asn1crypto,
does no key derivation, and only returns hashes that hashcat's modules 24430/24440 accept.
"""

from dataclasses import dataclass

from file_enrichment_modules.certificate.kdf_limits import (
    _TAG_OCTET_STRING,
    _TAG_OID,
    _TAG_SEQUENCE,
    Asn1Error,
    _child,
    _decode_oid,
    _integer,
    _Reader,
    _walk,
)

_OID_DATA = "1.2.840.113549.1.7.1"
_OID_ENVELOPED_DATA = "1.2.840.113549.1.7.3"
_OID_ENCRYPTED_DATA = "1.2.840.113549.1.7.6"
_OID_SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2"
_ENCRYPTED_CONTENT_OIDS = {_OID_ENVELOPED_DATA, _OID_ENCRYPTED_DATA, _OID_SHROUDED_KEY_BAG}

# MAC digest OID -> (hash field value, hashcat mode, digest length)
_MAC_ALGORITHMS = {
    "1.3.14.3.2.26": ("1", 24430, 20),  # PKCS#12 (.pfx, .p12) (SHA1 + HMAC-SHA1)
    "2.16.840.1.101.3.4.2.1": ("256", 24440, 32),  # PKCS#12 (.pfx, .p12) (SHA256 + HMAC-SHA256)
}
_MAC_NAMES = {
    "1.2.840.113549.2.5": "MD5",
    "2.16.840.1.101.3.4.2.2": "SHA384",
    "2.16.840.1.101.3.4.2.3": "SHA512",
    "2.16.840.1.101.3.4.2.4": "SHA224",
    "1.2.840.113549.1.5.14": "PBMAC1",
}

# Input limits of hashcat's PKCS#12 modules
_HASHCAT_MAX_ITERATIONS = 99_999_999  # 8 digits
_HASHCAT_SALT_LEN = (8, 40)
_HASHCAT_DATA_LEN = (32, 65536)


@dataclass
class Pkcs12Info:
    has_mac: bool = False
    has_encrypted_content: bool = False
    hash: str | None = None
    hashcat_mode: int | None = None
    hash_error: str | None = None

    @property
    def is_protected(self) -> bool:
        """Whether a password is needed: the file has a password MAC or encrypted content/key bags."""
        return self.has_mac or self.has_encrypted_content


def _oid_of(node) -> str | None:
    first = _child(node, 0) if node is not None else None
    if first is None or not first.is_universal(_TAG_OID):
        return None
    return _decode_oid(first.value)


def inspect_pkcs12(data: bytes) -> Pkcs12Info:
    """Parse a PFX's outer structure. Raises Asn1Error when it is not a PKCS#12 PFX."""
    root, _ = _Reader()._parse_tlv(data, 0, 0)
    if root is None or not root.is_universal(_TAG_SEQUENCE) or len(root.children) < 2:
        raise Asn1Error("not a PKCS#12 PFX structure")

    info = Pkcs12Info()
    info.has_encrypted_content = any(
        node.is_universal(_TAG_SEQUENCE) and _oid_of(node) in _ENCRYPTED_CONTENT_OIDS for node in _walk(root)
    )

    # PFX ::= SEQUENCE { version, authSafe ContentInfo, macData MacData OPTIONAL }
    auth_safe = root.children[1]
    auth_safe_type = _oid_of(auth_safe)
    if auth_safe_type is None:
        raise Asn1Error("bad authSafe ContentInfo")
    mac_data = _child(root, 2)
    info.has_mac = mac_data is not None
    if mac_data is None:
        info.hash_error = "no MAC data in PKCS#12 file"
        return info
    if auth_safe_type != _OID_DATA:
        info.hash_error = "only password-protected PKCS#12 files are supported"
        return info

    # ContentInfo ::= SEQUENCE { contentType, content [0] EXPLICIT OCTET STRING }
    explicit = _child(auth_safe, 1)
    content = _child(explicit, 0) if explicit is not None and explicit.cls == 2 and explicit.tag == 0 else None
    if content is None or not content.is_universal(_TAG_OCTET_STRING):
        raise Asn1Error("bad authSafe content")
    content_data = content.value

    # MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING, iterations INTEGER DEFAULT 1 }
    # DigestInfo ::= SEQUENCE { digestAlgorithm AlgorithmIdentifier, digest OCTET STRING }
    digest_info = _child(mac_data, 0)
    salt_node = _child(mac_data, 1)
    iterations_node = _child(mac_data, 2)
    digest_node = _child(digest_info, 1) if digest_info is not None else None
    mac_oid = _oid_of(_child(digest_info, 0)) if digest_info is not None else None
    if mac_oid is None or digest_node is None or salt_node is None:
        raise Asn1Error("bad MacData")
    if not (digest_node.is_universal(_TAG_OCTET_STRING) and salt_node.is_universal(_TAG_OCTET_STRING)):
        raise Asn1Error("bad MacData")
    iterations = _integer(iterations_node) if iterations_node is not None else 1
    salt = salt_node.value
    digest = digest_node.value

    if mac_oid not in _MAC_ALGORITHMS:
        info.hash_error = f"unsupported MAC algorithm {_MAC_NAMES.get(mac_oid, mac_oid)} (hashcat supports SHA1/SHA256)"
        return info
    mac_field, mode, digest_len = _MAC_ALGORITHMS[mac_oid]

    if len(digest) != digest_len:
        info.hash_error = f"MAC digest is {len(digest)} bytes, expected {digest_len}"
    elif not 1 <= iterations <= _HASHCAT_MAX_ITERATIONS:
        info.hash_error = f"MAC iteration count {iterations} is outside hashcat's range"
    elif not _HASHCAT_SALT_LEN[0] <= len(salt) <= _HASHCAT_SALT_LEN[1]:
        info.hash_error = (
            f"MAC salt is {len(salt)} bytes; hashcat accepts {_HASHCAT_SALT_LEN[0]}-{_HASHCAT_SALT_LEN[1]}"
        )
    elif not _HASHCAT_DATA_LEN[0] <= len(content_data) <= _HASHCAT_DATA_LEN[1]:
        info.hash_error = f"authSafe is {len(content_data)} bytes; hashcat accepts up to {_HASHCAT_DATA_LEN[1]}"
    else:
        info.hash = (
            f"$pkcs12${mac_field}${iterations}${len(salt)}${salt.hex()}"
            f"${len(content_data)}${content_data.hex()}${digest.hex()}"
        )
        info.hashcat_mode = mode
    return info
