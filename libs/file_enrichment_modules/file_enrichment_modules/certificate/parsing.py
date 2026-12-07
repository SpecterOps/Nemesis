"""Parsing of untrusted certificates, keys and PKCS#12 files, with password attempts.

Everything here runs in a resource-limited worker process (see CertificateAnalyzer._analyze_certificate), so this
module must stay importable without the storage/database stack.
"""

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from common.log_safety import mask
from common.logger import get_logger
from common.settings import cached_settings
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from file_enrichment_modules.certificate.kdf_limits import Asn1Error, check_kdf_limits
from file_enrichment_modules.certificate.pkcs12_hash import inspect_pkcs12
from file_enrichment_modules.settings import CertificateSettings

logger = get_logger(__name__)

# Certificates, keys and PFX files are a few KB; anything much larger is not worth reading into memory.
_settings = cached_settings(CertificateSettings)
CERTIFICATE_MAX_FILE_SIZE = _settings.certificate_max_file_size
# Password attempts are skipped when a file asks for more KDF work than this. Typical values:
# OpenSSL 2048, Windows 2000-10000, cryptography's PKCS12 builder 20000-ish, OWASP PBKDF2-SHA256 600000.
CERTIFICATE_MAX_KDF_ITERATIONS = _settings.certificate_max_kdf_iterations
# scrypt N*r*p (OpenSSL's PKCS#8 default is N=16384, r=8, p=1 -> 131072)
CERTIFICATE_MAX_SCRYPT_WORK = _settings.certificate_max_scrypt_work

# Common passwords to try for encrypted certificates/keys
COMMON_PASSWORDS = (
    "",
    "12345",
    "123456",
    "12345678",
    "123456789",
    "password",
    "password123",
    "qwerty123",
    "qwerty1",
    "secret",
    "123123",
)


# Extensions that only ever hold certificates, so failing to find one is worth reporting
CERTIFICATE_ONLY_EXTENSIONS = frozenset({".cer", ".crt", ".der", ".p7b", ".p7c"})

_PEM_CERTIFICATE_MARKERS = (b"-----BEGIN CERTIFICATE-----", b"-----BEGIN X509 CERTIFICATE-----")
_PEM_PKCS7_MARKERS = (b"-----BEGIN PKCS7-----", b"-----BEGIN CERTIFICATE CHAIN-----")


def load_certificates(data: bytes) -> tuple[list[x509.Certificate], str | None]:
    """Load every certificate in PEM (bundles included), DER or PKCS#7 data.

    Returns the certificates (duplicates removed, file order kept) and an error message when none were found.
    """
    certificates: list[x509.Certificate] = []
    errors: list[str] = []

    def attempt(label: str, loader) -> None:
        try:
            loaded = loader(data)
        except Exception as e:
            errors.append(f"{label}: {e}")
            return
        certificates.extend(loaded if isinstance(loaded, list) else [loaded])

    if any(marker in data for marker in _PEM_CERTIFICATE_MARKERS):
        attempt("PEM certificate parsing error", x509.load_pem_x509_certificates)
    if any(marker in data for marker in _PEM_PKCS7_MARKERS):
        attempt("PEM PKCS#7 parsing error", pkcs7.load_pem_pkcs7_certificates)
    if not certificates and data[:1] == b"\x30":  # DER SEQUENCE: a bare certificate or a PKCS#7 ContentInfo
        attempt("DER certificate parsing error", x509.load_der_x509_certificate)
        if not certificates:
            attempt("DER PKCS#7 parsing error", pkcs7.load_der_pkcs7_certificates)

    unique: list[x509.Certificate] = []
    for cert in certificates:
        if cert not in unique:
            unique.append(cert)

    if unique:
        return unique, None
    return [], "; ".join(errors) if errors else "No certificate found (not PEM, DER or PKCS#7)"


_PEM_ENCRYPTED_KEY_MARKERS = (b"-----BEGIN ENCRYPTED PRIVATE KEY-----", b"Proc-Type: 4,ENCRYPTED")
_PEM_PRIVATE_KEY_MARKER = b"PRIVATE KEY-----"


def _new_encryption_info(is_encrypted: bool | None) -> dict:
    return {
        "is_encrypted": is_encrypted,
        "password_found": None,
        "decryption_successful": False,
        "unsupported_algorithm": False,
        "kdf_limit_exceeded": False,
        "error_details": None,
    }


def _try_passwords[T](load: Callable[[bytes | None], T], info: dict, passwords) -> T | None:
    """Call load(password) for each candidate (None = no password) until one works.

    Records the working password in `info` and returns what `load` returned, or None when nothing worked.
    """
    for password in passwords:
        try:
            loaded = load(None if password is None else password.encode("utf-8"))
        except UnsupportedAlgorithm as e:
            info["unsupported_algorithm"] = True
            if not info["error_details"]:
                info["error_details"] = f"Unsupported encryption algorithm: {str(e)}"
            logger.debug("Unsupported algorithm", password=mask(password), error=mask(e))
            continue
        except (ValueError, TypeError) as e:
            logger.debug("Password attempt failed", password=mask(password), error=mask(e))
            continue
        except Exception as e:
            logger.debug("Unexpected exception with password", error_type=type(e).__name__, error=mask(e))
            continue
        info["decryption_successful"] = True
        info["password_found"] = password
        info["error_details"] = None
        return loaded
    return None


def _skip_for_kdf_limits(result: dict, info: dict, reason: str | None) -> None:
    logger.warning("Skipping certificate decryption", reason=reason)
    info["kdf_limit_exceeded"] = True
    info["error_details"] = reason
    result["errors"].append(f"Skipped decryption: {reason}")


def _parse_pkcs12(data: bytes, result: dict) -> dict:
    try:
        structure = inspect_pkcs12(data)
    except (Asn1Error, RecursionError) as e:
        structure = None
        result["errors"].append(f"PKCS#12 structure error: {e}")

    # Encrypted means a password MAC or encrypted content/key bags, not merely a failed load
    info = _new_encryption_info(structure.is_protected if structure else None)
    result["encryption_info"] = info

    pkcs12_hash = None
    if structure and structure.is_protected:
        pkcs12_hash = {"hash": structure.hash, "hashcat_mode": structure.hashcat_mode, "error": structure.hash_error}

    # The KDF parameters come from the file: refuse to derive keys when they ask for too much work
    kdf_check = check_kdf_limits(data, True, CERTIFICATE_MAX_KDF_ITERATIONS, CERTIFICATE_MAX_SCRYPT_WORK)
    if not kdf_check.allowed:
        _skip_for_kdf_limits(result, info, kdf_check.reason)
        result["pkcs12_hash"] = pkcs12_hash
        return result

    loaded = _try_passwords(lambda pw: pkcs12.load_key_and_certificates(data, pw), info, (None, *COMMON_PASSWORDS))
    if loaded is None:
        if not info["unsupported_algorithm"]:
            info["error_details"] = info["error_details"] or "none of the common passwords worked"
        result["pkcs12_hash"] = pkcs12_hash
        return result

    if not info["password_found"]:
        # Opened without a password: a MAC keyed with the empty password protects nothing, but content
        # encrypted with the empty password is still encrypted (with password "")
        if structure and structure.has_encrypted_content:
            info["is_encrypted"] = True
            info["password_found"] = ""
        else:
            info["is_encrypted"] = False
            info["password_found"] = None

    private_key, certificate, additional_certificates = loaded
    certificates = [c for c in [certificate, *(additional_certificates or [])] if c is not None]
    _add_certificates_and_key(result, certificates, private_key)
    return result


def _parse_pem_or_der(data: bytes, file_extension: str, result: dict) -> dict:
    certificates, cert_error = load_certificates(data)
    if cert_error and file_extension in CERTIFICATE_ONLY_EXTENSIONS:
        result["errors"].append(cert_error)

    # Encrypted means an encrypted PEM private key (PKCS#8 ENCRYPTED PRIVATE KEY or legacy Proc-Type), not
    # merely a file that does not load as a key
    is_encrypted = any(marker in data for marker in _PEM_ENCRYPTED_KEY_MARKERS)
    info = _new_encryption_info(is_encrypted)
    result["encryption_info"] = info

    private_key = None
    if _PEM_PRIVATE_KEY_MARKER in data:
        load = lambda pw: serialization.load_pem_private_key(data, pw)  # noqa: E731
        if not is_encrypted:
            private_key = _try_passwords(load, info, (None,))
        else:
            kdf_check = check_kdf_limits(data, False, CERTIFICATE_MAX_KDF_ITERATIONS, CERTIFICATE_MAX_SCRYPT_WORK)
            if not kdf_check.allowed:
                _skip_for_kdf_limits(result, info, kdf_check.reason)
            else:
                private_key = _try_passwords(load, info, COMMON_PASSWORDS)
                if private_key is None and not info["unsupported_algorithm"]:
                    info["error_details"] = "none of the common passwords worked"

    _add_certificates_and_key(result, certificates, private_key)

    try:
        result["public_keys"].append(extract_public_key_info(serialization.load_pem_public_key(data)))
    except Exception:
        logger.debug("Not a PEM public key", exc_info=True)
    return result


def _public_key_der(key) -> bytes | None:
    try:
        return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    except Exception:
        return None


def _add_certificates_and_key(result: dict, certificates: list, private_key) -> None:
    """Add certificate and key details, marking the certificates the private key belongs to."""
    key_public = _public_key_der(private_key.public_key()) if private_key is not None else None
    for cert in certificates:
        cert_info = extract_certificate_info(cert)
        cert_info["has_private_key"] = key_public is not None and _public_key_der(cert.public_key()) == key_public
        result["certificates"].append(cert_info)
    if private_key is not None:
        result["private_keys"].append(extract_private_key_info(private_key))


def parse_certificate_data(data: bytes, file_extension: str) -> dict:
    """Parse certificate data and extract metadata."""
    result = {
        "certificates": [],
        "private_keys": [],
        "public_keys": [],
        "errors": [],
        "encryption_info": {},
        "pkcs12_hash": None,
    }

    try:
        if file_extension in {".pfx", ".p12"}:
            return _parse_pkcs12(data, result)
        return _parse_pem_or_der(data, file_extension, result)
    except Exception as e:
        result["errors"].append(f"General parsing error: {str(e)}")
        return result


def extract_certificate_info(cert: x509.Certificate) -> dict:
    """Extract detailed information from a certificate."""
    now = datetime.now(UTC)

    info = {
        # Version.value is the 0-based DER integer (v3 is 2); report the X.509 version number from the name
        "version": int(cert.version.name.lstrip("v")),
        "serial_number": str(cert.serial_number),
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_valid_before": cert.not_valid_before_utc.isoformat(),
        "not_valid_after": cert.not_valid_after_utc.isoformat(),
        "is_valid": cert.not_valid_before_utc <= now <= cert.not_valid_after_utc,
        "signature_algorithm": cert.signature_algorithm_oid._name,
        "public_key_info": extract_public_key_info(cert.public_key()),
        "key_usage": [],
        "extended_key_usage": [],
        "extensions": [],
    }

    try:
        key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        for name in (
            "digital_signature",
            "content_commitment",
            "key_encipherment",
            "data_encipherment",
            "key_agreement",
            "key_cert_sign",
            "crl_sign",
        ):
            if getattr(key_usage, name):
                info["key_usage"].append(name)
        if key_usage.key_agreement:
            info["key_usage"] += [n for n in ("encipher_only", "decipher_only") if getattr(key_usage, n)]
    except Exception:
        logger.debug("Certificate key usage unreadable", exc_info=True)
    try:
        for eku in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            info["extended_key_usage"].append(eku._name if eku._name != "Unknown OID" else eku.dotted_string)
    except Exception:
        logger.debug("Certificate extended key usage unreadable", exc_info=True)

    # Extract extensions
    for ext in cert.extensions:
        ext_info = {"name": ext.oid._name, "critical": ext.critical, "value": str(ext.value)}

        # Special handling for Extended Key Usage
        if isinstance(ext.value, x509.ExtendedKeyUsage):
            eku_list = []
            for eku in ext.value:
                eku_list.append({"oid": eku.dotted_string, "name": eku._name})
            ext_info["extended_key_usages"] = eku_list

        # Special handling for Subject Alternative Names
        if isinstance(ext.value, x509.SubjectAlternativeName):
            san_list = []
            for san in ext.value:
                san_entry = {"type": type(san).__name__}

                if isinstance(san, x509.DNSName):
                    san_entry["value"] = san.value
                elif isinstance(san, x509.RFC822Name):
                    san_entry["value"] = san.value
                elif isinstance(san, x509.UniformResourceIdentifier):
                    san_entry["value"] = san.value
                elif isinstance(san, x509.IPAddress):
                    san_entry["value"] = str(san.value)
                elif isinstance(san, x509.DirectoryName):
                    san_entry["value"] = san.value.rfc4514_string()
                elif isinstance(san, x509.RegisteredID):
                    san_entry["value"] = san.value.dotted_string
                elif isinstance(san, x509.OtherName):
                    san_entry["type_id"] = san.type_id.dotted_string
                    # Handle UPN (User Principal Name) - OID 1.3.6.1.4.1.311.20.2.3
                    if san.type_id.dotted_string == "1.3.6.1.4.1.311.20.2.3":
                        san_entry["type"] = "UPN"
                        try:
                            # UPN is encoded as UTF8String in ASN.1 DER format
                            # The value includes the tag (0x0c for UTF8String) and length
                            # Skip the first 2 bytes (tag + length) to get the actual string
                            value_bytes = san.value
                            if len(value_bytes) >= 2 and value_bytes[0] == 0x0C:
                                # 0x0c is UTF8String tag, next byte is length
                                upn_value = value_bytes[2:].decode("utf-8")
                                san_entry["value"] = upn_value
                            else:
                                # Fallback: try to decode the whole thing
                                san_entry["value"] = value_bytes.decode("utf-8")
                        except Exception:
                            san_entry["value"] = san.value.hex()
                    else:
                        san_entry["value"] = san.value.hex()
                else:
                    san_entry["value"] = str(san)

                san_list.append(san_entry)

            ext_info["subject_alternative_names"] = san_list

        info["extensions"].append(ext_info)

    return info


def extract_private_key_info(private_key) -> dict:
    """Extract information from a private key."""
    key_type = type(private_key).__name__

    info = {"key_type": key_type, "key_size": getattr(private_key, "key_size", None)}

    # Add algorithm-specific information
    if hasattr(private_key, "curve"):
        info["curve"] = private_key.curve.name
    elif hasattr(private_key, "key_size"):
        info["key_size_bits"] = private_key.key_size

    return info


def extract_public_key_info(public_key) -> dict:
    """Extract information from a public key."""
    key_type = type(public_key).__name__

    info = {"key_type": key_type, "key_size": getattr(public_key, "key_size", None)}

    # Add algorithm-specific information
    if hasattr(public_key, "curve"):
        info["curve"] = public_key.curve.name
    elif hasattr(public_key, "key_size"):
        info["key_size_bits"] = public_key.key_size

    return info


def analyze_certificate_file(file_path: str, file_extension: str | None = None) -> dict | None:
    """
    Analyze a certificate file and return parsed data.

    Args:
        file_path: Path to the certificate file
        file_extension: Optional extension override (e.g., ".pfx"). If not provided,
                       extracted from file_path. Use this when the file_path is a
                       temp file that doesn't preserve the original extension.

    Returns:
        Dictionary containing parsed certificate data, or None if the file is too large
    """
    with open(file_path, "rb") as f:
        data = f.read(CERTIFICATE_MAX_FILE_SIZE + 1)
    if len(data) > CERTIFICATE_MAX_FILE_SIZE:
        logger.warning(
            "Skipping certificate analysis of oversized file",
            file_path=file_path,
            max_size=CERTIFICATE_MAX_FILE_SIZE,
        )
        return None

    if file_extension is None:
        file_extension = Path(file_path).suffix.lower()

    return parse_certificate_data(data, file_extension)
