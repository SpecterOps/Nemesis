"""Pre-checks the key-derivation cost of PKCS#12 files and encrypted PEM keys before decrypting them.

The PBKDF2 / PKCS#12-KDF iteration counts (and scrypt parameters) are read from the file, so a
crafted file can make every password attempt run for hours. `cryptography` does not expose these
parameters, so this module walks the ASN.1 itself (a minimal BER reader, no schema) and reports
the highest cost found:

- the PKCS#12 MacData iteration count
- every PBE AlgorithmIdentifier it can see: PKCS#12 PBE and PBES1 (salt, iterations), PBKDF2
  (inside PBES2 or PBMAC1) and scrypt. These sit outside the encrypted data (encrypted content
  info, shrouded key bags, ENCRYPTED PRIVATE KEY), so they are visible without a password.

Key bags nested inside an *encrypted* SafeContents are not visible until it is decrypted.
"""

import base64
import binascii
from dataclasses import dataclass, field

# PKCS#12 PBE: pbeWithSHAAnd128BitRC4 ... pbewithSHAAnd40BitRC2-CBC (1.2.840.113549.1.12.1.1-6)
_PKCS12_PBE_OIDS = {f"1.2.840.113549.1.12.1.{i}" for i in range(1, 7)}
# PBES1 (PKCS#5 v1.5): pbeWithMD2AndDES-CBC ... pbeWithSHA1AndRC2-CBC
_PBES1_OIDS = {f"1.2.840.113549.1.5.{i}" for i in (1, 3, 4, 6, 10, 11)}
_PBKDF2_OID = "1.2.840.113549.1.5.12"
_SCRYPT_OID = "1.3.6.1.4.1.11591.4.11"

_TAG_INTEGER = 0x02
_TAG_OCTET_STRING = 0x04
_TAG_OID = 0x06
_TAG_SEQUENCE = 0x10

_MAX_DEPTH = 64
_MAX_NODES = 100_000

_PEM_BEGIN = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
_PEM_END = b"-----END ENCRYPTED PRIVATE KEY-----"


class Asn1Error(ValueError):
    """The data could not be parsed as BER/DER."""


@dataclass
class _Node:
    cls: int  # 0 universal, 1 application, 2 context, 3 private
    constructed: bool
    tag: int
    value: bytes = b""  # primitive content
    children: list["_Node"] = field(default_factory=list)

    def is_universal(self, tag: int) -> bool:
        return self.cls == 0 and self.tag == tag


@dataclass
class KdfCost:
    """Highest key-derivation cost found in a file."""

    max_iterations: int = 0  # PBKDF2 / PKCS#12 KDF / PBES1 iteration counts and the MAC iteration count
    max_scrypt_work: int = 0  # scrypt N * r * p
    found: list[str] = field(default_factory=list)  # human-readable description of each KDF seen


@dataclass
class KdfCheck:
    """Whether it is safe to attempt password-based decryption."""

    allowed: bool
    reason: str | None = None
    cost: KdfCost | None = None


class _Reader:
    def __init__(self) -> None:
        self.nodes = 0

    def parse_all(self, data: bytes, depth: int = 0) -> list[_Node]:
        """Parse a buffer that must consist entirely of complete TLVs."""
        nodes = []
        pos = 0
        while pos < len(data):
            node, pos = self._parse_tlv(data, pos, depth)
            if node is None:
                raise Asn1Error("unexpected end-of-contents")
            nodes.append(node)
        return nodes

    def _parse_tlv(self, data: bytes, pos: int, depth: int) -> tuple[_Node | None, int]:
        """Parse one TLV at pos. Returns (None, next) for an end-of-contents marker."""
        if depth > _MAX_DEPTH:
            raise Asn1Error("nesting too deep")
        self.nodes += 1
        if self.nodes > _MAX_NODES:
            raise Asn1Error("too many ASN.1 elements")

        end = len(data)
        if pos >= end:
            raise Asn1Error("truncated tag")
        first = data[pos]
        pos += 1
        cls = first >> 6
        constructed = bool(first & 0x20)
        tag = first & 0x1F
        if tag == 0x1F:  # high tag number form
            tag = 0
            for _ in range(5):
                if pos >= end:
                    raise Asn1Error("truncated tag")
                b = data[pos]
                pos += 1
                tag = (tag << 7) | (b & 0x7F)
                if not b & 0x80:
                    break
            else:
                raise Asn1Error("tag number too large")

        if pos >= end:
            raise Asn1Error("truncated length")
        length_byte = data[pos]
        pos += 1

        if first == 0 and length_byte == 0:
            return None, pos  # end-of-contents

        if length_byte == 0x80:  # indefinite length (BER)
            if not constructed:
                raise Asn1Error("indefinite length on primitive")
            node = _Node(cls, True, tag)
            while True:
                child, pos = self._parse_tlv(data, pos, depth + 1)
                if child is None:
                    break
                node.children.append(child)
            self._finish(node, depth)
            return node, pos

        if length_byte & 0x80:
            num = length_byte & 0x7F
            if num > 4 or pos + num > end:
                raise Asn1Error("bad length")
            length = int.from_bytes(data[pos : pos + num], "big")
            pos += num
        else:
            length = length_byte
        if pos + length > end:
            raise Asn1Error("length past end of data")

        content = data[pos : pos + length]
        pos += length
        if constructed:
            node = _Node(cls, True, tag, children=self.parse_all(content, depth + 1))
        else:
            node = _Node(cls, False, tag, value=content)
        self._finish(node, depth)
        return node, pos

    def _finish(self, node: _Node, depth: int) -> None:
        """Parse OCTET STRINGs that encapsulate further ASN.1 (PKCS#12 ContentInfo data, SafeContents)."""
        if node.cls != 0 or node.tag != _TAG_OCTET_STRING:
            return
        if node.constructed:  # BER constructed OCTET STRING: concatenate the segments
            node.value = b"".join(c.value for c in node.children if c.is_universal(_TAG_OCTET_STRING))
            node.children = []
        if node.value[:1] in (b"\x30", b"\x31"):
            try:
                node.children = self.parse_all(node.value, depth + 1)
            except Asn1Error:
                node.children = []  # opaque data (e.g. ciphertext) that happens to look like a SEQUENCE


def _decode_oid(value: bytes) -> str:
    if not value or value[-1] & 0x80:
        raise Asn1Error("bad OID")
    arcs = []
    n = 0
    for b in value:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(n)
            n = 0
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return ".".join(str(a) for a in head + arcs[1:])


def _integer(node: _Node | None) -> int:
    if node is None or not node.is_universal(_TAG_INTEGER) or node.constructed or not node.value:
        raise Asn1Error("expected INTEGER")
    return int.from_bytes(node.value, "big", signed=True)


def _child(node: _Node, index: int) -> _Node | None:
    return node.children[index] if len(node.children) > index else None


def _walk(node: _Node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(n.children)


def _record_iterations(cost: KdfCost, what: str, iterations: int) -> None:
    if iterations < 1:
        raise Asn1Error(f"invalid {what} iteration count {iterations}")
    cost.max_iterations = max(cost.max_iterations, iterations)
    cost.found.append(f"{what}: {iterations} iterations")


def _scan_algorithm_identifiers(root: _Node, cost: KdfCost) -> None:
    for node in _walk(root):
        if not node.is_universal(_TAG_SEQUENCE) or not node.constructed:
            continue
        first = _child(node, 0)
        if first is None or not first.is_universal(_TAG_OID):
            continue
        oid = _decode_oid(first.value)
        if oid not in _PKCS12_PBE_OIDS | _PBES1_OIDS | {_PBKDF2_OID, _SCRYPT_OID}:
            continue
        params = _child(node, 1)
        if params is None or not params.is_universal(_TAG_SEQUENCE):
            raise Asn1Error(f"missing parameters for {oid}")
        if oid == _SCRYPT_OID:
            # scrypt-params ::= SEQUENCE { salt, costParameter, blockSize, parallelizationParameter, keyLength OPT }
            n, r, p = (_integer(_child(params, i)) for i in (1, 2, 3))
            if min(n, r, p) < 1:
                raise Asn1Error("invalid scrypt parameters")
            cost.max_scrypt_work = max(cost.max_scrypt_work, n * r * p)
            cost.found.append(f"scrypt: N={n} r={r} p={p}")
        else:
            # PBKDF2-params ::= SEQUENCE { salt, iterationCount, ... }
            # PBEParameter / pkcs-12PbeParams ::= SEQUENCE { salt, iterations }
            name = "PBKDF2" if oid == _PBKDF2_OID else f"PBE {oid}"
            _record_iterations(cost, name, _integer(_child(params, 1)))


def pkcs12_kdf_cost(data: bytes) -> KdfCost:
    """Return the highest KDF cost in a PKCS#12 (PFX) file. Raises Asn1Error if it can't be parsed."""
    reader = _Reader()
    root, _end = reader._parse_tlv(data, 0, 0)
    if root is None or not root.is_universal(_TAG_SEQUENCE) or len(root.children) < 2:
        raise Asn1Error("not a PKCS#12 PFX structure")

    cost = KdfCost()
    # PFX ::= SEQUENCE { version, authSafe ContentInfo, macData MacData OPTIONAL }
    # MacData ::= SEQUENCE { mac DigestInfo, macSalt OCTET STRING, iterations INTEGER DEFAULT 1 }
    mac_data = _child(root, 2)
    if mac_data is not None:
        if not mac_data.is_universal(_TAG_SEQUENCE):
            raise Asn1Error("bad MacData")
        iterations = _child(mac_data, 2)
        _record_iterations(cost, "MAC", _integer(iterations) if iterations is not None else 1)

    _scan_algorithm_identifiers(root, cost)
    return cost


def pem_kdf_cost(data: bytes) -> KdfCost:
    """Return the highest KDF cost across all ENCRYPTED PRIVATE KEY blocks in PEM data.

    Legacy "Proc-Type: 4,ENCRYPTED" keys use a single MD5 round and need no check.
    Raises Asn1Error if an encrypted key block can't be parsed.
    """
    cost = KdfCost()
    pos = 0
    while (begin := data.find(_PEM_BEGIN, pos)) != -1:
        end = data.find(_PEM_END, begin)
        if end == -1:
            break  # unterminated block: cryptography can't load it either
        body = data[begin + len(_PEM_BEGIN) : end]
        pos = end + len(_PEM_END)
        try:
            der = base64.b64decode(b"".join(body.split()), validate=True)
        except (binascii.Error, ValueError) as e:
            raise Asn1Error("bad base64 in ENCRYPTED PRIVATE KEY") from e
        for node in _Reader().parse_all(der):
            _scan_algorithm_identifiers(node, cost)
    return cost


def check_kdf_limits(data: bytes, is_pkcs12: bool, max_iterations: int, max_scrypt_work: int) -> KdfCheck:
    """Decide whether password attempts on `data` are safe. Fails closed if the structure can't be parsed."""
    try:
        cost = pkcs12_kdf_cost(data) if is_pkcs12 else pem_kdf_cost(data)
    except (Asn1Error, RecursionError) as e:
        if is_pkcs12:
            return KdfCheck(False, f"could not parse PKCS#12 structure to check KDF parameters: {e}")
        return KdfCheck(False, f"could not parse encrypted private key to check KDF parameters: {e}")

    if cost.max_iterations > max_iterations:
        return KdfCheck(False, f"KDF iteration count {cost.max_iterations} exceeds the limit of {max_iterations}", cost)
    if cost.max_scrypt_work > max_scrypt_work:
        return KdfCheck(False, f"scrypt cost N*r*p={cost.max_scrypt_work} exceeds the limit of {max_scrypt_work}", cost)
    return KdfCheck(True, None, cost)
