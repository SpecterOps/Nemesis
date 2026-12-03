"""PDF hashes come from the document's real trailer, not the first "trailer" in the bytes (audit #64).

Each hash is checked the way a cracker would: the PDF standard security handler is recomputed from the hash fields
(algorithms 2/4/5 for RC4 and AES-128, 2.B for AES-256), so the user password must verify and a wrong one must not.
"""

import hashlib
import struct

import fitz
import pytest
from Crypto.Cipher import AES, ARC4
from file_enrichment_modules.pdf import parsing
from file_enrichment_modules.pdf.pdf2john import PdfParser

PAD = bytes.fromhex("28BF4E5E4E758A4164004E56FFFA01082E2E00B6D0683E802F0CA9FE6453697A")
USER_PW = "user"

METHODS = {
    "RC4-40": fitz.PDF_ENCRYPT_RC4_40,
    "RC4-128": fitz.PDF_ENCRYPT_RC4_128,
    "AES-128": fitz.PDF_ENCRYPT_AES_128,
    "AES-256": fitz.PDF_ENCRYPT_AES_256,
}


def hash_fields(pdf_hash: str) -> dict:
    parts = pdf_hash.removeprefix("$pdf$").split("*")
    v, r, length, p, meta = (int(x) for x in parts[:5])
    fields = {"V": v, "R": r, "Length": length, "P": p, "EncryptMetadata": meta == 1}
    rest = parts[5:]
    for name in ("ID", "U", "O", "UE", "OE"):
        if len(rest) < 2:
            break
        n, value = int(rest[0]), bytes.fromhex(rest[1])
        assert len(value) == n, name
        fields[name] = value
        rest = rest[2:]
    return fields


def user_password_matches(f: dict, password: str) -> bool:
    pw = password.encode()
    if f["R"] >= 5:  # Algorithm 2.B (AES-256)
        u = f["U"]
        k = hashlib.sha256(pw + u[32:40]).digest()
        i = 0
        while True:
            k1 = (pw + k) * 64
            e = AES.new(k[:16], AES.MODE_CBC, k[16:32]).encrypt(k1)
            k = [hashlib.sha256, hashlib.sha384, hashlib.sha512][sum(e[:16]) % 3](e).digest()
            i += 1
            if i >= 64 and e[-1] <= i - 32:
                break
        return k[:32] == u[:32]
    # Algorithm 2: the file key
    n = 5 if f["R"] == 2 else f["Length"] // 8
    data = (pw + PAD)[:32] + f["O"] + struct.pack("<i", f["P"]) + f["ID"]
    if f["R"] >= 4 and not f["EncryptMetadata"]:
        data += b"\xff" * 4
    key = hashlib.md5(data).digest()
    if f["R"] >= 3:
        for _ in range(50):
            key = hashlib.md5(key[:n]).digest()
    key = key[:n]
    if f["R"] == 2:  # Algorithm 4
        return ARC4.new(key).encrypt(PAD) == f["U"]
    x = ARC4.new(key).encrypt(hashlib.md5(PAD + f["ID"]).digest())  # Algorithm 5
    for i in range(1, 20):
        x = ARC4.new(bytes(b ^ i for b in key)).encrypt(x)
    return x == f["U"][:16]


def encrypted_pdf(tmp_path, method: str) -> str:
    doc = fitz.open()
    doc.new_page().insert_text((72, 72), "secret")
    path = str(tmp_path / f"{method}.pdf")
    doc.save(path, encryption=METHODS[method], owner_pw="owner", user_pw=USER_PW)
    doc.close()
    return path


@pytest.mark.parametrize("method", METHODS)
def test_hash_verifies_the_user_password(tmp_path, method):
    path = encrypted_pdf(tmp_path, method)
    with fitz.open(path) as doc:
        info = parsing._extract_encryption_info(doc, path)
    fields = hash_fields(info["encryption_hash"])
    assert user_password_matches(fields, USER_PW)
    assert not user_password_matches(fields, "wrong")


def classic_pdf_with_decoy(real_path: str, out_path: str) -> bytes:
    """A classic-xref PDF using the real file's /Encrypt (as object 10) and /ID, with a decoy trailer and decoy
    object 9 inside an earlier stream: what pdf2john's byte scan finds first."""
    with fitz.open(real_path) as real:
        kind, encrypt = real.xref_get_key(-1, "Encrypt")
        assert kind == "dict"
        _, id_array = real.xref_get_key(-1, "ID")
    decoy = (
        b"trailer\n<< /Size 11 /Root 1 0 R /Encrypt 9 0 R /ID [<41414141414141414141414141414141>"
        b"<41414141414141414141414141414141>] >>\n9 0 obj\n<< /Filter /Standard /V 1 /R 2 /Length 40 /P -4 "
        b"/O (" + b"o" * 32 + b") /U (" + b"u" * 32 + b") >>\nendobj\n"
    )
    objects = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        4: b"<< /Length %d >>\nstream\n" % len(decoy) + decoy + b"\nendstream",
        10: encrypt.encode("latin-1"),
    }
    out = bytearray(b"%PDF-1.7\n")
    offsets = {}
    for num, body in objects.items():
        offsets[num] = len(out)
        out += b"%d 0 obj\n" % num + body + b"\nendobj\n"
    xref_at = len(out)
    out += b"xref\n0 11\n0000000000 65535 f \n"
    for num in range(1, 11):
        out += b"%010d 00000 n \n" % offsets[num] if num in offsets else b"0000000000 65535 f \n"
    out += b"trailer\n<< /Size 11 /Root 1 0 R /Encrypt 10 0 R /ID " + id_array.encode("latin-1") + b" >>\n"
    out += b"startxref\n%d\n%%%%EOF\n" % xref_at
    with open(out_path, "wb") as fh:
        fh.write(out)
    return bytes(out)


@pytest.mark.parametrize("method", ["RC4-128", "AES-128"])
def test_decoy_trailer_does_not_change_the_hash(tmp_path, method):
    real = encrypted_pdf(tmp_path, method)
    path = str(tmp_path / "decoy.pdf")
    classic_pdf_with_decoy(real, path)

    # pdf2john's byte scan picks the decoy (an uncrackable hash): this is why it is only the fallback
    decoy_hash = (PdfParser(path).parse() or "").strip()
    assert "41414141" in decoy_hash

    with fitz.open(path) as doc:
        assert doc.needs_pass
        info = parsing._extract_encryption_info(doc, path)
    fields = hash_fields(info["encryption_hash"])
    assert fields["ID"] != bytes.fromhex("41" * 16)
    assert user_password_matches(fields, USER_PW)


def test_nested_crypt_filter_length_is_not_the_key_length():
    encrypt = (
        "<< /Filter /Standard /V 4 /R 4 /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV2 /Length 16 >> >> "
        "/StmF /StdCF /StrF /StdCF /Length 128 /P -4 /O <" + "00" * 32 + "> /U <" + "11" * 32 + "> >>"
    )

    class Doc:
        def xref_get_key(self, xref, key):
            return ("array", "[<" + "22" * 16 + "><" + "22" * 16 + ">]")

    fields = hash_fields(parsing._hash_from_encrypt_dict(Doc(), encrypt))
    assert (fields["V"], fields["R"], fields["Length"], fields["P"]) == (4, 4, 128, -4)
    assert parsing._describe_encryption(encrypt) == "Standard V4 R4 128-bit AES"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("<< /A 1 /B << /C 2 >> /D 3 >>", "<< /A 1 /B  /D 3 >>"),
        ("<< /O (a<<b) /L 5 >>", "<< /O (a<<b) /L 5 >>"),
        ("<< /O (\\)<<) /X << /L 1 >> >>", "<< /O (\\)<<) /X  >>"),
        ("<< /U <0011> >>", "<< /U <0011> >>"),
    ],
)
def test_top_level_keeps_strings_and_drops_nested_dicts(source, expected):
    assert parsing._top_level(source) == expected


def test_pdf2john_keeps_escaped_parentheses():
    # A literal /U containing "\\)" used to be cut at the escaped parenthesis (pas[-2] is an int, never b"\\")
    parser = PdfParser.__new__(PdfParser)
    parser.pdf_spec = b"1.4"
    output = parser.get_passwords_for_JtR(b"<< /U (abc\\)def) /O (xyz) >>")
    assert output.startswith("7*" + b"abc)def".hex() + "*")
    assert output.endswith("3*" + b"xyz".hex())
