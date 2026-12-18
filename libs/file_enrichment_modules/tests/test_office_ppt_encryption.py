"""PowerPoint RC4 CryptoAPI hash extraction follows the persist directory, with no brute force (audit #65)."""

import io
import struct
from contextlib import redirect_stdout
from unittest.mock import patch

import pytest
from defusedxml import DefusedXmlException
from file_enrichment_modules.office_doc import office2john, parsing
from file_enrichment_modules.office_doc.office2john import (
    PPT_PERSIST_DIRECTORY_ATOM,
    PPT_USER_EDIT_ATOM,
    find_rc4_passinfo_ppt,
    ppt_encryption_header_offset,
)

SALT = bytes(range(16))
VERIFIER = bytes(range(16, 32))
VERIFIER_HASH = bytes(range(32, 52))


def record(rec_type: int, body: bytes) -> bytes:
    return struct.pack("<HHI", 0, rec_type, len(body)) + body


def user_edit(offset_last_edit: int, offset_persist_directory: int, encrypt_ref: int | None) -> bytes:
    body = struct.pack("<IHBBIIIIHH", 0, 0, 0, 3, offset_last_edit, offset_persist_directory, 1, 10, 1, 0)
    if encrypt_ref is not None:
        body += struct.pack("<I", encrypt_ref)
    return record(PPT_USER_EDIT_ATOM, body)


def persist_directory(*entries: tuple[int, list[int]]) -> bytes:
    body = b""
    for first_id, offsets in entries:
        body += struct.pack("<I", first_id | (len(offsets) << 20)) + b"".join(struct.pack("<I", o) for o in offsets)
    return record(PPT_PERSIST_DIRECTORY_ATOM, body)


def crypt_session(key_size: int = 128) -> bytes:
    csp = "Microsoft Enhanced Cryptographic Provider v1.0\0".encode("utf-16-le")
    header = struct.pack("<IIIIIIII", 0, 0, 0x6801, 0x8004, key_size, 1, 0, 0) + csp
    body = struct.pack("<HHI", 2, 2, 0x04) + struct.pack("<I", len(header)) + header
    body += struct.pack("<I", 16) + SALT + VERIFIER + struct.pack("<I", 20) + VERIFIER_HASH
    return record(0x2F14, body)


class Stream:
    """Lays out records at known offsets in a "PowerPoint Document" stream."""

    def __init__(self):
        self.data = bytearray(b"\x00" * 16)

    def add(self, blob: bytes) -> int:
        offset = len(self.data)
        self.data += blob
        return offset

    def reserve(self, size: int) -> int:
        return self.add(b"\x00" * size)

    def put(self, offset: int, blob: bytes) -> None:
        self.data[offset : offset + len(blob)] = blob

    def io(self) -> io.BytesIO:
        return io.BytesIO(bytes(self.data))


def single_edit_doc(encrypt_ref: int = 3, first_id: int = 1, key_size: int = 128):
    s = Stream()
    crypt = s.add(crypt_session(key_size))
    offsets = [100, 200, 300]
    offsets[encrypt_ref - first_id] = crypt
    directory = s.add(persist_directory((first_id, offsets)))
    edit = s.add(user_edit(0, directory, encrypt_ref))
    return s, edit, crypt


def test_single_edit_resolves_the_encryption_container():
    s, edit, crypt = single_edit_doc()
    assert ppt_encryption_header_offset(s.io(), edit) == crypt


def test_persist_id_above_a_signed_short():
    # encryptSessionPersistIdRef is 4 bytes; reading 2 signed bytes broke IDs over 32767
    s, edit, crypt = single_edit_doc(encrypt_ref=70001, first_id=69999)
    assert ppt_encryption_header_offset(s.io(), edit) == crypt


def test_older_edit_maps_the_id_when_the_current_one_does_not():
    s = Stream()
    crypt = s.add(crypt_session())
    old_dir = s.add(persist_directory((1, [111, crypt])))
    old_edit = s.add(user_edit(0, old_dir, 2))
    new_dir = s.add(persist_directory((1, [999])))  # only re-maps persist ID 1
    new_edit = s.add(user_edit(old_edit, new_dir, 2))
    assert ppt_encryption_header_offset(s.io(), new_edit) == crypt


def test_newest_edit_wins():
    s = Stream()
    old_crypt = s.add(crypt_session())
    new_crypt = s.add(crypt_session())
    old_edit = s.add(user_edit(0, s.add(persist_directory((2, [old_crypt]))), 2))
    new_edit = s.add(user_edit(old_edit, s.add(persist_directory((2, [new_crypt]))), 2))
    assert ppt_encryption_header_offset(s.io(), new_edit) == new_crypt


def test_unencrypted_document_has_no_container():
    s = Stream()
    edit = s.add(user_edit(0, s.add(persist_directory((1, [123]))), None))
    assert ppt_encryption_header_offset(s.io(), edit) is None


def test_unmapped_id_and_edit_loops_end():
    s = Stream()
    edit = s.reserve(8 + 32)
    directory = s.add(persist_directory((1, [123])))
    s.put(edit, user_edit(edit, directory, 5))  # offsetLastEdit points at itself
    assert ppt_encryption_header_offset(s.io(), edit) is None


def test_wrong_record_types_are_not_followed():
    s = Stream()
    directory = s.add(record(0x1234, b"\x00" * 8))
    edit = s.add(user_edit(0, directory, 1))
    assert ppt_encryption_header_offset(s.io(), edit) is None
    assert ppt_encryption_header_offset(s.io(), directory) is None


def test_truncated_stream_gives_no_hash():
    s, edit, _ = single_edit_doc()
    truncated = io.BytesIO(bytes(s.data[: edit + 20]))
    with redirect_stdout(io.StringIO()) as out:
        assert find_rc4_passinfo_ppt("x.ppt", truncated, edit) is False
    assert out.getvalue() == ""


@pytest.mark.parametrize(("key_size", "typ"), [(128, "4"), (40, "3")])
def test_hash_line_from_the_resolved_header(key_size, typ):
    s, edit, _ = single_edit_doc(key_size=key_size)
    with redirect_stdout(io.StringIO()) as out:
        assert find_rc4_passinfo_ppt("x.ppt", s.io(), edit) is True
    line = out.getvalue().strip()
    assert line.startswith(f"$oldoffice${typ}*{SALT.hex()}*{VERIFIER.hex()}*{VERIFIER_HASH.hex()}")
    assert parsing.OFFICE_HASH_RE.fullmatch(line)


def test_brute_force_pass_is_gone():
    assert not hasattr(office2john, "find_rc4_passinfo_ppt_bf")


def test_only_the_first_hash_line_is_returned():
    def two_hashes(filename, hashcat_format=True):
        print("$oldoffice$4*" + "aa" * 16 + "*" + "bb" * 16 + "*" + "cc" * 20)
        print("$oldoffice$4*" + "dd" * 16 + "*" + "ee" * 16 + "*" + "ff" * 20)

    with patch.object(office2john, "process_file", two_hashes):
        assert (
            office2john.extract_file_encryption_hash("x")
            == "$oldoffice$4*" + "aa" * 16 + "*" + "bb" * 16 + "*" + "cc" * 20
        )


@pytest.mark.parametrize(
    "value",
    [
        "$oldoffice$4*" + "aa" * 16 + "*" + "bb" * 16 + "*" + "cc" * 20,
        "$oldoffice$3*" + "aa" * 16 + "*" + "bb" * 16 + "*" + "cc" * 20 + "*" + "dd" * 32,
        "$office$*2007*20*128*16*" + "aa" * 16 + "*" + "bb" * 16 + "*" + "cc" * 20,
        "$office$*2013*100000*256*16*" + "aa" * 16 + "*" + "bb" * 16 + "*" + "cc" * 32,
    ],
)
def test_hash_format_accepts_office2john_output(value):
    assert parsing.OFFICE_HASH_RE.fullmatch(value)


@pytest.mark.parametrize(
    "value",
    [
        "$o",
        "$oldoffice$",
        "$oldoffice$4*aa\n$oldoffice$4*bb",
        "$office$*2013*zz",
        "$oldoffice$4*aa*<script>",
        "x.ppt:$oldoffice$4*aa",
    ],
)
def test_hash_format_rejects_anything_else(value):
    assert not parsing.OFFICE_HASH_RE.fullmatch(value)


AGILE_DESCRIPTOR = (
    '<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption"'
    ' xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password"><keyEncryptors><keyEncryptor>'
    '<p:encryptedKey spinCount="100000" saltSize="16" blockSize="16" keyBits="256" hashAlgorithm="SHA512"'
    ' cipherAlgorithm="AES" saltValue="{salt}" encryptedVerifierHashInput="AAAAAAAAAAAAAAAAAAAAAA=="'
    ' encryptedVerifierHashValue="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="/>'
    "</keyEncryptor></keyEncryptors></encryption>"
)


def test_agile_descriptor_is_parsed():
    with io.StringIO() as out, redirect_stdout(out):
        office2john.xml_metadata_parser(AGILE_DESCRIPTOR.format(salt="AAAAAAAAAAAAAAAAAAAAAA==").encode(), "x")
        assert out.getvalue().startswith("$office$*2013*100000*256*16*")


def test_agile_descriptor_with_a_doctype_is_refused():
    """The descriptor is XML from a collected file: no DOCTYPE, so no entity can be declared or expanded."""
    hostile = '<!DOCTYPE e [<!ENTITY salt "AAAAAAAAAAAAAAAAAAAAAA==">]>' + AGILE_DESCRIPTOR.format(salt="&salt;")
    with io.StringIO() as out, redirect_stdout(out):
        with pytest.raises(DefusedXmlException):
            office2john.xml_metadata_parser(hostile.encode(), "x")
        assert out.getvalue() == ""
