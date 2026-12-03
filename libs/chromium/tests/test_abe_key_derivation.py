"""App-Bound (v20) key derivation: the final key is only produced after an authenticated AEAD step.

Flag 1 is AES-256-GCM and flag 2 ChaCha20-Poly1305 under Chromium's fixed keys; flag 3 first recovers an AES key with
the CNG "Google Chromekey1" key (AES-CBC, unauthenticated) and an XOR, then AES-256-GCM. A wrong chromekey, a tampered
tag or a truncated blob must give no key rather than garbage.
"""

import pytest
from chromium import helpers
from Crypto.Cipher import AES, ChaCha20_Poly1305

FLAG1_KEY = bytes.fromhex("B31C6E241AC846728DA9C1FAC4936651CFFB944D143AB816276BCC6DA0284787")
FLAG2_KEY = bytes.fromhex("E98F37D7F4E1FA433D19304DC2258042090E2D1D7EEA7670D41F738D08729660")
FLAG3_XOR = bytes.fromhex("CCF8A1CEC56605B8517552BA1A2D061C03A29E90274FB2FCF59BA4B75C392390")
ABE_KEY = b"A" * 32
CHROMEKEY = b"C" * 32
IV = b"\x01" * 12


def abe_blob(content: bytes, content_len: int | None = None) -> bytes:
    header = b"\x02" * 4
    length = len(content) if content_len is None else content_len
    return len(header).to_bytes(4, "little") + header + length.to_bytes(4, "little") + content


def flag1_content(key: bytes = ABE_KEY) -> bytes:
    ciphertext, tag = AES.new(FLAG1_KEY, AES.MODE_GCM, nonce=IV).encrypt_and_digest(key)
    return bytes([1]) + IV + ciphertext + tag


def flag2_content(key: bytes = ABE_KEY) -> bytes:
    ciphertext, tag = ChaCha20_Poly1305.new(key=FLAG2_KEY, nonce=IV).encrypt_and_digest(key)
    return bytes([2]) + IV + ciphertext + tag


def flag3_content(key: bytes = ABE_KEY, chromekey: bytes = CHROMEKEY) -> bytes:
    aes_key = b"\x05" * 32
    encr_aes = AES.new(chromekey, AES.MODE_CBC, b"\x00" * 16).encrypt(helpers.byte_xor(aes_key, FLAG3_XOR))
    ciphertext, tag = AES.new(aes_key, AES.MODE_GCM, nonce=IV).encrypt_and_digest(key)
    return bytes([3]) + encr_aes + IV + ciphertext + tag


def derive(blob: bytes, chromekey: bytes | None = None) -> bytes | None:
    parsed = helpers.parse_abe_blob(blob, chromekey)
    return helpers.derive_abe_key(parsed) if parsed else None


@pytest.mark.parametrize("content", [flag1_content(), flag2_content()])
def test_flag1_and_flag2_derive_the_key(content):
    assert derive(abe_blob(content)) == ABE_KEY


def test_flag3_derives_the_key_with_the_right_chromekey():
    assert derive(abe_blob(flag3_content()), CHROMEKEY) == ABE_KEY


def test_flag3_with_a_wrong_chromekey_gives_no_key():
    """The AES-CBC + XOR step cannot tell a wrong chromekey; the GCM tag check does."""
    assert derive(abe_blob(flag3_content()), b"W" * 32) is None


@pytest.mark.parametrize("make", [flag1_content, flag2_content, flag3_content])
def test_tampered_tag_gives_no_key(make):
    content = bytearray(make())
    content[-1] ^= 0x01
    assert derive(abe_blob(bytes(content)), CHROMEKEY) is None


@pytest.mark.parametrize("make", [flag1_content, flag2_content, flag3_content])
def test_tampered_ciphertext_gives_no_key(make):
    content = bytearray(make())
    content[-20] ^= 0x01
    assert derive(abe_blob(bytes(content)), CHROMEKEY) is None


@pytest.mark.parametrize("make", [flag1_content, flag2_content, flag3_content])
def test_truncated_content_is_refused(make):
    content = make()[:-1]
    assert helpers.parse_abe_blob(abe_blob(content), CHROMEKEY) is None


def test_content_shorter_than_its_length_field_is_refused():
    content = flag1_content()
    assert helpers.parse_abe_blob(abe_blob(content, content_len=len(content) + 10)) is None


def test_empty_content_is_refused():
    assert helpers.parse_abe_blob(abe_blob(b"")) is None


def test_unknown_flag_gives_no_key():
    content = bytes([9]) + flag3_content()[1:]
    assert derive(abe_blob(content), CHROMEKEY) is None


# --- several candidate chromekeys for one source (audit #27) ---


def test_flag3_finds_the_right_chromekey_among_candidates():
    wrong = bytes(range(32))
    parsed, key = helpers.derive_abe_key_with_chromekeys(abe_blob(flag3_content()), [wrong, CHROMEKEY, wrong])
    assert key == ABE_KEY
    assert parsed is not None


def test_flag3_with_only_wrong_or_no_chromekeys_gives_no_key():
    blob = abe_blob(flag3_content())
    assert helpers.derive_abe_key_with_chromekeys(blob, [bytes(range(32))])[1] is None
    assert helpers.derive_abe_key_with_chromekeys(blob, [])[1] is None


@pytest.mark.parametrize("make", [flag1_content, flag2_content])
def test_flag1_and_flag2_need_no_chromekey(make):
    blob = abe_blob(make())
    assert helpers.derive_abe_key_with_chromekeys(blob, [])[1] == ABE_KEY
    assert helpers.derive_abe_key_with_chromekeys(blob, [bytes(range(32))])[1] == ABE_KEY


def test_unparseable_blob_gives_nothing():
    assert helpers.derive_abe_key_with_chromekeys(b"garbage", [CHROMEKEY]) == (None, None)
