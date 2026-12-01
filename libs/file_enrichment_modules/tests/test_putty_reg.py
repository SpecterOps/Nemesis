"""PuTTY .reg parsing: dword values, malformed lines and UTF-16LE exports (audit #60). Inputs are synthetic."""

import pytest
from file_enrichment_modules.putty_reg.analyzer import PuttyParser

from tests.harness import FileEnrichedFactory, ModuleTestHarness

REG = """Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions]

[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\prod%20db]
"HostName"="db.example"
"PortNumber"=dword:00002222
"UserName"="admin"
"PublicKeyFile"="C:\\\\Users\\\\a\\\\key.ppk"
"Compression"=dword:zz
"Quote"="say \\"hi\\""

[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\SshHostKeys]
"ssh-ed25519@22:db.example"="0x1234"

[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\jump]
"HostName"="jump.example"
"PortNumber"=dword:00000016
"""


@pytest.fixture
def parser():
    return PuttyParser.__new__(PuttyParser)


def test_dword_values_parse_all_hex_digits(parser):
    sessions = parser._parse_putty_reg(REG)
    assert [(s["session_name"], s["PortNumber"]) for s in sessions] == [("prod%20db", 0x2222), ("jump", 22)]


def test_malformed_dword_skips_only_that_value(parser):
    [prod, _] = parser._parse_putty_reg(REG)
    assert "Compression" not in prod
    assert prod["UserName"] == "admin"


def test_string_escapes(parser):
    [prod, _] = parser._parse_putty_reg(REG)
    assert prod["PublicKeyFile"] == "C:\\Users\\a\\key.ppk"
    assert prod["Quote"] == 'say "hi"'


def test_keys_outside_sessions_are_not_merged(parser):
    sessions = parser._parse_putty_reg(REG)
    assert all("ssh-ed25519@22:db.example" not in s for s in sessions)


@pytest.mark.parametrize(
    "data",
    [REG.encode("utf-16"), REG.encode("utf-16-le"), REG.encode("utf-8"), b"\xef\xbb\xbf" + REG.encode()],
)
def test_decode_reg_file(parser, data):
    assert parser._decode_reg_file(data) == REG


def test_invalid_bytes_do_not_raise(parser):
    assert "HostName" in parser._decode_reg_file(b"\xff\xfe" + REG.encode("utf-16-le") + b"\x00")
    assert parser._decode_reg_file(b"\x80\x81 abc").endswith("abc")


async def run(data: bytes, tmp_path, file_name: str = "putty.reg"):
    path = tmp_path / file_name
    path.write_bytes(data)
    harness = ModuleTestHarness()
    harness.register_file_bytes(
        object_id="putty",
        data=data,
        file_enriched=FileEnrichedFactory.create_plaintext_file(object_id="putty", file_name=file_name, size=len(data)),
    )
    async with harness.create_module(PuttyParser) as module:
        should = await module.should_process("putty", str(path))
        return should, (await module.process("putty", str(path)) if should else None)


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["utf-16", "utf-8"])
async def test_end_to_end(tmp_path, encoding):
    should, result = await run(REG.encode(encoding), tmp_path)
    assert should is True
    assert [s["HostName"] for s in result.results["sessions"]] == ["db.example", "jump.example"]
    assert result.findings[0].finding_name == "putty_sessions_detected"


@pytest.mark.asyncio
async def test_non_putty_reg_not_processed(tmp_path):
    should, _ = await run(b'REGEDIT4\n\n[HKEY_CURRENT_USER\\Software\\Other]\n"a"="b"\n', tmp_path)
    assert should is False


HKU_REG = """Windows Registry Editor Version 5.00

[HKEY_USERS\\S-1-5-21-1111-2222-3333-1001\\Software\\SimonTatham\\PuTTY\\Sessions\\backup]
"HostName"="backup.example"
"UserName"="svc"

[HKEY_USERS\\S-1-5-21-1111-2222-3333-1001\\Software\\SimonTatham\\PuTTY\\SshHostKeys]
"ssh-ed25519@22:backup.example"="0xabcd"

[HKEY_USERS\\S-1-5-21-1111-2222-3333-1001\\Software\\SimonTatham\\PuTTY\\Sessions\\backup\\Extra]
"HostName"="not-a-session"

[HKEY_CURRENT_USER\\Software\\Other\\Sessions\\fake]
"HostName"="other.example"

[-HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\deleted]
"""


def test_every_header_ends_the_session(parser):
    """#118: a non-session header (SshHostKeys) must not merge its values into the previous session."""
    sessions = parser._parse_putty_reg(REG)
    assert [s["session_name"] for s in sessions] == ["prod%20db", "jump"]
    assert "ssh-ed25519@22:db.example" not in sessions[0]


def test_hkey_users_sessions_parsed(parser):
    sessions = parser._parse_putty_reg(HKU_REG)
    assert sessions == [{"session_name": "backup", "HostName": "backup.example", "UserName": "svc"}]


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["utf-16", "utf-8"])
async def test_hkey_users_export_processed(tmp_path, encoding):
    should, result = await run(HKU_REG.encode(encoding), tmp_path)
    assert should is True
    assert [s["HostName"] for s in result.results["sessions"]] == ["backup.example"]


@pytest.mark.asyncio
async def test_hkey_users_non_putty_not_processed(tmp_path):
    data = b'REGEDIT4\n\n[HKEY_USERS\\S-1-5-21-1-2-3-1001\\Software\\Other]\n"a"="b"\n'
    should, _ = await run(data, tmp_path)
    assert should is False
