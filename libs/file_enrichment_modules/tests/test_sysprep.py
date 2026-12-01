"""sysprep.inf detection and credential labelling (audit #113, #60). All inputs are synthetic."""

import textwrap

import pytest
from file_enrichment_modules.sysprep.analyzer import SysprepParser

from tests.harness import FileEnrichedFactory, ModuleTestHarness

WORKGROUP = textwrap.dedent("""\
    [Unattended]
    OemSkipEula=Yes

    [GuiUnattended]
    AdminPassword="Workgroup-P4ss"
    OEMSkipRegional=1
    TimeZone=4

    [UserData]
    FullName="IT"
    ComputerName=*
    """)

ENCRYPTED = textwrap.dedent(f"""\
    [GuiUnattended]
    EncryptedAdminPassword=Yes
    AdminPassword={"aa" * 16}{"bb" * 16}
    """)

LOWERCASE_DOMAIN = textwrap.dedent("""\
    [identification]
    joindomain=CORP
    domainadmin=joiner
    domainadminpassword=Join-P4ss
    """)


@pytest.fixture
def parser():
    return SysprepParser.__new__(SysprepParser)


def test_plaintext_admin_password(parser):
    creds = parser._credentials(parser._parse_sysprep_config(WORKGROUP))
    assert creds == {"admin_password": "Workgroup-P4ss"}


def test_encrypted_admin_password_is_a_hash(parser):
    config = parser._parse_sysprep_config(ENCRYPTED)
    creds = parser._credentials(config)
    assert "admin_password" not in creds
    assert creds["admin_lm_hash"] == "aa" * 16
    assert creds["admin_nt_hash"] == "bb" * 16
    summary = parser._create_finding_summary(config)
    assert "Local Admin Password Hash" in summary
    assert "Local Admin Password**:" not in summary


def test_encrypted_non_hex_value_kept_as_hash_without_split(parser):
    creds = parser._credentials(
        parser._parse_sysprep_config("[GuiUnattended]\nEncryptedAdminPassword=YES\nAdminPassword=xyz\n")
    )
    assert creds == {"admin_password_hash": "xyz"}


def test_sections_and_keys_case_insensitive(parser):
    config = parser._parse_sysprep_config(LOWERCASE_DOMAIN + "[guiunattended]\nadminpassword=lower\n")
    assert parser._has_real_credentials(config)
    assert parser._credentials(config) == {
        "admin_password": "lower",
        "join_domain": "CORP",
        "domain_admin": "joiner",
        "domain_admin_password": "Join-P4ss",
    }


def test_repeated_section_is_merged(parser):
    config = parser._parse_sysprep_config("[GuiUnattended]\nTimeZone=4\n[GuiUnattended]\nAdminPassword=x1\n")
    assert config["GuiUnattended"] == {"TimeZone": "4", "AdminPassword": "x1"}


@pytest.mark.parametrize("value", ["*", "***", "password", '"*"', ""])
def test_placeholders_are_not_credentials(parser, value):
    config = parser._parse_sysprep_config(f"[GuiUnattended]\nAdminPassword={value}\n")
    assert not parser._has_real_credentials(config)


async def run(content: str, tmp_path, file_name: str = "sysprep.inf"):
    path = tmp_path / file_name
    data = content.encode()
    path.write_bytes(data)
    harness = ModuleTestHarness()
    harness.register_file_bytes(
        object_id="sysprep",
        data=data,
        file_enriched=FileEnrichedFactory.create_plaintext_file(
            object_id="sysprep", file_name=file_name, size=len(data)
        ),
    )
    async with harness.create_module(SysprepParser) as module:
        should = await module.should_process("sysprep", str(path))
        return should, (await module.process("sysprep", str(path)) if should else None)


@pytest.mark.asyncio
@pytest.mark.parametrize("content", [WORKGROUP, ENCRYPTED, LOWERCASE_DOMAIN])
async def test_typical_files_produce_a_finding(tmp_path, content):
    should, result = await run(content, tmp_path)
    assert should is True
    assert len(result.findings) == 1
    assert result.findings[0].finding_name == "sysprep_credentials_detected"


@pytest.mark.asyncio
async def test_file_without_password_key_is_not_processed(tmp_path):
    should, _ = await run("[Unattended]\nOemSkipEula=Yes\n[UserData]\nComputerName=*\n", tmp_path)
    assert should is False


@pytest.mark.asyncio
async def test_password_key_without_section_is_not_processed(tmp_path):
    should, _ = await run("AdminPassword=x\n", tmp_path)
    assert should is False


@pytest.mark.asyncio
async def test_other_file_names_are_not_processed(tmp_path):
    should, _ = await run(WORKGROUP, tmp_path, file_name="setup.inf")
    assert should is False
