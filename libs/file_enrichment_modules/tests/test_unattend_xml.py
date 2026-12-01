"""unattend.xml credential coverage and hidden-password decoding (audit #114, #56). All XML is synthetic."""

import base64

import pytest
from file_enrichment_modules.unattend_xml.analyzer import UnattendParser

from tests.harness import FileEnrichedFactory, ModuleTestHarness


def hidden(password: str, suffix: str = "Password") -> str:
    return base64.b64encode((password + suffix).encode("utf-16-le")).decode()


def unattend(*components: str) -> str:
    body = "\n".join(components)
    return f"""<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="oobeSystem">
{body}
  </settings>
</unattend>
"""


def shell_setup(inner: str) -> str:
    return f'<component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64">{inner}</component>'


AUTOLOGON_HIDDEN = shell_setup(f"""
  <AutoLogon><Enabled>true</Enabled><Domain>CORP</Domain><Username>autouser</Username>
    <Password><Value>{hidden("Auto-P4ss")}</Value><PlainText>false</PlainText></Password></AutoLogon>""")

USER_ACCOUNTS = shell_setup(f"""
  <UserAccounts>
    <AdministratorPassword><Value>{hidden("Adm1n!", "AdministratorPassword")}</Value>
      <PlainText>false</PlainText></AdministratorPassword>
    <LocalAccounts>
      <LocalAccount wcm:action="add"><Name>helpdesk</Name><Group>Administrators</Group>
        <Password><Value>{hidden("Help-Desk-1")}</Value><PlainText>false</PlainText></Password></LocalAccount>
      <LocalAccount wcm:action="add"><Name>kiosk</Name>
        <Password><Value>kiosk-plain</Value><PlainText>true</PlainText></Password></LocalAccount>
    </LocalAccounts>
    <DomainAccounts>
      <DomainAccountList wcm:action="add"><Domain>CORP</Domain>
        <DomainAccount wcm:action="add"><Name>domuser</Name><Group>Administrators</Group></DomainAccount>
        <DomainAccount wcm:action="add"><Name>dompw</Name>
          <Password><Value>Dom-Pw-1</Value><PlainText>true</PlainText></Password></DomainAccount>
      </DomainAccountList>
    </DomainAccounts>
  </UserAccounts>""")

UNATTENDED_JOIN = """<component name="Microsoft-Windows-UnattendedJoin" processorArchitecture="amd64">
  <Identification><JoinDomain>corp.example</JoinDomain>
    <Credentials><Domain>corp.example</Domain><Username>joiner</Username><Password>Join-Pass-9</Password></Credentials>
  </Identification></component>"""


@pytest.fixture
def parser():
    return UnattendParser.__new__(UnattendParser)


def test_hidden_password_is_utf16le_with_suffix_stripped(parser):
    assert parser._decode_password(hidden("Secr3t"), False) == "Secr3t"
    assert parser._decode_password(hidden("Secr3t", "AdministratorPassword"), False, "AdministratorPassword") == (
        "Secr3t"
    )


def test_hidden_password_without_suffix_kept(parser):
    value = base64.b64encode("NoSuffix".encode("utf-16-le")).decode()
    assert parser._decode_password(value, False) == "NoSuffix"


def test_password_ending_in_password_only_strips_once(parser):
    assert parser._decode_password(hidden("MyPassword"), False) == "MyPassword"


def test_invalid_base64_returns_none(parser):
    assert parser._decode_password("not base64!!", False) is None


def test_plaintext_returned_as_is(parser):
    assert parser._decode_password("plain", True) == "plain"


def test_all_credential_sources(parser):
    creds = parser._parse_unattend_xml(unattend(AUTOLOGON_HIDDEN, USER_ACCOUNTS, UNATTENDED_JOIN))
    found = {(c["source"], c.get("domain", ""), c["username"], c["password"]) for c in creds}
    assert found == {
        ("AutoLogon", "CORP", "autouser", "Auto-P4ss"),
        ("AdministratorPassword", "", "Administrator", "Adm1n!"),
        ("LocalAccount", "", "helpdesk", "Help-Desk-1"),
        ("LocalAccount", "", "kiosk", "kiosk-plain"),
        ("DomainAccount", "CORP", "dompw", "Dom-Pw-1"),
        ("UnattendedJoin", "corp.example", "joiner", "Join-Pass-9"),
    }
    assert all("\x00" not in c["password"] for c in creds)


def test_duplicate_entries_reported_once(parser):
    xml = unattend(AUTOLOGON_HIDDEN, AUTOLOGON_HIDDEN)
    assert len(parser._parse_unattend_xml(xml)) == 1


def test_sanitized_and_empty_passwords_skipped(parser):
    xml = unattend(
        shell_setup("""<UserAccounts>
          <AdministratorPassword><Value>*SENSITIVE*DATA*DELETED*</Value><PlainText>true</PlainText></AdministratorPassword>
          <LocalAccounts><LocalAccount><Name>a</Name><Password><Value></Value><PlainText>true</PlainText></Password>
          </LocalAccount></LocalAccounts></UserAccounts>""")
    )
    assert parser._parse_unattend_xml(xml) == []


def test_malformed_xml(parser):
    assert parser._parse_unattend_xml("<unattend><settings>") == []


async def run(xml: str, tmp_path):
    path = tmp_path / "unattend.xml"
    data = xml.encode()
    path.write_bytes(data)
    harness = ModuleTestHarness()
    harness.register_file_bytes(
        object_id="unattend",
        data=data,
        file_enriched=FileEnrichedFactory.create(
            object_id="unattend", file_name="unattend.xml", size=len(data), mime_type="text/xml", is_plaintext=True
        ),
    )
    async with harness.create_module(UnattendParser) as module:
        should = await module.should_process("unattend", str(path))
        result = await module.process("unattend", str(path)) if should else None
        return should, result, harness


@pytest.mark.asyncio
async def test_end_to_end_one_finding_and_one_display(tmp_path):
    should, result, harness = await run(unattend(AUTOLOGON_HIDDEN, USER_ACCOUNTS, UNATTENDED_JOIN), tmp_path)
    assert should is True
    assert len(result.findings) == 1
    assert len(result.transforms) == 1
    summary = result.findings[0].data[0].metadata["summary"]
    assert "`Adm1n!`" in summary and "`Join-Pass-9`" in summary
    assert len(harness.storage.get_uploaded_paths()) == 1  # one display file


@pytest.mark.asyncio
async def test_domain_join_only_file_is_processed(tmp_path):
    should, result, _ = await run(unattend(UNATTENDED_JOIN), tmp_path)
    assert should is True
    assert result.results["credentials"][0]["username"] == "joiner"


@pytest.mark.asyncio
async def test_unattend_without_passwords_not_processed(tmp_path):
    xml = unattend(shell_setup("<OOBE><HideEULAPage>true</HideEULAPage></OOBE>"))
    should, _, _ = await run(xml, tmp_path)
    assert should is False
