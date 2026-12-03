"""FileZilla protocol and logon type labels follow FileZilla's enums (audit #119)."""

import pytest
from file_enrichment_modules.filezilla.analyzer import FileZillaParser


@pytest.fixture
def parser():
    return FileZillaParser.__new__(FileZillaParser)  # pure parsing helpers need no storage


def site(protocol: str | None, logontype: str | None) -> str:
    fields = "<Host>ftp.example.com</Host><Port>21</Port><User>bob</User>"
    if protocol is not None:
        fields += f"<Protocol>{protocol}</Protocol>"
    if logontype is not None:
        fields += f"<Logontype>{logontype}</Logontype>"
    return f"<FileZilla3><Servers><Server>{fields}<Name>s</Name></Server></Servers></FileZilla3>"


@pytest.mark.parametrize(
    ("code", "label"),
    [
        ("0", "FTP (explicit TLS if available)"),
        ("1", "SFTP"),
        ("3", "FTPS (implicit TLS)"),
        ("4", "FTPES (explicit TLS)"),
        ("6", "FTP (insecure, plain)"),
        ("7", "S3"),
        ("99", "Unknown (99)"),
        ("x", "Unknown (x)"),
    ],
)
def test_protocol_labels(parser, code, label):
    [server] = parser._parse_filezilla_xml(site(code, "1"))
    assert server["protocol"] == label
    assert server["protocol_code"] == code


@pytest.mark.parametrize(
    ("code", "label"),
    [
        ("0", "Anonymous"),
        ("1", "Normal"),
        ("2", "Ask for password"),
        ("3", "Interactive"),
        ("4", "Account"),
        ("5", "Key file"),
        ("6", "Profile"),
        ("42", "Unknown (42)"),
    ],
)
def test_logon_type_labels(parser, code, label):
    [server] = parser._parse_filezilla_xml(site("0", code))
    assert server["logon_type"] == label


def test_missing_fields_default_to_ftp_anonymous(parser):
    [server] = parser._parse_filezilla_xml(site(None, None))
    assert server["protocol"] == "FTP (explicit TLS if available)"
    assert server["logon_type"] == "Anonymous"


def test_invalid_xml_yields_no_servers(parser):
    assert parser._parse_filezilla_xml("<FileZilla3><Servers>") == []
