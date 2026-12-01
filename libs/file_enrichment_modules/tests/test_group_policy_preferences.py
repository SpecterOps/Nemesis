"""Group Policy Preferences cpassword coverage (audit #112). All XML is synthetic."""

import base64

import pytest
from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import pad
from file_enrichment_modules.group_policy_preferences.analyzer import GroupPolicyPreferencesParser

from tests.harness import FileEnrichedFactory, ModuleTestHarness

# MS-GPPREF published key
GPP_KEY = bytes.fromhex("4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b")


def cpassword(password: str) -> str:
    cipher = AES.new(GPP_KEY, AES.MODE_CBC, b"\x00" * 16)
    return base64.b64encode(cipher.encrypt(pad(password.encode("utf-16-le"), 16))).decode().rstrip("=")


GROUPS_XML = f"""<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{{3125E937-EB16-4b4c-9934-544FC6D24D26}}">
  <User clsid="{{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}}" name="LocalAdmin" changed="2024-01-02 03:04:05">
    <Properties action="U" newName="" fullName="" description="" cpassword="{cpassword("Local*P4ssword!")}"
      changeLogon="0" noChange="0" neverExpires="1" acctDisabled="0" userName="LocalAdmin"/>
  </User>
</Groups>
"""

SERVICES_XML = f"""<?xml version="1.0" encoding="utf-8"?>
<NTServices clsid="{{2CFB484A-4E96-4b5d-A0B6-093D2F91E6AE}}">
  <NTService clsid="{{AB6F0B67-341F-4e51-92F9-005FBFBA1A43}}" name="Backup Agent" changed="2024-02-03 04:05:06">
    <Properties startupType="AUTOMATIC" serviceName="BackupAgent" serviceAction="START" timeout="30"
      accountName="CORP\\svc_backup" cpassword="{cpassword("Svc-Backup-1")}"/>
  </NTService>
</NTServices>
"""

SCHEDULED_TASKS_XML = f"""<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{{CC63F200-7309-4ba0-B154-A71CD118DBCC}}">
  <Task clsid="{{2DEECB1C-261F-4e13-9B21-16FB83BC03BD}}" name="Nightly" changed="2024-03-04 05:06:07">
    <Properties action="C" name="Nightly" appName="C:\\run.cmd" args="" startIn="" comment=""
      runAs="CORP\\task_runner" cpassword="{cpassword("Task-Pass-2")}" enabled="1"/>
  </Task>
  <TaskV2 clsid="{{D8896631-B747-47a7-84A6-C155337F3BC8}}" name="Hourly">
    <Properties action="C" name="Hourly" runAs="CORP\\task_v2" cpassword="{cpassword("Task-Pass-3")}" logonType="Password"/>
  </TaskV2>
</ScheduledTasks>
"""

DATASOURCES_XML = f"""<?xml version="1.0" encoding="utf-8"?>
<DataSources clsid="{{380F820F-F21B-41ac-A3CC-24D4F80F067B}}">
  <DataSource clsid="{{5C209626-D820-4d69-8D50-1FACD6214488}}" name="Finance" changed="2024-04-05 06:07:08">
    <Properties action="U" userDSN="0" dsn="Finance" driver="SQL Server" description=""
      username="finance_ro" cpassword="{cpassword("Dsn-Pass-4")}"/>
  </DataSource>
</DataSources>
"""


@pytest.fixture
def parser():
    return GroupPolicyPreferencesParser.__new__(GroupPolicyPreferencesParser)


def creds(parser, xml: str) -> list[tuple[str, str, str]]:
    return [(c["item_type"], c["username"], c["password"]) for c in parser._parse_gpp_xml(xml)]


def test_known_answer_decrypt(parser):
    assert parser._decrypt_cpassword(cpassword("Local*P4ssword!")) == "Local*P4ssword!"


def test_groups_user_name(parser):
    [entry] = parser._parse_gpp_xml(GROUPS_XML)
    assert entry["username"] == "LocalAdmin"
    assert entry["password"] == "Local*P4ssword!"
    assert entry["changed"] == "2024-01-02 03:04:05"
    assert entry["never_expires"] is True


def test_services_account_name(parser):
    assert creds(parser, SERVICES_XML) == [("NTService", "CORP\\svc_backup", "Svc-Backup-1")]


def test_scheduled_tasks_run_as(parser):
    assert creds(parser, SCHEDULED_TASKS_XML) == [
        ("Task", "CORP\\task_runner", "Task-Pass-2"),
        ("TaskV2", "CORP\\task_v2", "Task-Pass-3"),
    ]


def test_scheduled_task_cpassword_on_task_element(parser):
    xml = f'<ScheduledTasks><Task name="T" runAs="CORP\\u1" cpassword="{cpassword("p1")}"/></ScheduledTasks>'
    assert creds(parser, xml) == [("Task", "CORP\\u1", "p1")]


def test_datasources_lowercase_username(parser):
    assert creds(parser, DATASOURCES_XML) == [("DataSource", "finance_ro", "Dsn-Pass-4")]


def test_missing_username_is_empty(parser):
    xml = f'<Drives><Drive name="X:"><Properties cpassword="{cpassword("p")}"/></Drive></Drives>'
    assert creds(parser, xml) == [("Drive", "", "p")]


def test_bad_cpassword_and_malformed_xml(parser):
    assert parser._parse_gpp_xml('<Groups><User><Properties userName="a" cpassword="!!!!"/></User></Groups>') == []
    assert parser._parse_gpp_xml("<Groups><User>") == []


def test_disabled_account_skipped(parser):
    xml = GROUPS_XML.replace('acctDisabled="0"', 'acctDisabled="1"')
    assert parser._parse_gpp_xml(xml) == []


async def run(xml: str, file_name: str, tmp_path, mime_type: str = "text/xml"):
    path = tmp_path / file_name
    data = xml.encode()
    path.write_bytes(data)
    harness = ModuleTestHarness()
    harness.register_file_bytes(
        object_id="gpp",
        data=data,
        file_enriched=FileEnrichedFactory.create(
            object_id="gpp", file_name=file_name, size=len(data), mime_type=mime_type, is_plaintext=True
        ),
    )
    async with harness.create_module(GroupPolicyPreferencesParser) as module:
        should = await module.should_process("gpp", str(path))
        return should, (await module.process("gpp", str(path)) if should else None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("xml", "file_name", "username"),
    [
        (GROUPS_XML, "Groups.xml", "LocalAdmin"),
        (SERVICES_XML, "Services.xml", "CORP\\svc_backup"),
        (SCHEDULED_TASKS_XML, "ScheduledTasks.xml", "CORP\\task_runner"),
        (DATASOURCES_XML, "DataSources.xml", "finance_ro"),
    ],
)
async def test_end_to_end_finding(tmp_path, xml, file_name, username):
    should, result = await run(xml, file_name, tmp_path)
    assert should is True
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.finding_name == "cpassword_decrypted"
    assert username in finding.data[0].metadata["summary"]


@pytest.mark.asyncio
async def test_should_not_process_without_properties(tmp_path):
    should, _ = await run('<?xml version="1.0"?><Config cpassword="abc"/>', "Config.xml", tmp_path)
    assert should is False


@pytest.mark.asyncio
async def test_should_not_process_without_cpassword(tmp_path):
    should, _ = await run(GROUPS_XML.replace("cpassword=", "password="), "Groups.xml", tmp_path)
    assert should is False


@pytest.mark.asyncio
async def test_should_not_process_non_xml(tmp_path):
    should, _ = await run(GROUPS_XML, "Groups.txt", tmp_path, mime_type="text/plain")
    assert should is False
