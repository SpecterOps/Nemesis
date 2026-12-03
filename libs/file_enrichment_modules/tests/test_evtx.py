"""EVTX analyzer: privileged group detection (#128), per-event-ID caps (#130) and 1102 subjects (#129)."""

import json
from unittest.mock import MagicMock, patch

import pytest
from file_enrichment_modules.evtx import analyzer as evtx_analyzer
from file_enrichment_modules.evtx.analyzer import MAX_EVENTS_PER_ID, EVTXAnalyzer

from tests.harness import FileEnrichedFactory, ModuleTestHarness

DOMAIN = "S-1-5-21-1111111111-2222222222-3333333333"


def record(
    event_id: str, event_data: dict | None = None, user_data: dict | None = None, provider: str | None = None
) -> dict:
    """An EVTX record; `provider` defaults to the one that defines `event_id` (pass "" for none)."""
    if provider is None:
        provider = sorted(evtx_analyzer.EVENT_PROVIDERS.get(event_id, {"Some-Provider"}))[0]
    event = {
        "System": {
            "Provider": {"#attributes": {"Name": provider}},
            "EventID": event_id,
            "TimeCreated": {"#attributes": {"SystemTime": "2026-01-02T03:04:05Z"}},
            "Computer": "DC01.corp.local",
        }
    }
    if event_data is not None:
        event["EventData"] = event_data
    if user_data is not None:
        event["UserData"] = user_data
    return {"data": json.dumps({"Event": event})}


def group_change(event_id: str, group_sid: str, group_name: str = "Group") -> dict:
    return record(
        event_id,
        {
            "MemberSid": f"{DOMAIN}-1104",
            "TargetUserName": group_name,
            "TargetDomainName": "CORP",
            "TargetSid": group_sid,
            "SubjectUserName": "attacker",
        },
    )


def parse(records: list[dict]) -> dict:
    parser = MagicMock()
    parser.records_json.return_value = iter(records)
    with patch.object(evtx_analyzer.evtx_lib, "PyEvtxParser", return_value=parser):
        with patch.object(evtx_analyzer, "StorageMinio"):
            return EVTXAnalyzer()._parse_evtx("/unused.evtx")


async def analyze(tmp_path, records: list[dict]):
    path = tmp_path / "Security.evtx"
    path.write_bytes(b"ElfFile\x00")
    harness = ModuleTestHarness()
    harness.register_file("evtx", str(path), FileEnrichedFactory.create(file_name="Security.evtx"))
    parser = MagicMock()
    parser.records_json.return_value = iter(records)
    with patch.object(evtx_analyzer.evtx_lib, "PyEvtxParser", return_value=parser):
        async with harness.create_module(EVTXAnalyzer) as module:
            return await module.process("evtx")


class TestAdminGroupSids:
    @pytest.mark.parametrize(
        "sid",
        [
            "S-1-5-32-544",
            "S-1-5-32-551",
            f"{DOMAIN}-512",  # Domain Admins
            f"{DOMAIN}-518",  # Schema Admins
            f"{DOMAIN}-519",  # Enterprise Admins
            f"{DOMAIN}-526",  # Key Admins
            f"{DOMAIN}-527",  # Enterprise Key Admins
            f"{DOMAIN.lower()}-512",
        ],
    )
    def test_privileged_groups(self, sid):
        assert evtx_analyzer._is_admin_group_sid(sid)

    @pytest.mark.parametrize(
        "sid",
        [
            "",
            "-",
            f"{DOMAIN}-513",  # Domain Users
            f"{DOMAIN}-1105",  # ordinary group
            "S-1-5-32-545",  # BUILTIN\Users
            "S-1-5-21-1-2-512",  # too few sub-authorities to be a domain SID
            "S-1-5-80-512",  # not a domain SID
            f"{DOMAIN}-5120",
        ],
    )
    def test_non_privileged_groups(self, sid):
        assert not evtx_analyzer._is_admin_group_sid(sid)


class TestGroupChanges:
    @pytest.mark.parametrize("event_id", ["4728", "4756"])
    def test_domain_admins_change_is_admin(self, event_id):
        (event,) = parse([group_change(event_id, f"{DOMAIN}-512", "Domain Admins")])["group_change_events"]
        assert event["is_admin_group"] is True
        assert event["event_id"] == event_id

    def test_enterprise_admins_universal_removal_is_admin(self):
        (event,) = parse([group_change("4757", f"{DOMAIN}-519")])["group_change_events"]
        assert event["is_admin_group"] is True

    @pytest.mark.parametrize("event_id", ["4728", "4732", "4756"])
    def test_normal_group_change_is_not_admin(self, event_id):
        (event,) = parse([group_change(event_id, f"{DOMAIN}-1105", "Helpdesk")])["group_change_events"]
        assert event["is_admin_group"] is False

    def test_group_change_without_target_sid_is_not_admin(self):
        rec = record("4756", {"TargetUserName": "Unknown", "MemberSid": f"{DOMAIN}-1104"})
        (event,) = parse([rec])["group_change_events"]
        assert event["is_admin_group"] is False

    @pytest.mark.asyncio
    async def test_universal_domain_admin_add_raises_admin_finding(self, tmp_path):
        result = await analyze(
            tmp_path,
            [group_change("4756", f"{DOMAIN}-519", "Enterprise Admins"), group_change("4756", f"{DOMAIN}-1105")],
        )
        findings = {f.finding_name: f for f in result.findings}
        assert findings["evtx_admin_group_change"].severity == 7
        assert findings["evtx_admin_group_change"].raw_data == {"count": 1}
        assert "Added to Universal Group" in findings["evtx_admin_group_change"].data[0].metadata["summary"]
        assert findings["evtx_group_membership_change"].raw_data == {"count": 1}

    @pytest.mark.asyncio
    async def test_normal_group_change_raises_no_admin_finding(self, tmp_path):
        result = await analyze(tmp_path, [group_change("4728", f"{DOMAIN}-1105")])
        names = [f.finding_name for f in result.findings]
        assert "evtx_admin_group_change" not in names
        assert "evtx_group_membership_change" in names


def logon(event_id: str, user: str) -> dict:
    return record(event_id, {"TargetUserName": user, "LogonType": "3", "IpAddress": "10.0.0.5"})


class TestLogonCaps:
    def test_failed_logons_kept_after_many_successful_logons(self):
        records = [logon("4624", f"ok{i}") for i in range(MAX_EVENTS_PER_ID * 3)]
        records += [logon("4625", f"bad{i}") for i in range(5)]
        events = parse(records)["logon_events"]
        failed = [e for e in events if e.get("type") == "FAILED"]
        successful = [e for e in events if e.get("type") != "FAILED"]
        assert len(failed) == 5
        assert len(successful) == MAX_EVENTS_PER_ID

    def test_failed_logons_have_their_own_cap(self):
        records = [logon("4625", f"bad{i}") for i in range(MAX_EVENTS_PER_ID + 10)]
        records += [logon("4624", "ok")]
        events = parse(records)["logon_events"]
        assert len([e for e in events if e.get("type") == "FAILED"]) == MAX_EVENTS_PER_ID
        assert [e["target_user"] for e in events if e.get("type") != "FAILED"] == ["ok"]


class TestLogCleared:
    def test_subject_read_from_user_data(self):
        rec = record(
            "1102",
            user_data={"LogFileCleared": {"SubjectUserName": "eve", "SubjectDomainName": "CORP", "SubjectLogonId": 1}},
        )
        (event,) = parse([rec])["log_cleared_events"]
        assert (event["subject_user"], event["subject_domain"]) == ("eve", "CORP")

    def test_missing_user_data_leaves_subject_empty(self):
        (event,) = parse([record("1102")])["log_cleared_events"]
        assert (event["subject_user"], event["subject_domain"]) == ("", "")

    def test_malformed_user_data_does_not_drop_event(self):
        (event,) = parse([record("1102", user_data={"LogFileCleared": "garbage"})])["log_cleared_events"]
        assert event["subject_user"] == ""

    @pytest.mark.asyncio
    async def test_log_cleared_finding_names_the_user(self, tmp_path):
        rec = record("1102", user_data={"LogFileCleared": {"SubjectUserName": "eve", "SubjectDomainName": "CORP"}})
        result = await analyze(tmp_path, [rec])
        (finding,) = [f for f in result.findings if f.finding_name == "evtx_audit_log_cleared"]
        assert "eve@CORP" in finding.data[0].metadata["summary"]


TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger><TimeTrigger/></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><Hidden>true</Hidden></Settings>
  <Actions Context="Author">
    <Exec><Command>C:\\Windows\\System32\\cmd.exe</Command><Arguments>/c whoami</Arguments></Exec>
    <ComHandler><ClassId>{11111111-2222-3333-4444-555555555555}</ClassId></ComHandler>
  </Actions>
</Task>"""


class TestKerberosServiceTicket:
    """#131: 4769 reports its result in Status."""

    def test_status_is_the_result_code(self):
        rec = record("4769", {"TargetUserName": "alice@CORP", "ServiceName": "cifs", "Status": "0x0"})
        (event,) = parse([rec])["kerberos_st_events"]
        assert event["result_code"] == "0x0"

    def test_missing_status_is_empty(self):
        (event,) = parse([record("4769", {"TargetUserName": "alice"})])["kerberos_st_events"]
        assert event["result_code"] == ""


class TestScheduledTaskEvents:
    """#131: Task Scheduler 140/141 use UserName; Security 4698/4699/4702 are handled."""

    @pytest.mark.parametrize(
        ("event_id", "field"),
        [("106", "UserContext"), ("140", "UserName"), ("141", "UserName")],
    )
    def test_task_scheduler_user(self, event_id, field):
        (event,) = parse([record(event_id, {"TaskName": "\\Evil", field: "CORP\\bob"})])["task_events"]
        assert (event["task_name"], event["user_context"]) == ("\\Evil", "CORP\\bob")

    def test_task_scheduler_missing_user(self):
        (event,) = parse([record("140", {"TaskName": "\\T"})])["task_events"]
        assert event["user_context"] == ""

    def test_4698_task_created(self):
        rec = record(
            "4698",
            {"SubjectUserName": "eve", "SubjectDomainName": "CORP", "TaskName": "\\Updater", "TaskContent": TASK_XML},
        )
        (event,) = parse([rec])["task_events"]
        assert event["event_id"] == "4698"
        assert event["task_name"] == "\\Updater"
        assert event["user_context"] == "CORP\\eve"
        assert event["task_content"] == (
            "Exec: C:\\Windows\\System32\\cmd.exe /c whoami; COM: {11111111-2222-3333-4444-555555555555}"
            " | Triggers: LogonTrigger, TimeTrigger | RunAs: S-1-5-18 (HighestAvailable) | Hidden"
        )

    def test_4702_uses_new_content(self):
        rec = record(
            "4702",
            {
                "SubjectUserName": "eve",
                "SubjectDomainName": "",
                "TaskName": "\\Updater",
                "TaskContentNew": TASK_XML.replace("whoami", "net user"),
            },
        )
        (event,) = parse([rec])["task_events"]
        assert event["user_context"] == "eve"
        assert "/c net user" in event["task_content"]

    def test_4699_task_deleted(self):
        (event,) = parse([record("4699", {"SubjectUserName": "eve", "TaskName": "\\Gone"})])["task_events"]
        assert (event["task_name"], event["task_content"]) == ("\\Gone", "")

    @pytest.mark.parametrize(
        ("content", "expected"),
        [
            ("", ""),
            ("not xml at all", "not xml at all"),
            ("<Task><Actions><Exec><Command>a.exe</Command></Exec></Actions></Task>", "Exec: a.exe"),
            ("<Task/>", ""),
        ],
    )
    def test_task_xml_summary_edge_cases(self, content, expected):
        assert evtx_analyzer.summarize_task_xml(content) == expected

    def test_task_xml_summary_is_bounded(self):
        huge = "<Task>" + "x" * (evtx_analyzer.TASK_XML_MAX_LENGTH + 10) + "</Task>"
        assert len(evtx_analyzer.summarize_task_xml(huge)) == evtx_analyzer.TASK_SUMMARY_MAX_LENGTH

    @pytest.mark.asyncio
    async def test_security_task_events_counted_in_finding(self, tmp_path):
        records = [
            record("4698", {"SubjectUserName": "eve", "TaskName": "\\A", "TaskContent": TASK_XML}),
            record("4702", {"SubjectUserName": "eve", "TaskName": "\\A", "TaskContentNew": TASK_XML}),
            record("4699", {"SubjectUserName": "eve", "TaskName": "\\A"}),
            record("140", {"TaskName": "\\B", "UserName": "CORP\\bob"}),
        ]
        result = await analyze(tmp_path, records)
        (finding,) = [f for f in result.findings if f.finding_name == "evtx_scheduled_task_change"]
        assert finding.raw_data == {"total": 4, "registered": 1, "deleted": 1, "updated": 2}


class TestProviderMatching:
    """Event IDs are only unique per provider (audit #42)."""

    @pytest.mark.parametrize("event_id", ["1", "12", "13"])
    def test_sysmon_events_are_not_power_events(self, event_id):
        parsed = parse([record(event_id, {"Image": "x.exe"}, provider="Microsoft-Windows-Sysmon")])
        assert parsed["power_events"] == []
        assert parsed["event_counts"] == {event_id: 1}  # still counted

    def test_kernel_general_time_change_is_not_wake(self):
        # EID 1 from Kernel-General is a system time change, not "Awake"
        assert parse([record("1", provider="Microsoft-Windows-Kernel-General")])["power_events"] == []
        assert len(parse([record("1")])["power_events"]) == 1  # Power-Troubleshooter

    def test_log_cleared_only_from_the_event_log_service(self):
        forged = record("1102", user_data={"LogFileCleared": {"SubjectUserName": "x"}}, provider="EvilApp")
        assert parse([forged])["log_cleared_events"] == []
        assert (
            len(parse([record("1102", user_data={"LogFileCleared": {"SubjectUserName": "x"}})])["log_cleared_events"])
            == 1
        )

    @pytest.mark.parametrize(
        ("event_id", "key", "data"),
        [
            ("4624", "logon_events", {"LogonType": "3", "TargetUserName": "bob"}),
            ("7045", "service_install_events", {"ServiceName": "svc"}),
            ("106", "task_events", {"TaskName": "\\t"}),
        ],
    )
    def test_forged_provider_is_ignored_and_real_one_is_kept(self, event_id, key, data):
        assert parse([record(event_id, data, provider="Some-Other-Provider")])[key] == []
        assert len(parse([record(event_id, data)])[key]) == 1

    def test_script_blocks_only_from_powershell(self):
        data = {"ScriptBlockId": "id1", "MessageNumber": 1, "MessageTotal": 1, "ScriptBlockText": "iex x"}
        assert parse([record("4104", data, provider="NotPowerShell")])["script_blocks"] == {}
        assert "id1" in parse([record("4104", data)])["script_blocks"]

    def test_missing_or_malformed_provider_is_not_trusted(self):
        data = {"ServiceName": "svc"}
        assert parse([record("7045", data, provider="")])["service_install_events"] == []
        rec = json.loads(record("7045", data)["data"])
        rec["Event"]["System"]["Provider"] = "Service Control Manager"  # not the {"#attributes": ...} shape
        assert parse([{"data": json.dumps(rec)}])["service_install_events"] == []

    def test_provider_match_ignores_case(self):
        assert (
            len(
                parse([record("7045", {"ServiceName": "s"}, provider="service control manager")])[
                    "service_install_events"
                ]
            )
            == 1
        )

    def test_unhandled_event_ids_need_no_provider(self):
        assert parse([record("9999", provider="")])["event_counts"] == {"9999": 1}


class _FlakyRecords:
    """records_json() iterator that raises where the list holds an exception (a corrupt chunk), then continues."""

    def __init__(self, items):
        self.items = list(items)

    def __iter__(self):
        return self

    def __next__(self):
        if not self.items:
            raise StopIteration
        item = self.items.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def parse_flaky(items) -> dict:
    parser = MagicMock()
    parser.records_json.return_value = _FlakyRecords(items)
    with patch.object(evtx_analyzer.evtx_lib, "PyEvtxParser", return_value=parser):
        with patch.object(evtx_analyzer, "StorageMinio"):
            return EVTXAnalyzer()._parse_evtx("/unused.evtx")


class TestCorruptChunks:
    def test_records_after_a_bad_chunk_are_kept(self):
        bad = RuntimeError("Failed to parse chunk header")
        parsed = parse_flaky([record("7045", {"ServiceName": "a"}), bad, bad, record("7045", {"ServiceName": "b"})])
        assert [e["service_name"] for e in parsed["service_install_events"]] == ["a", "b"]
        assert parsed["skipped_records"] == 2

    def test_a_file_corrupt_throughout_stops(self, monkeypatch):
        monkeypatch.setattr(evtx_analyzer, "MAX_CONSECUTIVE_RECORD_ERRORS", 3)
        items = (
            [record("7045", {"ServiceName": "a"})] + [RuntimeError("bad")] * 10 + [record("7045", {"ServiceName": "b"})]
        )
        parsed = parse_flaky(items)
        assert [e["service_name"] for e in parsed["service_install_events"]] == ["a"]
        assert parsed["skipped_records"] == 3

    def test_clean_file_reports_nothing_skipped(self):
        assert parse_flaky([record("7045", {"ServiceName": "a"})])["skipped_records"] == 0

    def test_summary_mentions_skipped_chunks(self):
        parsed = parse_flaky([record("7045", {"ServiceName": "a"}), RuntimeError("bad"), RuntimeError("bad")])
        with patch.object(evtx_analyzer, "StorageMinio"):
            analyzer = EVTXAnalyzer()
        summary = analyzer._build_summary_markdown("System.evtx", parsed)
        assert "Unreadable chunks/records skipped:** 2" in summary
        clean = analyzer._build_summary_markdown("System.evtx", parse_flaky([record("7045", {})]))
        assert "Unreadable" not in clean
