"""EVTX analyzer: privileged group detection (#128), per-event-ID caps (#130) and 1102 subjects (#129)."""

import json
from unittest.mock import MagicMock, patch

import pytest
from file_enrichment_modules.evtx import analyzer as evtx_analyzer
from file_enrichment_modules.evtx.analyzer import MAX_EVENTS_PER_ID, EVTXAnalyzer

from tests.harness import FileEnrichedFactory, ModuleTestHarness

DOMAIN = "S-1-5-21-1111111111-2222222222-3333333333"


def record(event_id: str, event_data: dict | None = None, user_data: dict | None = None) -> dict:
    event = {
        "System": {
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
