"""LSASS dump parsing runs pypykatz in a killable, memory-limited child process (#25)."""

import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID

import pytest
from file_enrichment_modules.isolation import IsolatedCallError
from file_enrichment_modules.lsass_dump import analyzer as lsass_analyzer
from file_enrichment_modules.lsass_dump import parsing
from file_enrichment_modules.lsass_dump.analyzer import LsassDumpParser

from tests.harness import TEST_PROJECT_ID, FileEnrichedFactory, ModuleTestHarness

MASTERKEY_GUID = "3c5e7a90-1b2d-4f60-8a1c-2e4f6a8b0c1d"
MASTERKEY_HEX = "aa" * 64
MASTERKEY_SHA1_HEX = hashlib.sha1(bytes.fromhex(MASTERKEY_HEX)).hexdigest()
MINIDUMP_MAGIC = "Mini DuMP crash report, 16 streams"


def fake_pypykatz_result(tgt_end_time: datetime | None = None):
    """A pypykatz parse result with one MSV, one Kerberos (with a TGT) and one DPAPI credential."""
    end_time = tgt_end_time or datetime.now(UTC) + timedelta(hours=8)
    tgt = SimpleNamespace(
        ServiceName=["krbtgt", "CORP.LOCAL"],
        EClientName=["alice"],
        DomainName="CORP.LOCAL",
        TargetDomainName=None,
        EndTime=end_time,
        kirbi_data={"TGT_CORP.LOCAL_alice.kirbi": b""},
    )
    msv = SimpleNamespace(
        username="alice",
        domainname="CORP",
        password=None,
        credtype="msv",
        luid=999,
        LMHash=None,
        NThash=bytes.fromhex("11" * 16),
        SHAHash=bytes.fromhex("22" * 20),
        DPAPI=bytes.fromhex("33" * 16),
    )
    kerberos = SimpleNamespace(
        username="alice", domainname="CORP", password=None, credtype="kerberos", luid=999, tickets=[tgt]
    )
    dpapi = SimpleNamespace(
        credtype="dpapi", luid=999, key_guid=MASTERKEY_GUID, masterkey=MASTERKEY_HEX, sha1_masterkey=MASTERKEY_SHA1_HEX
    )
    session = SimpleNamespace(
        authentication_id=999,
        session_id=1,
        username="alice",
        domainname="CORP",
        logon_server="DC01",
        logon_time=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC),
        sid="S-1-5-21-1-2-3-1104",
        msv_creds=[msv],
        kerberos_creds=[kerberos],
        dpapi_creds=[dpapi],
    )
    return SimpleNamespace(logon_sessions={999: session}, orphaned_creds=[])


def parse_fake(**kwargs) -> dict:
    with patch.object(parsing.pypykatz, "parse_minidump_file", return_value=fake_pypykatz_result(**kwargs)):
        return parsing.parse_lsass_dump("/unused/lsass.dmp", "lsass.dmp")


class TestParseLsassDump:
    def test_result_is_json_serializable(self):
        result = parse_fake()
        assert json.loads(json.dumps(result)) == result

    def test_extracts_credentials(self):
        result = parse_fake()
        assert [c["ssp"] for c in result["credentials"]] == ["msv_creds", "dpapi", "kerberos"]
        msv, dpapi, kerberos = result["credentials"]
        assert (msv["username"], msv["nthash"], msv["sha1"]) == ("alice", "11" * 16, "22" * 20)
        assert dpapi["masterkey"] == f"{{{MASTERKEY_GUID}}}:{MASTERKEY_SHA1_HEX}"
        assert kerberos["ticket"]["domain"] == "CORP.LOCAL"
        assert kerberos["ticket"]["file"].startswith("TGT_CORP.LOCAL_alice_")
        assert result["ticket_count"] == 1
        assert result["masterkeys"] == [f"{{{MASTERKEY_GUID}}}:{MASTERKEY_SHA1_HEX}"]

    def test_session_metadata(self):
        (session,) = parse_fake()["logon_sessions"]
        assert session["username"] == "alice"
        assert session["logon_time"] == "2026-01-02 03:04:05+00:00"
        assert session["credentials_by_ssp"]["msv_creds"][0]["NThash"] == "11" * 16
        assert session["credentials_by_ssp"]["kerberos_creds"][0]["tickets"][0]["service_name"] == "krbtgt"

    def test_masterkeys_returned_for_the_parent_to_store(self):
        assert parse_fake()["dpapi_masterkeys"] == [
            {"guid": MASTERKEY_GUID, "masterkey": MASTERKEY_HEX, "sha1_masterkey": MASTERKEY_SHA1_HEX}
        ]

    def test_expired_tgt_not_reported(self):
        result = parse_fake(tgt_end_time=datetime.now(UTC) - timedelta(hours=1))
        assert [c["ssp"] for c in result["credentials"]] == ["msv_creds", "dpapi"]
        assert result["ticket_count"] == 1

    def test_needs_no_storage(self):
        with patch("common.storage.StorageMinio", side_effect=AssertionError("storage constructed")):
            assert parse_fake()["logon_sessions"]


def make_harness(tmp_path, data: bytes = b"MDMP" + b"\0" * 64, size: int | None = None) -> ModuleTestHarness:
    path = tmp_path / "lsass.dmp"
    path.write_bytes(data)
    harness = ModuleTestHarness()
    harness.register_file(
        "dump",
        str(path),
        FileEnrichedFactory.create(file_name="lsass.dmp", size=size or len(data), magic_type=MINIDUMP_MAGIC),
    )
    return harness


async def process(harness: ModuleTestHarness):
    async with harness.create_module(LsassDumpParser) as module:
        module.dpapi_manager = MagicMock()
        module.dpapi_manager.upsert_masterkey = AsyncMock()
        return await module.process("dump"), module.dpapi_manager.upsert_masterkey


class TestLsassDumpParser:
    @pytest.mark.asyncio
    async def test_parsed_result_becomes_finding_and_masterkeys_are_stored_by_the_parent(self, tmp_path):
        harness = make_harness(tmp_path)
        with patch.object(lsass_analyzer, "run_isolated", AsyncMock(return_value=parse_fake())):
            result, upsert = await process(harness)

        assert result is not None
        assert [f.finding_name for f in result.findings] == ["lsass_credentials_detected"]
        assert result.results["ticket_count"] == 1
        assert result.results["masterkey_count"] == 1
        assert len(result.results["credentials"]) == 3
        assert len(harness.get_uploaded_paths()) == 1

        upsert.assert_awaited_once()
        masterkey = upsert.await_args.args[0]
        assert masterkey.guid == UUID(MASTERKEY_GUID)
        assert masterkey.plaintext_key == bytes.fromhex(MASTERKEY_HEX)
        assert masterkey.plaintext_key_sha1 == bytes.fromhex(MASTERKEY_SHA1_HEX)
        assert upsert.await_args.kwargs == {"project_id": TEST_PROJECT_ID}

    @pytest.mark.asyncio
    async def test_bad_masterkey_entry_is_skipped(self, tmp_path):
        parsed = parse_fake()
        parsed["dpapi_masterkeys"].insert(0, {"guid": "not-a-guid", "masterkey": "zz", "sha1_masterkey": None})
        with patch.object(lsass_analyzer, "run_isolated", AsyncMock(return_value=parsed)):
            result, upsert = await process(make_harness(tmp_path))
        assert result is not None
        assert [call.args[0].guid for call in upsert.await_args_list] == [UUID(MASTERKEY_GUID)]

    @pytest.mark.asyncio
    async def test_unparseable_dump_returns_none_through_the_child(self, tmp_path):
        result, upsert = await process(make_harness(tmp_path))
        assert result is None
        upsert.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_timeout_kills_the_child_and_returns_none(self, tmp_path):
        with patch.object(lsass_analyzer, "LSASS_PARSE_TIMEOUT_SECONDS", 0.001):
            result, upsert = await process(make_harness(tmp_path))
        assert result is None
        upsert.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("error", [TimeoutError(), IsolatedCallError("MemoryError")])
    async def test_child_failure_returns_none(self, tmp_path, error):
        with patch.object(lsass_analyzer, "run_isolated", AsyncMock(side_effect=error)):
            result, upsert = await process(make_harness(tmp_path))
        assert result is None
        upsert.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_oversized_dump_is_not_parsed(self, tmp_path):
        harness = make_harness(tmp_path, data=b"MDMP" + b"\0" * 4096)
        run = AsyncMock(return_value=parse_fake())
        with patch.object(lsass_analyzer, "run_isolated", run):
            async with harness.create_module(LsassDumpParser) as module:
                module.size_limit = 1024
                assert await module.process("dump") is None
        run.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_should_process_rejects_oversized_dump(self, tmp_path):
        harness = make_harness(tmp_path, size=lsass_analyzer.LSASS_DUMP_MAX_FILE_SIZE + 1)
        async with harness.create_module(LsassDumpParser) as module:
            assert await module.should_process("dump") is False

    @pytest.mark.asyncio
    async def test_should_process_accepts_minidump(self, tmp_path):
        async with make_harness(tmp_path).create_module(LsassDumpParser) as module:
            assert await module.should_process("dump") is True

    @pytest.mark.asyncio
    @pytest.mark.skipif(not os.getenv("LSASS_DUMP_FIXTURE"), reason="set LSASS_DUMP_FIXTURE to a real LSASS dump")
    async def test_real_dump_parsed_through_the_child(self, tmp_path):
        with open(os.environ["LSASS_DUMP_FIXTURE"], "rb") as f:
            result, _ = await process(make_harness(tmp_path, data=f.read()))
        assert result is not None
        assert result.results["logon_sessions"]


def bare_session(**creds_by_ssp) -> dict:
    return {"authentication_id": 1, "username": "svc", "credentials_by_ssp": creds_by_ssp}


def parsed_result(logon_sessions=None, credentials=None, ticket_count=0, masterkeys=None) -> dict:
    return {
        "logon_sessions": logon_sessions if logon_sessions is not None else [bare_session()],
        "credentials": credentials or [],
        "ticket_count": ticket_count,
        "masterkeys": masterkeys or [],
        "dpapi_masterkeys": [],
    }


class TestLsassFindingSeverity:
    """A finding is raised only when something sensitive was extracted (#95)."""

    async def _process(self, tmp_path, parsed):
        with patch.object(lsass_analyzer, "run_isolated", AsyncMock(return_value=parsed)):
            result, _ = await process(make_harness(tmp_path))
        return result

    @pytest.mark.asyncio
    async def test_full_credentials_are_severity_9(self, tmp_path):
        result = await self._process(tmp_path, parse_fake())
        assert [f.severity for f in result.findings] == [9]

    @pytest.mark.asyncio
    async def test_sessions_without_credentials_raise_no_finding(self, tmp_path):
        result = await self._process(tmp_path, parsed_result())
        assert result is not None
        assert not result.findings
        assert result.results["credentials"] == []
        assert len(result.transforms) == 1

    @pytest.mark.asyncio
    async def test_session_with_empty_username_only_credential_raises_no_finding(self, tmp_path):
        session = bare_session(msv_creds=[{"username": "svc", "domainname": "CORP"}])
        result = await self._process(tmp_path, parsed_result(logon_sessions=[session]))
        assert not result.findings

    @pytest.mark.asyncio
    async def test_no_sessions_returns_none(self, tmp_path):
        assert await self._process(tmp_path, parsed_result(logon_sessions=[])) is None

    @pytest.mark.parametrize(
        "credential",
        [
            {"username": "a", "password": "Passw0rd!"},
            {"username": "a", "nthash": "11" * 16},
            {"username": "a", "lmhash": "22" * 16},
            {"username": "a", "ticket": {"domain": "CORP.LOCAL"}},
        ],
    )
    def test_secrets_are_severity_9(self, credential):
        assert lsass_analyzer.credential_severity([bare_session()], [credential], 0, []) == 9

    def test_kerberos_aes_keys_are_severity_9(self):
        session = bare_session(kerberos_creds=[{"username": "a", "aes256": "33" * 32, "tickets": []}])
        assert lsass_analyzer.credential_severity([session], [], 0, []) == 9

    def test_masterkeys_only_are_lower_severity(self):
        mk = f"{{{MASTERKEY_GUID}}}:{MASTERKEY_SHA1_HEX}"
        assert lsass_analyzer.credential_severity([bare_session()], [{"masterkey": mk}], 0, [mk]) == 7

    def test_service_tickets_only_are_lower_severity(self):
        assert lsass_analyzer.credential_severity([bare_session()], [], 3, []) == 7

    def test_nothing_extracted_has_no_severity(self):
        assert lsass_analyzer.credential_severity([bare_session()], [], 0, []) is None
        assert lsass_analyzer.credential_severity([], [], 0, []) is None


@pytest.fixture
def local_timezone(monkeypatch):
    """Switch the process's local timezone (TZ + tzset) and restore it afterwards."""
    import time

    def set_tz(tz: str):
        monkeypatch.setenv("TZ", tz)
        time.tzset()

    yield set_tz
    monkeypatch.undo()
    time.tzset()


class TestTicketExpiryUtc:
    """#96: pypykatz EndTime is naive UTC and must be compared with UTC, not local time."""

    def test_naive_expired_ticket_dropped_west_of_utc(self, local_timezone):
        local_timezone("Etc/GMT+10")  # UTC-10: naive local time is 10h behind UTC
        end_time = datetime.now(UTC).replace(tzinfo=None) - timedelta(hours=1)
        assert [c["ssp"] for c in parse_fake(tgt_end_time=end_time)["credentials"]] == ["msv_creds", "dpapi"]

    def test_naive_valid_ticket_kept_east_of_utc(self, local_timezone):
        local_timezone("Etc/GMT-10")  # UTC+10: naive local time is 10h ahead of UTC
        end_time = datetime.now(UTC).replace(tzinfo=None) + timedelta(hours=1)
        assert [c["ssp"] for c in parse_fake(tgt_end_time=end_time)["credentials"]] == [
            "msv_creds",
            "dpapi",
            "kerberos",
        ]

    @pytest.mark.parametrize(
        ("end_time", "expected"),
        [
            (None, False),
            (datetime.now(UTC) + timedelta(minutes=5), True),
            (datetime.now(UTC) - timedelta(minutes=5), False),
            (datetime.now(UTC).replace(tzinfo=None) + timedelta(minutes=5), True),
            (datetime.now(UTC).replace(tzinfo=None) - timedelta(minutes=5), False),
        ],
    )
    def test_ticket_still_valid(self, end_time, expected):
        assert parsing._ticket_still_valid(end_time) is expected
