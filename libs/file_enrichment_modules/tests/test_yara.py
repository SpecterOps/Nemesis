import os
import tempfile
from types import SimpleNamespace
from uuid import uuid4

import pytest
import yara_x

# The rule manager checks its rules folder at import time
os.environ.setdefault("YARA_RULES_FOLDER_PATH", tempfile.gettempdir())

from file_enrichment_modules.yara import analyzer as yara_analyzer
from file_enrichment_modules.yara.analyzer import YaraScanner, yara_match_to_markdown


class _FakeRuleManager:
    """Scans with real yara-x rules; no rule files or database involved."""

    def __init__(self, source: str):
        self._rules = yara_x.compile(source)
        self._source = source

    def match(self, target):
        return list(yara_x.Scanner(self._rules).scan_file(target).matching_rules)

    async def get_rule_content(self, rule_name):
        return self._source


def _scanner(source: str) -> YaraScanner:
    scanner = YaraScanner.__new__(YaraScanner)  # skip __init__: no storage or rule loading
    scanner.rule_manager = _FakeRuleManager(source)
    return scanner


def _file(tmp_path, data: bytes) -> str:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return str(path)


def _enriched(is_plaintext=False):
    return SimpleNamespace(object_id=str(uuid4()), is_plaintext=is_plaintext)


@pytest.mark.asyncio
async def test_condition_only_rule_alerts(tmp_path):
    scanner = _scanner("rule non_empty { condition: filesize > 0 }")
    result = await scanner._analyze_yara(_file(tmp_path, b"anything"), _enriched())

    assert result is not None
    assert len(result.findings) == 1
    match = result.findings[0].raw_data["match"]
    assert match["rule_name"] == "non_empty"
    assert match["rule_string_matches"] == []
    assert "condition alone" in result.findings[0].data[0].metadata["summary"]
    assert result.results["yara_matches"] == [match]


@pytest.mark.asyncio
async def test_rule_with_three_matching_strings_gives_one_finding(tmp_path):
    rule = 'rule three { strings: $a = "alpha" $b = "bravo" $c = "charlie" condition: all of them }'
    scanner = _scanner(rule)
    result = await scanner._analyze_yara(_file(tmp_path, b"alpha bravo charlie"), _enriched(is_plaintext=True))

    assert len(result.findings) == 1
    string_matches = result.findings[0].raw_data["match"]["rule_string_matches"]
    assert [m["identifier"] for m in string_matches] == ["$a", "$b", "$c"]
    assert string_matches[1]["yara_string_match_instances"][0]["matched_data_text"] == "bravo"
    assert string_matches[1]["yara_string_match_instances"][0]["offset"] == 6


@pytest.mark.asyncio
async def test_one_finding_per_matching_rule(tmp_path):
    rules = """
    rule first { strings: $a = "alpha" condition: $a }
    rule second { condition: filesize > 0 }
    rule third { strings: $z = "zulu" condition: $z }
    """
    result = await _scanner(rules)._analyze_yara(_file(tmp_path, b"alpha"), _enriched())

    assert sorted(f.raw_data["match"]["rule_name"] for f in result.findings) == ["first", "second"]


@pytest.mark.asyncio
async def test_no_matching_rule_gives_nothing(tmp_path):
    scanner = _scanner('rule absent { strings: $a = "not-in-file" condition: $a }')
    assert await scanner._analyze_yara(_file(tmp_path, b"alpha bravo"), _enriched()) is None


@pytest.mark.asyncio
async def test_stored_instances_are_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(yara_analyzer, "MAX_INSTANCES_PER_PATTERN", 5)
    scanner = _scanner('rule many { strings: $a = "Password123!" condition: $a }')
    result = await scanner._analyze_yara(_file(tmp_path, b"Password123!" * 50), _enriched())

    match = result.findings[0].raw_data["match"]
    [string_match] = match["rule_string_matches"]
    assert string_match["match_count"] == 50
    assert len(string_match["yara_string_match_instances"]) == 5
    assert match["truncated"] is True
    assert "not shown" in result.findings[0].data[0].metadata["summary"]


@pytest.mark.asyncio
async def test_binary_match_stored_as_hex(tmp_path):
    scanner = _scanner("rule mz { strings: $mz = { 4D 5A } condition: $mz at 0 }")
    result = await scanner._analyze_yara(_file(tmp_path, b"MZ\x90\x00"), _enriched(is_plaintext=False))

    instance = result.findings[0].raw_data["match"]["rule_string_matches"][0]["yara_string_match_instances"][0]
    assert instance["matched_data_hex"] == "4d5a"
    assert "matched_data_text" not in instance


@pytest.mark.asyncio
async def test_long_match_data_not_stored(tmp_path, monkeypatch):
    monkeypatch.setattr(yara_analyzer, "MAX_MATCH_DATA_LENGTH", 4)
    scanner = _scanner('rule long { strings: $a = "abcdefgh" condition: $a }')
    result = await scanner._analyze_yara(_file(tmp_path, b"abcdefgh"), _enriched())

    instance = result.findings[0].raw_data["match"]["rule_string_matches"][0]["yara_string_match_instances"][0]
    assert instance == {"offset": 0, "length": 8}
    assert "<8 bytes, not stored>" in result.findings[0].data[0].metadata["summary"]


def test_markdown_survives_malformed_match():
    markdown = yara_match_to_markdown({"rule_name": "broken", "rule_string_matches": [{"identifier": "$a"}]})
    assert "Error in building markdown" in markdown


@pytest.mark.asyncio
async def test_rule_matching_without_its_strings_alerts(tmp_path):
    scanner = _scanner('rule lacks_marker { strings: $a = "marker" condition: not $a }')
    result = await scanner._analyze_yara(_file(tmp_path, b"plain"), _enriched())

    assert len(result.findings) == 1
    assert result.findings[0].raw_data["match"]["rule_string_matches"] == []


# --- per-pattern match limit on the scan itself (#48) ---


def _manager_scanner(monkeypatch, source: str, limit: int):
    from file_enrichment_modules.yara import yara_manager

    monkeypatch.setattr(yara_manager, "YARA_MAX_MATCHES_PER_PATTERN", limit)
    manager = yara_manager.YaraRuleManager()
    manager._compiled_rules = yara_x.compile(source)
    manager._clear_scanner()  # the scanner cache is per thread and shared by all managers
    return manager._get_scanner()


def test_scan_records_at_most_the_configured_matches_per_pattern(monkeypatch):
    scanner = _manager_scanner(monkeypatch, 'rule r { strings: $a = "AB" condition: $a }', limit=100)
    results = scanner.scan(b"AB" * 5000)
    (rule,) = results.matching_rules
    assert len(rule.patterns[0].matches) == 100


def test_count_conditions_below_the_limit_are_unchanged(monkeypatch):
    rules = (
        'rule many { strings: $a = "AB" condition: #a > 50 } rule too_many { strings: $a = "AB" condition: #a > 200 }'
    )
    scanner = _manager_scanner(monkeypatch, rules, limit=100)
    matched = {r.identifier for r in scanner.scan(b"AB" * 5000).matching_rules}
    # #a counts up to the limit: "> 50" still matches, "> 200" can no longer be reached
    assert matched == {"many"}


def test_default_limit_is_ten_thousand():
    from file_enrichment_modules.yara import yara_manager

    assert yara_manager.YARA_MAX_MATCHES_PER_PATTERN == 10_000


# --- rules that reference other rules compile as a unit (#100) ---

HELPER_FILE = """
private rule is_pe { strings: $mz = "MZ" condition: $mz at 0 }
rule pe_with_marker { strings: $m = "MARKER" condition: is_pe and $m }
rule broken_rule { strings: $a = "x" condition: $b }
rule plain_marker { strings: $m = "MARKER" condition: $m }
"""


def _fake_pool(conn):
    from unittest.mock import AsyncMock, MagicMock

    pool = MagicMock()
    pool.acquire.return_value.__aenter__ = AsyncMock(return_value=conn)
    pool.acquire.return_value.__aexit__ = AsyncMock(return_value=False)
    return pool


def _matches(manager, data: bytes) -> set[str]:
    manager._clear_scanner()
    return {r.identifier for r in manager.match(data)}


def test_compile_rule_groups_resolves_dependencies_out_of_order():
    from file_enrichment_modules.yara.yara_manager import compile_rule_groups

    compiler = yara_x.Compiler()
    groups = {
        "a.yar": [
            ("uses_helper", "rule uses_helper { condition: helper }"),  # stored before its helper
            ("helper", 'private rule helper { strings: $a = "abc" condition: $a }'),
            ("bad", "rule bad { condition: nope }"),
        ],
        "b.yar": [
            ("g", "global rule g { condition: filesize < 10 }"),
            ("b_rule", 'rule b_rule { strings: $a = "abc" condition: $a }'),
        ],
    }
    added, failed = compile_rule_groups(compiler, groups)
    assert sorted(added) == [("a.yar", "helper"), ("a.yar", "uses_helper"), ("b.yar", "b_rule"), ("b.yar", "g")]
    assert [(ns, name) for ns, name, _ in failed] == [("a.yar", "bad")]
    assert "nope" in failed[0][2]

    rules = compiler.build()
    assert {r.identifier for r in yara_x.Scanner(rules).scan(b"abc").matching_rules} == {"uses_helper", "g", "b_rule"}
    # b.yar's global rule only gates b.yar's rules
    long_data = b"abc" + b"x" * 20
    assert {r.identifier for r in yara_x.Scanner(rules).scan(long_data).matching_rules} == {"uses_helper"}


def test_a_rule_referencing_another_files_helper_is_skipped():
    from file_enrichment_modules.yara.yara_manager import compile_rule_groups

    compiler = yara_x.Compiler()
    groups = {
        "a.yar": [("helper", 'private rule helper { strings: $a = "abc" condition: $a }')],
        "b.yar": [("other", "rule other { condition: helper }"), ("fine", "rule fine { condition: true }")],
    }
    added, failed = compile_rule_groups(compiler, groups)
    assert ("b.yar", "fine") in added
    assert [(ns, name) for ns, name, _ in failed] == [("b.yar", "other")]


@pytest.mark.asyncio
async def test_db_rules_with_private_helpers_are_loaded():
    from unittest.mock import AsyncMock, MagicMock

    import plyara
    from file_enrichment_modules.yara import yara_manager
    from plyara import utils as plyara_utils

    parsed = plyara.Plyara().parse_string(HELPER_FILE)
    rows = [
        {"name": r["rule_name"], "content": plyara_utils.rebuild_yara_rule(r), "source": "/rules/x.yar"} for r in parsed
    ]
    rows.append({"name": "api_rule", "content": 'rule api_rule { strings: $a = "API" condition: $a }', "source": None})
    rows.sort(key=lambda r: r["name"])  # the database returns rules ORDER BY name, not in file order

    conn = MagicMock(fetch=AsyncMock(return_value=rows), fetchval=AsyncMock(return_value=1), execute=AsyncMock())
    manager = yara_manager.YaraRuleManager()
    manager.asyncpg_pool = _fake_pool(conn)
    await manager.load_db_rules()

    assert _matches(manager, b"MZ....MARKER") == {"pe_with_marker", "plain_marker"}
    assert _matches(manager, b"..MARKER") == {"plain_marker"}
    assert _matches(manager, b"API") == {"api_rule"}
    manager._clear_scanner()


@pytest.mark.asyncio
async def test_db_rules_all_broken_leaves_nothing_compiled():
    from unittest.mock import AsyncMock, MagicMock

    from file_enrichment_modules.yara import yara_manager

    conn = MagicMock(
        fetch=AsyncMock(return_value=[{"name": "bad", "content": "rule bad {", "source": "x"}]),
        fetchval=AsyncMock(return_value=1),
        execute=AsyncMock(),
    )
    manager = yara_manager.YaraRuleManager()
    manager.asyncpg_pool = _fake_pool(conn)
    await manager.load_db_rules()
    assert manager._compiled_rules is None


# --- the rule set version: reload when it changes, and record each rule's compile status ---


class _RulesDb:
    """A stand-in for the database: the rule set version, the rule rows, and the compile statuses written."""

    def __init__(self, rows, version=1):
        from unittest.mock import AsyncMock, MagicMock

        self.rows = rows
        self.version = version
        self.fail_reads = False
        self.on_fetch = None  # called while the rules are read (a change landing mid-load)
        self.statuses: list[tuple[list[str], list[str]]] = []
        self.conn = MagicMock(
            fetchval=AsyncMock(side_effect=self._fetchval),
            fetch=AsyncMock(side_effect=self._fetch),
            execute=AsyncMock(side_effect=self._execute),
        )

    async def _fetchval(self, query):
        if self.fail_reads:
            raise ConnectionError("database unavailable")
        assert "yara_ruleset" in query
        return self.version

    async def _fetch(self, query):
        if self.fail_reads:
            raise ConnectionError("database unavailable")
        if self.on_fetch:
            self.on_fetch()
        return list(self.rows)

    async def _execute(self, query, names, errors):
        assert "compile_error" in query and "IS DISTINCT FROM" in query
        self.statuses.append((names, errors))


def _rule(name, content, source="database"):
    return {"name": name, "content": content, "source": source}


def _db_manager(db):
    from file_enrichment_modules.yara import yara_manager

    manager = yara_manager.YaraRuleManager()
    manager.asyncpg_pool = _fake_pool(db.conn)
    return manager


@pytest.mark.asyncio
async def test_load_records_the_version_read_before_the_rules():
    db = _RulesDb([_rule("a", 'rule a { strings: $a = "AAA" condition: $a }')], version=7)
    manager = _db_manager(db)
    await manager.load_db_rules()
    assert manager.loaded_version == 7
    assert _matches(manager, b"AAA") == {"a"}
    manager._clear_scanner()


@pytest.mark.asyncio
async def test_reload_if_changed_does_nothing_while_the_version_is_the_same():
    db = _RulesDb([_rule("a", "rule a { condition: true }")], version=3)
    manager = _db_manager(db)
    await manager.load_db_rules()
    db.conn.fetch.reset_mock()

    assert await manager.reload_if_changed() is False
    db.conn.fetch.assert_not_called()
    assert manager.loaded_version == 3


@pytest.mark.asyncio
async def test_reload_if_changed_loads_the_new_rules():
    db = _RulesDb([_rule("old_rule", 'rule old_rule { strings: $a = "OLD" condition: $a }')], version=1)
    manager = _db_manager(db)
    await manager.load_db_rules()
    assert _matches(manager, b"OLD NEW") == {"old_rule"}

    db.rows = [_rule("new_rule", 'rule new_rule { strings: $a = "NEW" condition: $a }')]
    db.version = 2
    assert await manager.reload_if_changed() is True
    assert manager.loaded_version == 2
    assert _matches(manager, b"OLD NEW") == {"new_rule"}
    manager._clear_scanner()


@pytest.mark.asyncio
async def test_a_change_during_a_load_is_loaded_by_the_next_check():
    db = _RulesDb([_rule("a", "rule a { condition: true }")], version=1)
    manager = _db_manager(db)

    def change_lands_mid_load():
        db.version = 2  # committed after the version was read, before (or while) the rules are read
        db.on_fetch = None

    db.on_fetch = change_lands_mid_load
    await manager.load_db_rules()
    assert manager.loaded_version == 1  # the version read before loading, not the newer one

    assert await manager.reload_if_changed() is True
    assert manager.loaded_version == 2
    assert await manager.reload_if_changed() is False


@pytest.mark.asyncio
async def test_a_failed_reload_keeps_the_rules_and_retries():
    db = _RulesDb([_rule("kept", 'rule kept { strings: $a = "KEEP" condition: $a }')], version=1)
    manager = _db_manager(db)
    await manager.load_db_rules()

    db.version = 2
    db.fail_reads = True
    with pytest.raises(ConnectionError):
        await manager.reload_if_changed()
    assert manager.loaded_version == 1
    assert _matches(manager, b"KEEP") == {"kept"}

    db.fail_reads = False
    db.rows = [_rule("replaced", 'rule replaced { strings: $a = "KEEP" condition: $a }')]
    assert await manager.reload_if_changed() is True
    assert manager.loaded_version == 2
    assert _matches(manager, b"KEEP") == {"replaced"}
    manager._clear_scanner()


@pytest.mark.asyncio
async def test_a_failed_status_write_is_retried_by_the_next_check():
    db = _RulesDb([_rule("a", "rule a { condition: true }")], version=1)
    manager = _db_manager(db)
    db.conn.execute.side_effect = ConnectionError("lost")
    with pytest.raises(ConnectionError):
        await manager.load_db_rules()
    assert manager.loaded_version is None

    db.conn.execute.side_effect = db._execute
    assert await manager.reload_if_changed() is True
    assert manager.loaded_version == 1


@pytest.mark.asyncio
async def test_compile_errors_are_recorded_per_rule():
    db = _RulesDb(
        [
            _rule("good", "rule good { condition: true }"),
            _rule("bad", "rule bad { condition: undefined_thing }"),
            _rule("syntax", "rule syntax {"),
        ]
    )
    manager = _db_manager(db)
    await manager.load_db_rules()

    ((names, errors),) = db.statuses
    assert sorted(names) == ["bad", "syntax"]
    by_name = dict(zip(names, errors, strict=True))
    assert "undefined_thing" in by_name["bad"]
    assert by_name["syntax"]
    # The rule that compiles is in use
    assert _matches(manager, b"x") == {"good"}
    manager._clear_scanner()


@pytest.mark.asyncio
async def test_when_every_rule_compiles_the_statuses_are_cleared():
    db = _RulesDb([_rule("good", "rule good { condition: true }")])
    manager = _db_manager(db)
    await manager.load_db_rules()
    # No failures: the statement sets compile_error to NULL wherever it is set (disabled or fixed rules)
    assert db.statuses == [([], [])]


@pytest.mark.asyncio
async def test_compile_errors_are_not_logged_above_debug(monkeypatch):
    from file_enrichment_modules.yara import yara_manager

    calls = []

    class _Recorder:
        def __getattr__(self, level):
            return lambda *args, **kwargs: calls.append((level, args, kwargs))

    monkeypatch.setattr(yara_manager, "logger", _Recorder())
    db = _RulesDb([_rule("bad", "rule bad { condition: secret_rule_text_here }")])
    await _db_manager(db).load_db_rules()

    for level, args, kwargs in calls:
        if level != "debug":
            assert "secret_rule_text_here" not in repr((args, kwargs)), (level, args, kwargs)
    assert any(level == "debug" and "secret_rule_text_here" in repr(kwargs) for level, _args, kwargs in calls)


@pytest.mark.asyncio
async def test_disk_rules_validated_per_file(tmp_path, monkeypatch):
    from unittest.mock import AsyncMock, MagicMock

    from file_enrichment_modules.yara import yara_manager

    (tmp_path / "helpers.yar").write_text(HELPER_FILE)
    (tmp_path / "other.yara").write_text("rule other_file { condition: is_pe }\nrule ok2 { condition: true }\n")
    (tmp_path / "garbage.yar").write_text("this is not yara {{{")
    monkeypatch.setattr(yara_manager, "YARA_RULES_FOLDER_PATH", f"{tmp_path}/")

    conn = MagicMock(execute=AsyncMock())
    manager = yara_manager.YaraRuleManager()
    manager.asyncpg_pool = _fake_pool(conn)
    await manager._process_disk_rules()

    inserted = {call.args[1]: call.args[3] for call in conn.execute.call_args_list}
    assert set(inserted) == {"is_pe", "pe_with_marker", "plain_marker", "ok2"}
    assert inserted["pe_with_marker"] == f"{tmp_path}/helpers.yar"


# --- a reload reaches every thread's scanner ---


def test_a_reload_on_one_thread_reaches_scanners_cached_on_other_threads():
    """Module workers scan on their own threads; the reload runs on the service loop's thread. A worker's cached
    scanner must pick up the new rules instead of scanning with the old ones until the service restarts."""
    import threading

    from file_enrichment_modules.yara import yara_manager

    manager = yara_manager.YaraRuleManager()
    manager._compiled_rules = yara_x.compile('rule old_rule { strings: $a = "OLD" condition: $a }')
    request, reply = threading.Event(), {}
    done = threading.Event()

    def worker():
        reply["first"] = {r.identifier for r in manager.match(b"OLD NEW")}  # caches this thread's scanner
        done.set()
        request.wait(5)
        reply["second"] = {r.identifier for r in manager.match(b"OLD NEW")}

    thread = threading.Thread(target=worker)
    thread.start()
    done.wait(5)
    # the reload, on this (another) thread: new compiled rules, and only this thread's scanner is cleared
    manager._compiled_rules = yara_x.compile('rule new_rule { strings: $a = "NEW" condition: $a }')
    manager._clear_scanner()
    request.set()
    thread.join(5)
    assert reply == {"first": {"old_rule"}, "second": {"new_rule"}}


def test_no_rules_means_no_scanner_and_no_matches():
    from file_enrichment_modules.yara import yara_manager

    manager = yara_manager.YaraRuleManager()
    manager._compiled_rules = None
    assert manager._get_scanner() is None
    assert manager.match(b"anything") == []
