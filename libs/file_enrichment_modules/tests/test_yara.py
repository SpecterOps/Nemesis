import os
import tempfile
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
import yara_x

# The rule manager checks its rules folder at import time
os.environ.setdefault("YARA_RULES_FOLDER_PATH", tempfile.gettempdir())

from file_enrichment_modules.yara import analyzer as yara_analyzer
from file_enrichment_modules.yara.analyzer import YaraScanner, yara_match_to_markdown
from file_enrichment_modules.yara.yara_manager import ProjectRules


class _FakeRuleManager:
    """Scans with real yara-x rules; no rule files or database involved."""

    def match(self, project_rules, target):
        return list(yara_x.Scanner(project_rules.rules).scan_file(target).matching_rules)


def _project_rules(source: str) -> ProjectRules:
    return ProjectRules(uuid4(), 1, yara_x.compile(source), {})


class _Scanner:
    """A YaraScanner with a project's rules compiled from SOURCE, without storage or a database."""

    def __init__(self, source: str):
        self.module = YaraScanner.__new__(YaraScanner)  # skip __init__: no storage or rule loading
        self.module.rule_manager = _FakeRuleManager()
        self.rules = _project_rules(source)

    async def _analyze_yara(self, file_path, file_enriched):
        return await self.module._analyze_yara(file_path, file_enriched, self.rules)


def _scanner(source: str) -> _Scanner:
    return _Scanner(source)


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
    return manager._get_scanner(_project_rules(source))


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


# --- each project's rules: compiled per project, again when its version changes, and only while the tool is on ---

PROJECT_A = UUID("00000000-0000-0000-0000-00000000000a")
PROJECT_B = UUID("00000000-0000-0000-0000-00000000000b")


class _RulesDb:
    """A stand-in for the database: per project, whether the YARA tool is on, its rule set version and its rules;
    the compile statuses and checked versions written."""

    def __init__(self, rows=None, version=1, enabled=True):
        self.projects: dict[UUID, dict] = {}
        self.set(PROJECT_A, rows or [], version=version, enabled=enabled)
        self.fail_reads = False
        self.fail_writes = False
        self.on_fetch = None  # called while the rules are read (a change landing mid-load)
        self.statuses: list[tuple[UUID, list[str], list[str]]] = []
        self.checked: list[tuple[UUID, int]] = []
        self.rule_reads = 0
        self.seed_writes: list[tuple] = []
        self.seed_kept: list[str] | None = None

    def set(self, project, rows, version=1, enabled=True, checked=None):
        self.projects[project] = {"rows": rows, "version": version, "enabled": enabled, "checked": checked}

    # asyncpg's pool and connection methods
    async def fetchrow(self, query, project_id, tool):
        if self.fail_reads:
            raise ConnectionError("database unavailable")
        assert "auth.tool_settings" in query and "yara_rulesets" in query and tool == "yara"
        project = self.projects.get(project_id)
        if project is None:
            return {"enabled": False, "version": None}
        return {"enabled": project["enabled"], "version": project["version"]}

    async def fetch(self, query, *args):
        if self.fail_reads:
            raise ConnectionError("database unavailable")
        if "checked_version IS DISTINCT FROM" in query:
            return [
                {"project_id": pid, "version": p["version"]}
                for pid, p in self.projects.items()
                if p["checked"] != p["version"]
            ]
        assert "FROM yara_rules WHERE project_id = $1 AND enabled" in query
        self.rule_reads += 1
        if self.on_fetch:
            self.on_fetch()
        return list(self.projects[args[0]]["rows"])

    async def fetchval(self, query):
        assert query == "SELECT seed_yara_rules()"
        return 2

    async def execute(self, query, *args):
        if self.fail_writes:
            raise ConnectionError("lost")
        if "compile_error" in query:
            assert "IS DISTINCT FROM" in query and "y.project_id = $1" in query
            self.statuses.append(args)
        elif "checked_version" in query:
            self.checked.append(args)
            self.projects[args[0]]["checked"] = args[1]
        elif "DELETE FROM yara_seed_rules" in query:
            self.seed_kept = args[0]
        else:
            raise AssertionError(query)

    async def executemany(self, query, rows):
        assert "INSERT INTO yara_seed_rules" in query
        self.seed_writes.extend(rows)

    def transaction(self):
        return _Nothing()

    def acquire(self):
        return _Acquired(self)


class _Nothing:
    async def __aenter__(self):
        return None

    async def __aexit__(self, *exc):
        return False


class _Acquired:
    def __init__(self, db):
        self.db = db

    async def __aenter__(self):
        return self.db

    async def __aexit__(self, *exc):
        return False


def _rule(name, content, source="database"):
    return {"name": name, "content": content, "source": source}


def _db_manager(db):
    from file_enrichment_modules.yara import yara_manager

    manager = yara_manager.YaraRuleManager()
    manager.asyncpg_pool = db
    return manager


def _matches(manager, project_rules, data: bytes) -> set[str]:
    return {r.identifier for r in manager.match(project_rules, data)}


@pytest.mark.asyncio
async def test_db_rules_with_private_helpers_are_loaded():
    import plyara
    from plyara import utils as plyara_utils

    parsed = plyara.Plyara().parse_string(HELPER_FILE)
    rows = [_rule(r["rule_name"], plyara_utils.rebuild_yara_rule(r), "/rules/x.yar") for r in parsed]
    rows.append(_rule("api_rule", 'rule api_rule { strings: $a = "API" condition: $a }', None))
    rows.sort(key=lambda r: r["name"])  # the database returns rules ORDER BY name, not in file order
    manager = _db_manager(_RulesDb(rows))

    rules = await manager.rules_for(PROJECT_A)
    assert _matches(manager, rules, b"MZ....MARKER") == {"pe_with_marker", "plain_marker"}
    assert _matches(manager, rules, b"..MARKER") == {"plain_marker"}
    assert _matches(manager, rules, b"API") == {"api_rule"}
    # The rule texts come with the rules, for the findings: only those in use
    assert set(rules.texts) == {"is_pe", "pe_with_marker", "plain_marker", "api_rule"}


@pytest.mark.asyncio
async def test_all_rules_broken_leaves_nothing_compiled():
    manager = _db_manager(_RulesDb([_rule("bad", "rule bad {", "x")]))
    rules = await manager.rules_for(PROJECT_A)
    assert rules is not None and rules.rules is None
    assert manager.match(rules, b"anything") == []


@pytest.mark.asyncio
async def test_each_project_scans_with_its_own_rules():
    db = _RulesDb([_rule("a_rule", 'rule a_rule { strings: $a = "XYZ" condition: $a }')])
    db.set(PROJECT_B, [_rule("b_rule", 'rule b_rule { strings: $a = "XYZ" condition: $a }')])
    manager = _db_manager(db)

    assert _matches(manager, await manager.rules_for(PROJECT_A), b"XYZ") == {"a_rule"}
    assert _matches(manager, await manager.rules_for(PROJECT_B), b"XYZ") == {"b_rule"}


@pytest.mark.asyncio
async def test_no_rules_while_the_tool_is_off_in_the_project():
    db = _RulesDb([_rule("a", "rule a { condition: true }")], enabled=False)
    manager = _db_manager(db)
    assert await manager.rules_for(PROJECT_A) is None
    assert db.rule_reads == 0  # not even read
    # An unknown project (or one whose data is gone) is off too
    assert await manager.rules_for(UUID(int=99)) is None


@pytest.mark.asyncio
async def test_rules_are_compiled_once_per_version():
    db = _RulesDb([_rule("a", "rule a { condition: true }")], version=3)
    manager = _db_manager(db)
    first = await manager.rules_for(PROJECT_A)
    assert await manager.rules_for(PROJECT_A) is first
    assert db.rule_reads == 1


@pytest.mark.asyncio
async def test_a_new_version_is_compiled_at_the_next_scan():
    db = _RulesDb([_rule("old_rule", 'rule old_rule { strings: $a = "OLD" condition: $a }')], version=1)
    manager = _db_manager(db)
    assert _matches(manager, await manager.rules_for(PROJECT_A), b"OLD NEW") == {"old_rule"}

    db.set(PROJECT_A, [_rule("new_rule", 'rule new_rule { strings: $a = "NEW" condition: $a }')], version=2)
    rules = await manager.rules_for(PROJECT_A)
    assert rules.version == 2
    assert _matches(manager, rules, b"OLD NEW") == {"new_rule"}


@pytest.mark.asyncio
async def test_a_change_during_a_load_is_loaded_by_the_next_scan():
    db = _RulesDb([_rule("a", "rule a { condition: true }")], version=1)
    manager = _db_manager(db)

    def change_lands_mid_load():
        db.projects[PROJECT_A]["version"] = 2  # committed after the version was read, before the rules are read
        db.on_fetch = None

    db.on_fetch = change_lands_mid_load
    assert (await manager.rules_for(PROJECT_A)).version == 1  # the version read before loading, not the newer one
    assert db.checked == [(PROJECT_A, 1)]
    assert (await manager.rules_for(PROJECT_A)).version == 2
    assert db.rule_reads == 2


@pytest.mark.asyncio
async def test_a_failed_load_raises_and_keeps_the_rules():
    db = _RulesDb([_rule("kept", 'rule kept { strings: $a = "KEEP" condition: $a }')], version=1)
    manager = _db_manager(db)
    kept = await manager.rules_for(PROJECT_A)

    db.projects[PROJECT_A]["version"] = 2
    db.on_fetch = lambda: (_ for _ in ()).throw(ConnectionError("lost"))
    with pytest.raises(ConnectionError):
        await manager.rules_for(PROJECT_A)
    assert manager._cache[PROJECT_A] is kept

    db.on_fetch = None
    assert (await manager.rules_for(PROJECT_A)).version == 2


@pytest.mark.asyncio
async def test_a_failed_status_write_keeps_the_rules_and_leaves_the_version_unchecked():
    db = _RulesDb([_rule("a", "rule a { condition: true }")], version=1)
    db.fail_writes = True
    manager = _db_manager(db)
    rules = await manager.rules_for(PROJECT_A)
    assert _matches(manager, rules, b"x") == {"a"}
    assert db.checked == []

    # The watcher's next check compiles it again and records it
    db.fail_writes = False
    assert await manager.compile_pending() == 1
    assert db.checked == [(PROJECT_A, 1)]


@pytest.mark.asyncio
async def test_compile_errors_are_recorded_per_rule_of_the_project():
    db = _RulesDb(
        [
            _rule("good", "rule good { condition: true }"),
            _rule("bad", "rule bad { condition: undefined_thing }"),
            _rule("syntax", "rule syntax {"),
        ]
    )
    manager = _db_manager(db)
    rules = await manager.rules_for(PROJECT_A)

    ((project, names, errors),) = db.statuses
    assert project == PROJECT_A
    assert sorted(names) == ["bad", "syntax"]
    by_name = dict(zip(names, errors, strict=True))
    assert "undefined_thing" in by_name["bad"]
    assert by_name["syntax"]
    # The rule that compiles is in use
    assert _matches(manager, rules, b"x") == {"good"}


@pytest.mark.asyncio
async def test_when_every_rule_compiles_the_statuses_are_cleared():
    db = _RulesDb([_rule("good", "rule good { condition: true }")])
    await _db_manager(db).rules_for(PROJECT_A)
    # No failures: the statement sets compile_error to NULL wherever it is set (disabled or fixed rules)
    assert db.statuses == [(PROJECT_A, [], [])]


@pytest.mark.asyncio
async def test_compile_pending_compiles_only_the_unchecked_rule_sets():
    db = _RulesDb([_rule("a", "rule a { condition: true }")], version=4)
    db.set(PROJECT_B, [_rule("b", "rule b { condition: true }")], version=2, checked=2)
    manager = _db_manager(db)

    assert await manager.compile_pending() == 1
    assert db.checked == [(PROJECT_A, 4)]
    assert set(manager._cache) == {PROJECT_A}  # ready for the project's next scan
    assert await manager.compile_pending() == 0


@pytest.mark.asyncio
async def test_compile_pending_goes_on_after_a_project_fails():
    db = _RulesDb([_rule("a", "rule a { condition: true }")])
    db.set(PROJECT_B, [_rule("b", "rule b { condition: true }")])
    reads = []

    def fail_first():
        reads.append(1)
        if len(reads) == 1:
            raise ConnectionError("lost")

    db.on_fetch = fail_first
    assert await _db_manager(db).compile_pending() == 1


@pytest.mark.asyncio
async def test_only_the_most_recently_used_projects_stay_compiled(monkeypatch):
    from file_enrichment_modules.yara import yara_manager

    monkeypatch.setattr(yara_manager, "MAX_CACHED_PROJECTS", 2)
    db = _RulesDb([_rule("a", "rule a { condition: true }")])
    third = UUID(int=3)
    db.set(PROJECT_B, [_rule("b", "rule b { condition: true }")])
    db.set(third, [_rule("c", "rule c { condition: true }")])
    manager = _db_manager(db)

    await manager.rules_for(PROJECT_A)
    await manager.rules_for(PROJECT_B)
    await manager.rules_for(PROJECT_A)  # used again: B is now the least recent
    await manager.rules_for(third)
    assert list(manager._cache) == [PROJECT_A, third]


@pytest.mark.asyncio
async def test_compile_errors_are_not_logged_above_debug(monkeypatch):
    from file_enrichment_modules.yara import yara_manager

    calls = []

    class _Recorder:
        def __getattr__(self, level):
            return lambda *args, **kwargs: calls.append((level, args, kwargs))

    monkeypatch.setattr(yara_manager, "logger", _Recorder())
    db = _RulesDb([_rule("bad", "rule bad { condition: secret_rule_text_here }")])
    await _db_manager(db).rules_for(PROJECT_A)

    for level, args, kwargs in calls:
        if level != "debug":
            assert "secret_rule_text_here" not in repr((args, kwargs)), (level, args, kwargs)
    assert any(level == "debug" and "secret_rule_text_here" in repr(kwargs) for level, _args, kwargs in calls)


# --- the rule files on disk: the seed rules of new projects ---


def test_disk_rules_validated_per_file(tmp_path):
    from file_enrichment_modules.yara.yara_manager import read_disk_rules

    (tmp_path / "helpers.yar").write_text(HELPER_FILE)
    (tmp_path / "other.yara").write_text("rule other_file { condition: is_pe }\nrule ok2 { condition: true }\n")
    (tmp_path / "garbage.yar").write_text("this is not yara {{{")

    rules = read_disk_rules(f"{tmp_path}/")
    assert set(rules) == {"is_pe", "pe_with_marker", "plain_marker", "ok2"}
    assert rules["pe_with_marker"][1] == f"{tmp_path}/helpers.yar"


@pytest.mark.asyncio
async def test_initialize_stores_the_disk_rules_as_seed_rules_and_seeds_projects(tmp_path, monkeypatch):
    from file_enrichment_modules.yara import yara_manager

    (tmp_path / "seed.yar").write_text("rule seed_one { condition: true }\nrule seed_two { condition: false }\n")
    monkeypatch.setattr(yara_manager, "YARA_RULES_FOLDER_PATH", f"{tmp_path}/")
    db = _RulesDb()
    await _db_manager(db).initialize()

    # Seed rules no longer on disk are removed, the others written
    assert sorted(db.seed_kept) == ["seed_one", "seed_two"]
    assert sorted(name for name, _text, _source in db.seed_writes) == ["seed_one", "seed_two"]
    assert all(source == f"{tmp_path}/seed.yar" for _name, _text, source in db.seed_writes)
    # No project's rules are compiled at start: each is at its first scan
    assert db.rule_reads == 0


@pytest.mark.asyncio
async def test_no_disk_rules_empties_the_seed_rules(tmp_path, monkeypatch):
    from file_enrichment_modules.yara import yara_manager

    monkeypatch.setattr(yara_manager, "YARA_RULES_FOLDER_PATH", f"{tmp_path}/")
    db = _RulesDb()
    assert await _db_manager(db).store_seed_rules() == 0
    assert db.seed_kept == [] and db.seed_writes == []


# --- a project's rules compiled again reach every thread's scanner ---


def test_new_rules_compiled_on_one_thread_reach_scanners_cached_on_other_threads():
    """Module workers scan on their own threads, each with its cached scanner per project. When the project's rules
    are compiled again (on any thread), a worker must scan with the new ones, not the scanner it cached."""
    import threading

    from file_enrichment_modules.yara import yara_manager

    manager = yara_manager.YaraRuleManager()
    old = ProjectRules(PROJECT_A, 1, yara_x.compile('rule old_rule { strings: $a = "OLD" condition: $a }'))
    new = ProjectRules(PROJECT_A, 2, yara_x.compile('rule new_rule { strings: $a = "NEW" condition: $a }'))
    manager._cache[PROJECT_A] = old
    request, reply = threading.Event(), {}
    done = threading.Event()

    def worker():
        reply["first"] = _matches(manager, old, b"OLD NEW")  # caches this thread's scanner
        done.set()
        request.wait(5)
        reply["second"] = _matches(manager, manager._cache[PROJECT_A], b"OLD NEW")

    thread = threading.Thread(target=worker)
    thread.start()
    done.wait(5)
    manager._cache[PROJECT_A] = new  # compiled again, on this (another) thread
    request.set()
    thread.join(5)
    assert reply == {"first": {"old_rule"}, "second": {"new_rule"}}


def test_no_rules_means_no_scanner_and_no_matches():
    from file_enrichment_modules.yara import yara_manager

    manager = yara_manager.YaraRuleManager()
    empty = ProjectRules(PROJECT_A, 1, None)
    assert manager._get_scanner(empty) is None
    assert manager.match(empty, b"anything") == []


# --- the module: scans with the file's project's rules, and not at all while the tool is off there ---


class _ProcessRuleManager:
    def __init__(self, project_rules):
        self.project_rules = project_rules
        self.asked = []

    async def rules_for(self, project_id):
        self.asked.append(project_id)
        return self.project_rules

    def match(self, project_rules, target):
        return list(yara_x.Scanner(project_rules.rules).scan_file(target).matching_rules)


def _module(monkeypatch, project_rules):
    from file_enrichment_modules.yara import analyzer

    project = uuid4()
    enriched = SimpleNamespace(object_id=str(uuid4()), project_id=project, is_plaintext=True)

    async def get_file_enriched(object_id, pool):
        return enriched

    monkeypatch.setattr(analyzer, "get_file_enriched_async", get_file_enriched)
    module = YaraScanner.__new__(YaraScanner)
    module.asyncpg_pool = None
    module.storage = None  # a download would fail: the tests pass the file
    module.rule_manager = _ProcessRuleManager(project_rules)
    return module, project


@pytest.mark.asyncio
async def test_process_scans_with_the_files_project_rules(tmp_path, monkeypatch):
    rules = ProjectRules(uuid4(), 1, yara_x.compile("rule hit { condition: true }"), {"hit": "rule hit {...}"})
    module, project = _module(monkeypatch, rules)
    result = await module.process(uuid4(), _file(tmp_path, b"data"))

    assert module.rule_manager.asked == [project]
    (finding,) = result.findings
    assert finding.raw_data["match"]["rule_text"] == "rule hit {...}"


@pytest.mark.asyncio
@pytest.mark.parametrize("project_rules", [None, ProjectRules(uuid4(), 1, None)], ids=["tool off", "no rules"])
async def test_process_does_nothing_without_rules_in_use(tmp_path, monkeypatch, project_rules):
    module, _ = _module(monkeypatch, project_rules)
    assert await module.process(uuid4(), _file(tmp_path, b"data")) is None
