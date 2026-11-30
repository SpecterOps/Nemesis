import os
import tempfile
from types import SimpleNamespace
from uuid import uuid4

import pytest
import yara_x

# The rule manager checks its rules folder at import time
os.environ.setdefault("YARA_RULES_FOLDER_PATH", tempfile.gettempdir())

from file_enrichment_modules.yara import analyzer as yara_analyzer  # noqa: E402
from file_enrichment_modules.yara.analyzer import YaraScanner, yara_match_to_markdown  # noqa: E402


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
