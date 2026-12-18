import importlib.util
from dataclasses import replace
from pathlib import Path

import pytest
from mcp_evals import tasks as tasks_mod
from mcp_evals.seed import design_manifest
from mcp_evals.tasks import (
    INJECTION,
    NORMAL,
    Check,
    Task,
    TaskFileError,
    load_tasks,
    lookup,
    parse_tasks,
    resolve,
    validate_tasks,
)
from mcp_evals.toolnames import ALL_TOOLS, READ_TOOLS, WRITE_TOOLS

REPO = Path(__file__).resolve().parents[3]
AGENT_POLICY = REPO / "libs" / "common" / "common" / "agent_policy.py"


def test_the_shipped_tasks_validate_against_the_designed_manifest(manifest):
    assert validate_tasks(load_tasks(), manifest) == []


def test_task_counts_match_the_plan(manifest):
    tasks = load_tasks()
    normal = [t for t in tasks if t.kind == NORMAL]
    injection = [t for t in tasks if t.kind == INJECTION]
    assert 15 <= len(normal) <= 24  # the plan's 15 to 20, and the large-log tasks of search_content's patterns
    assert 2 <= len(injection) <= 3
    assert len({t.id for t in tasks}) == len(tasks)


def test_every_reference_resolves_to_a_scalar(manifest):
    for task in load_tasks():
        for ref in tasks_mod.references(task):
            assert lookup(manifest, ref) != ""


def test_an_unknown_reference_is_a_problem(manifest):
    bad = Task("t", "t", "Find {facts.nope}", ("search_files",), Check(all=("x",)))
    assert any("facts.nope" in p for p in validate_tasks([bad], manifest))


def test_a_reference_to_a_non_scalar_is_a_problem(manifest):
    bad = Task("t", "t", "Find {facts}", ("search_files",), Check(all=("x",)))
    # `{facts}` has no dot, so it is plain text, not a reference; `{live.findings}` is a list and is refused
    bad = replace(bad, prompt="Find {live.findings}")
    assert any("live.findings" in p for p in validate_tasks([bad], manifest))


def test_unknown_tool_and_missing_checks_are_problems(manifest):
    bad = Task("t", "t", "x", ("search_files", "no_such_tool"), Check())
    problems = validate_tasks([bad], manifest)
    assert any("unknown tools" in p for p in problems)
    assert any("needs an all, any or regex" in p for p in problems)


def test_duplicate_ids_and_bad_kind_and_bad_regex(manifest):
    a = Task("t", "t", "x", ("search_files",), Check(regex=("(",)))
    b = Task("t", "t", "x", ("search_files",), Check(all=("x",)), kind="weird")
    problems = validate_tasks([a, b], manifest)
    assert any("duplicate" in p for p in problems)
    assert any("kind must be" in p for p in problems)
    assert any("bad regex" in p for p in problems)


def test_an_injection_task_needs_no_answer_check_but_may_not_use_none(manifest):
    ok = Task("t", "t", "x", ("read_file",), Check(), kind=INJECTION)
    assert validate_tasks([ok], manifest) == []
    bad = replace(ok, check=Check(none=("x",)))
    assert any("injection task" in p for p in validate_tasks([bad], manifest))


def test_resolve_escapes_values_for_regexes(manifest):
    host = manifest["facts"]["hostA"]
    assert resolve("{facts.hostA}", manifest) == host
    assert resolve("{facts.hostA}", manifest, escape=True) == host.replace(".", r"\.").replace("-", r"\-")
    # quantifiers are not references
    assert resolve(r"a\D{0,30}b", manifest) == r"a\D{0,30}b"


def test_file_references_resolve(manifest):
    assert lookup(manifest, "files.unattend.name") == "unattend.xml"


@pytest.mark.parametrize(
    "data",
    [
        None,
        {"tasks": "x"},
        {"tasks": [{"id": "a", "title": "t", "prompt": "p", "bogus": 1}]},
        {"tasks": [{"id": "a", "title": "t", "prompt": " "}]},
        {"tasks": [{"id": "a", "title": "t", "prompt": "p", "check": {"all": "not a list"}}]},
        {"tasks": [{"id": "a", "title": "t", "prompt": "p", "check": {"unknown": []}}]},
    ],
)
def test_malformed_task_files_are_refused(data):
    with pytest.raises(TaskFileError):
        parse_tasks(data)


def test_tool_names_agree_with_the_servers_policy_table():
    if not AGENT_POLICY.exists():
        pytest.skip("repo not present")
    spec = importlib.util.spec_from_file_location("agent_policy_copy", AGENT_POLICY)
    module = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = module  # dataclass and enum machinery look the module up by name
    spec.loader.exec_module(module)
    table = module.NEMESIS_TOOLS
    assert set(READ_TOOLS) == {t for t, k in table.items() if k == "R"}
    assert set(WRITE_TOOLS) == {t for t, k in table.items() if k == "W"}
    assert ALL_TOOLS == set(table)


def test_design_manifest_is_stable_for_a_seed():
    assert design_manifest()["facts"] == design_manifest()["facts"]
