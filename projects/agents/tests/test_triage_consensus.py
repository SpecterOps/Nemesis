"""check_triage_consensus counts only the built-in triage agent's decisions: automated entries without an action_id.
Triage written through the MCP server (automated, with the action_id of its MCP action) must not count, so a model
steered by file text can't spread a decision to a file's other findings.

The fake Hasura below evaluates the query's own `where` on the triage entries (the operators it uses: _eq and
_is_null), so these tests check what the query asks for, not a copy of it."""

from typing import Any

import pytest
from agents.helpers import check_triage_consensus
from graphql import ArgumentNode, FieldNode, ObjectValueNode, visit
from graphql.language import Visitor
from graphql.utilities import value_from_ast_untyped

OBJECT_ID = "11111111-1111-1111-1111-111111111111"


def agent(value: str) -> dict[str, Any]:
    """An entry of the built-in triage agent (Hasura, no action)."""
    return {"value": value, "automated": True, "action_id": None}


def mcp(value: str, action_id: int = 7) -> dict[str, Any]:
    """An entry written by the MCP server's triage_finding for an outside client."""
    return {"value": value, "automated": True, "action_id": action_id}


def human(value: str) -> dict[str, Any]:
    return {"value": value, "automated": False, "action_id": None}


def _matches(entry: dict[str, Any], where: dict[str, Any]) -> bool:
    for column, ops in where.items():
        for op, operand in ops.items():
            if op == "_eq":
                if entry[column] != operand:
                    return False
            elif op == "_is_null":
                if (entry[column] is None) != operand:
                    return False
            else:
                raise AssertionError(f"operator {op} not handled by the fake")
    return True


class FakeHasura:
    def __init__(self, findings: list[list[dict[str, Any]]]):
        self.findings = findings  # each finding's triage entries, newest first
        self.where: dict[str, Any] | None = None

    def execute(self, document, variable_values):
        assert variable_values == {"object_id": OBJECT_ID}
        found: dict[str, Any] = {}

        class Where(Visitor):
            def enter_field(self, node: FieldNode, *_args):
                if node.name.value == "finding_triage_histories":
                    for arg in node.arguments:
                        if isinstance(arg, ArgumentNode) and arg.name.value == "where":
                            assert isinstance(arg.value, ObjectValueNode)
                            found["where"] = value_from_ast_untyped(arg.value)

        visit(document, Where())
        assert "where" in found, "the query must filter the triage entries"
        self.where = found["where"]
        return {
            "findings": [
                {"finding_id": n, "finding_triage_histories": [{"value": e["value"]} for e in entries
                                                                if _matches(e, found["where"])]}
                for n, entries in enumerate(self.findings, start=1)
            ]
        }  # fmt: skip


def test_the_built_in_agents_decisions_reach_consensus():
    session = FakeHasura([[agent("false_positive")]] * 3)
    assert check_triage_consensus(session, OBJECT_ID) == {
        "has_consensus": True,
        "decision": "false_positive",
        "count": 3,
    }


def test_mcp_triage_never_counts():
    session = FakeHasura([[mcp("false_positive")]] * 3)
    assert check_triage_consensus(session, OBJECT_ID) is None
    assert session.where == {"automated": {"_eq": True}, "action_id": {"_is_null": True}}


def test_mcp_triage_does_not_tip_the_built_in_agents_count_over_the_threshold():
    session = FakeHasura([[agent("true_positive")], [agent("true_positive")], [mcp("true_positive")]])
    assert check_triage_consensus(session, OBJECT_ID) is None


def test_a_newer_mcp_entry_does_not_hide_the_agents_own_decision():
    """The MCP entry is left out, so the agent's own entry on that finding is the one that counts."""
    session = FakeHasura([[mcp("true_positive"), agent("false_positive")]] * 3)
    assert check_triage_consensus(session, OBJECT_ID)["decision"] == "false_positive"


@pytest.mark.parametrize("entries", [[human("false_positive")] * 3, []])
def test_people_and_untriaged_findings_never_count(entries):
    assert check_triage_consensus(FakeHasura([[e] for e in entries]), OBJECT_ID) is None


def test_a_failed_query_is_no_consensus():
    class Broken:
        def execute(self, document, variable_values):
            raise ConnectionError("hasura is down")

    assert check_triage_consensus(Broken(), OBJECT_ID) is None
