"""The agent policy both web-api's MCP server and the agents service apply (common/agent_policy.py): the catalog, the
untrusted-read rule, the output handlers' tools, and AgentPolicy built from a definition's columns as stored."""

import pytest
from common.agent_policy import (
    CONTENT_TOOLS,
    HANDLER_TOOLS,
    NEMESIS_SERVER,
    NEMESIS_TOOLS,
    NO_TOOLS,
    UNTRUSTED_AUTO_TOOLS,
    AgentPolicy,
    WritePolicy,
    agent_policy,
    allowed_tools,
    effective_write_policy,
    handler_tools,
    held_write_policy,
    policy_of_test_run,
    receives_untrusted_content,
    require_approval,
    tool_kind,
)

W = ("triage_finding", "tag_file", "add_transform", "create_finding")


def nemesis(*tools: str) -> list[dict]:
    return [{"server": NEMESIS_SERVER, "tools": list(tools)}]


def policy(tools, builder="none", override=False, write_policy=None) -> AgentPolicy:
    return agent_policy(
        toolsets=nemesis(*tools),
        write_policy=write_policy if write_policy is not None else dict.fromkeys(W, "auto"),
        input_builder=builder,
        allow_auto_after_untrusted_read=override,
    )


# --- the catalog ---


def test_the_catalog():
    assert CONTENT_TOOLS <= set(NEMESIS_TOOLS)
    assert all(NEMESIS_TOOLS[t] == "W" for t in UNTRUSTED_AUTO_TOOLS)
    assert tool_kind("nemesis", "read_file") == "R" and tool_kind("nemesis", "tag_file") == "W"
    assert tool_kind("nemesis", "nope") is None and tool_kind("other", "read_file") is None


# --- the untrusted-read rule ---


def test_no_file_derived_content_keeps_auto():
    assert effective_write_policy(
        tools={("nemesis", t) for t in ("search_files", *W)},
        write_policy=dict.fromkeys(W, "auto"),
        input_builder="none",
        allow_auto_after_untrusted_read=False,
    ) == dict.fromkeys(W, WritePolicy.AUTO)


@pytest.mark.parametrize(
    ("tools", "builder"),
    [
        (("read_file",), "none"),  # a content tool
        (("search_content",), "none"),
        (("get_finding",), "none"),
        (("search_files",), "file_text"),  # an input builder
        (("search_files",), "finding_summary"),
        (("search_files",), "some_builtin_builder"),
        (("search_files",), None),  # unknown: counted as one that carries content
    ],
)
def test_content_turns_auto_into_approve_except_the_additive_writes(tools, builder):
    found = policy((*tools, *W), builder)
    assert found.receives_untrusted_content
    assert dict(found.write_policy) == {
        "triage_finding": WritePolicy.APPROVE,
        "create_finding": WritePolicy.APPROVE,
        "tag_file": WritePolicy.AUTO,
        "add_transform": WritePolicy.AUTO,
    }


def test_the_override_keeps_auto():
    assert dict(policy(("read_file", *W), "file_text", override=True).write_policy) == dict.fromkeys(
        W, WritePolicy.AUTO
    )


def test_the_rule_never_loosens():
    found = policy(
        ("tag_file", "triage_finding", "create_finding"),
        "file_text",
        override=True,
        write_policy={"tag_file": "approve", "triage_finding": "deny", "create_finding": "approve"},
    )
    assert dict(found.write_policy) == {
        "tag_file": WritePolicy.APPROVE,
        "triage_finding": WritePolicy.DENY,
        "create_finding": WritePolicy.APPROVE,
    }


def test_a_write_without_a_policy_or_with_an_unknown_one_is_deny():
    found = policy(("tag_file", "triage_finding", "create_finding"), write_policy={"tag_file": "sometimes"})
    assert dict(found.write_policy) == dict.fromkeys(("tag_file", "triage_finding", "create_finding"), WritePolicy.DENY)
    assert dict(policy(("tag_file",), write_policy=None).write_policy) == {"tag_file": WritePolicy.AUTO}
    assert dict(
        agent_policy(
            toolsets=nemesis("tag_file"),
            write_policy="auto",
            input_builder="none",
            allow_auto_after_untrusted_read=False,
        ).write_policy
    ) == {"tag_file": WritePolicy.DENY}


def test_receives_untrusted_content():
    assert not receives_untrusted_content(input_builder="none", tools={("nemesis", "search_files")})
    assert receives_untrusted_content(input_builder="none", tools={("nemesis", "read_file")})
    assert receives_untrusted_content(input_builder="file_text", tools=set())


# --- AgentPolicy from the stored columns ---


def test_the_allowlist_and_write_policy_for():
    found = policy(("search_files", "read_file", "tag_file", "triage_finding"))
    assert found.tools == {"search_files", "read_file", "tag_file", "triage_finding"}
    assert found.allows("read_file") and not found.allows("search_content")
    assert found.write_policy_for("tag_file") is WritePolicy.AUTO
    assert found.write_policy_for("triage_finding") is WritePolicy.APPROVE  # read_file: untrusted
    assert found.write_policy_for("create_finding") is WritePolicy.DENY  # not in the allowlist
    assert found.write_policy_for("search_files") is WritePolicy.DENY  # not a write tool


def test_only_the_servers_known_tools_make_the_allowlist():
    found = agent_policy(
        toolsets=[
            {"server": "nemesis", "tools": ["search_files", "no_such_tool"]},
            {"server": "elsewhere", "tools": ["tag_file", "read_file"]},
        ],
        write_policy={"tag_file": "auto"},
        input_builder="none",
        allow_auto_after_untrusted_read=False,
    )
    assert found.tools == {"search_files"}
    assert dict(found.write_policy) == {}
    # another server's content tool still counts for the rule (it hands the agent file text all the same)
    assert found.receives_untrusted_content


@pytest.mark.parametrize(
    "toolsets",
    [
        None,
        "nemesis",
        {"server": "nemesis", "tools": ["read_file"]},
        [None, 3, {"server": "nemesis"}],
        [{"server": "nemesis", "tools": "read_file"}],
        [{"server": 1, "tools": ["read_file"]}],
    ],
)
def test_a_malformed_toolsets_column_allows_nothing(toolsets):
    found = agent_policy(
        toolsets=toolsets, write_policy={}, input_builder="none", allow_auto_after_untrusted_read=False
    )
    assert found.tools == frozenset() and dict(found.write_policy) == {}


def test_allowed_tools_takes_rows_and_models():
    class Entry:
        server = "nemesis"
        tools = ("read_file",)

    assert allowed_tools(nemesis("browse")) == {("nemesis", "browse")}
    assert allowed_tools([Entry()]) == {("nemesis", "read_file")}


def test_no_tools():
    assert NO_TOOLS.tools == frozenset() and not NO_TOOLS.allows("search_files")
    assert NO_TOOLS.write_policy_for("tag_file") is WritePolicy.DENY


def test_the_override_must_be_true_not_truthy():
    found = agent_policy(
        toolsets=nemesis("read_file", "triage_finding"),
        write_policy={"triage_finding": "auto"},
        input_builder="none",
        allow_auto_after_untrusted_read=None,
    )
    assert found.write_policy_for("triage_finding") is WritePolicy.APPROVE


# --- an output handler's tools ---


def test_each_handlers_tools_are_nemesis_write_tools():
    assert set(HANDLER_TOOLS) == {"none", "transform", "findings", "triage", "translation", "credential_analysis"}
    for tools in HANDLER_TOOLS.values():
        assert all(tool_kind(NEMESIS_SERVER, tool) == "W" for tool in tools)
    assert handler_tools("credential_analysis") == {"add_transform", "create_finding"}
    assert handler_tools("triage") == {"triage_finding"}


@pytest.mark.parametrize("handler", [None, "none", "no_such_handler", 3, ["triage"]])
def test_no_handler_or_an_unknown_one_has_no_tools(handler):
    assert handler_tools(handler) == frozenset()
    found = agent_policy(
        toolsets=[],
        write_policy={"triage_finding": "auto"},
        input_builder="none",
        allow_auto_after_untrusted_read=False,
        output_handler=handler,
    )
    assert found.tools == frozenset() and found.write_policy_for("triage_finding") is WritePolicy.DENY


def test_a_handlers_tools_are_allowed_with_the_definitions_policy():
    """Allowed for the run's token (the runner never offers them to the model), with the write policy the definition
    gives them, the untrusted-read rule included."""
    found = agent_policy(
        toolsets=[],
        write_policy={"triage_finding": "auto"},
        input_builder="finding_summary",
        allow_auto_after_untrusted_read=True,
        output_handler="triage",
    )
    assert found.tools == {"triage_finding"} and found.write_policy_for("triage_finding") is WritePolicy.AUTO
    reads_files = agent_policy(
        toolsets=[],
        write_policy={"add_transform": "auto", "create_finding": "auto"},
        input_builder="file_text",
        allow_auto_after_untrusted_read=False,
        output_handler="credential_analysis",
    )
    assert reads_files.write_policy_for("add_transform") is WritePolicy.AUTO  # additive: stays auto
    assert reads_files.write_policy_for("create_finding") is WritePolicy.APPROVE  # the untrusted-read rule
    no_policy = agent_policy(
        toolsets=[],
        write_policy={},
        input_builder="none",
        allow_auto_after_untrusted_read=False,
        output_handler="transform",
    )
    assert no_policy.allows("add_transform") and no_policy.write_policy_for("add_transform") is WritePolicy.DENY


def test_a_handlers_tools_join_the_toolsets():
    found = agent_policy(
        toolsets=nemesis("read_file", "tag_file"),
        write_policy={"tag_file": "auto", "add_transform": "approve"},
        input_builder="none",
        allow_auto_after_untrusted_read=False,
        output_handler="transform",
    )
    assert found.tools == {"read_file", "tag_file", "add_transform"}
    assert found.write_policy_for("add_transform") is WritePolicy.APPROVE


def test_run_agent_is_a_write_and_returns_content_so_an_agent_with_it_reads_untrusted_text():
    """run_agent returns another agent's output, which may quote file content: an agent that may call it keeps `auto`
    only on the additive writes, run_agent's own `auto` included, unless its definition sets the override."""
    assert NEMESIS_TOOLS["run_agent"] == "W" and "run_agent" in CONTENT_TOOLS
    tools = {("nemesis", "run_agent"), ("nemesis", "tag_file"), ("nemesis", "create_finding")}
    assert receives_untrusted_content(input_builder="none", tools=tools)
    wanted = {"run_agent": "auto", "tag_file": "auto", "create_finding": "auto"}
    assert effective_write_policy(
        tools=tools, write_policy=wanted, input_builder="none", allow_auto_after_untrusted_read=False
    ) == {"run_agent": WritePolicy.APPROVE, "tag_file": WritePolicy.AUTO, "create_finding": WritePolicy.APPROVE}
    assert effective_write_policy(
        tools=tools, write_policy=wanted, input_builder="none", allow_auto_after_untrusted_read=True
    ) == dict.fromkeys(wanted, WritePolicy.AUTO)


# --- test runs: no write auto ------------------------------------------------------------------------------------


def test_require_approval_turns_auto_into_approve_and_keeps_approve_deny_and_the_allowlist():
    base = policy(
        ("search_files", "tag_file", "create_finding", "triage_finding"),
        write_policy={"tag_file": "auto", "create_finding": "approve", "triage_finding": "deny"},
    )
    held = require_approval(base)
    assert held.tools == base.tools
    assert dict(held.write_policy) == {
        "tag_file": WritePolicy.APPROVE,
        "create_finding": WritePolicy.APPROVE,
        "triage_finding": WritePolicy.DENY,
    }


def test_a_test_runs_policy_comes_from_its_snapshot_with_its_handlers_tools_held_too():
    snapshot = {
        "toolsets": nemesis("search_files", "tag_file", "create_finding", "triage_finding"),
        "write_policy": {"tag_file": "auto", "add_transform": "auto", "create_finding": "approve"},
        "input_builder": "none",
        "allow_auto_after_untrusted_read": True,
        "output_handler": "transform",
    }
    found = policy_of_test_run(snapshot)
    assert found.tools == {"search_files", "tag_file", "create_finding", "triage_finding", "add_transform"}
    assert dict(found.write_policy) == {
        "tag_file": WritePolicy.APPROVE,
        "add_transform": WritePolicy.APPROVE,
        "create_finding": WritePolicy.APPROVE,
        "triage_finding": WritePolicy.DENY,  # no policy: deny, as for the agent itself
    }


@pytest.mark.parametrize("snapshot", [None, [], "x", 3])
def test_a_test_run_without_a_snapshot_shaped_like_a_definition_gets_nothing(snapshot):
    assert policy_of_test_run(snapshot) is NO_TOOLS


def test_a_test_runs_snapshot_cannot_add_tools_outside_the_catalog():
    found = policy_of_test_run({"toolsets": nemesis("search_files", "drop_everything"), "write_policy": {}})
    assert found.tools == {"search_files"}


def test_held_write_policy_names_only_write_tools_and_never_auto():
    tools = {
        (NEMESIS_SERVER, "search_files"),
        (NEMESIS_SERVER, "tag_file"),
        (NEMESIS_SERVER, "create_finding"),
        (NEMESIS_SERVER, "triage_finding"),
        ("other", "add_transform"),
    }
    policies = {"tag_file": "auto", "create_finding": "deny", "triage_finding": "approve", "search_files": "auto"}
    assert held_write_policy(tools=tools, write_policy=policies) == {
        "tag_file": WritePolicy.APPROVE,
        "create_finding": WritePolicy.DENY,
        "triage_finding": WritePolicy.APPROVE,
    }
    assert held_write_policy(tools=tools, write_policy=None) == {
        "tag_file": WritePolicy.DENY,
        "create_finding": WritePolicy.DENY,
        "triage_finding": WritePolicy.DENY,
    }
