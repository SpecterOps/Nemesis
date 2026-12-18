"""What an agent may do through the MCP servers its definition names: the one copy both sides use.

The agents service checks a definition against this when it is saved and shows the effective write policy in the
editor; web-api's MCP server (web_api/mcp/policy.py) applies it to every call an agent run makes with its delegated
token. Both import it from here, so they can't disagree.

- The catalog: the MCP servers a definition may name and their tools, each read (R) or write (W). v1 has one server,
  `nemesis` (web-api's MCP server); NEMESIS_TOOLS is a copy of its TOOLS table, kept in step by web-api's
  tests/mcp/test_mcp_agent_policy.py.
- The untrusted-read rule (agents_rework.md §9, mcp_rewrite.md §2.1): an agent that receives file-derived content (a
  content-returning tool in its allowlist, or any input builder but `none`) keeps `auto` only on the additive writes
  (UNTRUSTED_AUTO_TOOLS); every other `auto` becomes `approve`, unless its definition sets
  allow_auto_after_untrusted_read. A write tool in the allowlist without a policy, or with one this doesn't know,
  is `deny`.
- The handler tools (HANDLER_TOOLS): the write tools each output handler of the agents service writes with, by the
  handler's name. A run's token may call them whatever the definition's toolsets name (the agents service never offers
  them to the model, which sees only its toolsets); their write policy is the definition's write_policy, as for any
  write tool, so a definition needs a policy for each of them.
- AgentPolicy: one definition's allowlist on one server (its toolsets and its output handler's tools) and the
  effective policy of each write tool in it, built from the definition's columns as stored (agent_policy), so a row
  that no longer parses still yields a policy that allows nothing it doesn't name.
- Test runs (TEST_TRIGGER): an editor's draft run once with its write policy, `auto` made `approve` and `deny` kept
  (require_approval, policy_of_test_run): web-api takes a test run's policy from the run's snapshot, never from the stored definition.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal

ToolKind = Literal["R", "W"]

NEMESIS_SERVER = "nemesis"

NEMESIS_TOOLS: dict[str, ToolKind] = {
    "get_overview": "R",
    "get_reference": "R",
    "browse": "R",
    "search_files": "R",
    "search_content": "R",
    "get_file": "R",
    "read_file": "R",
    "get_enrichment": "R",
    "search_findings": "R",
    "get_finding": "R",
    "search_extracted_data": "R",
    "get_action": "R",
    "create_finding": "W",
    "triage_finding": "W",
    "tag_file": "W",
    "add_transform": "W",
    "run_enrichment": "W",
    "submit_dpapi_credential": "W",
    "start_decompile": "W",
    "run_agent": "W",
}

# Server name -> its tools. Every toolset entry of a definition names one of these servers.
MCP_SERVERS: dict[str, dict[str, ToolKind]] = {NEMESIS_SERVER: NEMESIS_TOOLS}

# Tools that return file-derived content (D12, agents_rework.md §9): an agent with any of them receives untrusted text.
# run_agent counts: it returns another agent's output, which can carry text that agent read from files
CONTENT_TOOLS: frozenset[str] = frozenset(
    {"read_file", "search_content", "get_enrichment", "get_finding", "search_extracted_data", "run_agent"}
)

# Additive writes that stay `auto` for an agent that receives file-derived content (agents_rework.md §9)
UNTRUSTED_AUTO_TOOLS: frozenset[str] = frozenset({"tag_file", "add_transform"})

# The input builder that hands the agent nothing: every other one carries text from files or findings
NO_INPUT_BUILDER = "none"


# The tools each output handler writes with (agents/hooks.py and agents/builtin/hooks.py; the agents service's tests
# check every registered handler has an entry). An unknown handler writes with nothing.
HANDLER_TOOLS: dict[str, frozenset[str]] = {
    "none": frozenset(),
    "transform": frozenset({"add_transform"}),
    "findings": frozenset({"create_finding"}),
    "triage": frozenset({"triage_finding"}),
    "translation": frozenset({"add_transform"}),
    "credential_analysis": frozenset({"add_transform", "create_finding"}),
}


def handler_tools(output_handler: Any) -> frozenset[str]:
    """The tools (on the `nemesis` server) the output handler OUTPUT_HANDLER writes with; none for an unknown one."""
    return HANDLER_TOOLS.get(output_handler, frozenset()) if isinstance(output_handler, str) else frozenset()


class WritePolicy(StrEnum):
    AUTO = "auto"  # runs at once
    APPROVE = "approve"  # waits for a person
    DENY = "deny"  # refused


def tool_kind(server: str, tool: str) -> ToolKind | None:
    """The kind of SERVER's TOOL, or None when either is unknown."""
    return MCP_SERVERS.get(server, {}).get(tool)


def allowed_tools(toolsets: Any) -> set[tuple[str, str]]:
    """The (server, tool) pairs of TOOLSETS: the `toolsets` column as stored (a list of {"server", "tools"}) or as
    the agents service's models (objects with .server and .tools). Anything not shaped like that adds nothing."""
    pairs: set[tuple[str, str]] = set()
    if not isinstance(toolsets, list | tuple):
        return pairs
    for entry in toolsets:
        if isinstance(entry, Mapping):
            server, tools = entry.get("server"), entry.get("tools")
        else:
            server, tools = getattr(entry, "server", None), getattr(entry, "tools", None)
        if not isinstance(server, str) or not isinstance(tools, list | tuple):
            continue
        pairs.update((server, tool) for tool in tools if isinstance(tool, str))
    return pairs


def receives_untrusted_content(*, input_builder: str | None, tools: Iterable[tuple[str, str]]) -> bool:
    """Whether an agent receives file-derived content (D12): a content-returning tool among TOOLS ((server, tool)
    pairs), or an INPUT_BUILDER other than `none` (an unknown or missing one counts as one that does)."""
    return input_builder != NO_INPUT_BUILDER or any(tool in CONTENT_TOOLS for _, tool in tools)


def _policy(value: Any) -> WritePolicy:
    try:
        return WritePolicy(value)
    except ValueError:
        return WritePolicy.DENY


def effective_write_policy(
    *,
    tools: Iterable[tuple[str, str]],
    write_policy: Mapping[str, Any] | None,
    input_builder: str | None,
    allow_auto_after_untrusted_read: bool,
) -> dict[str, WritePolicy]:
    """The policy each write tool among TOOLS ((server, tool) pairs) gets, by tool name: WRITE_POLICY's, `deny` when
    it has none or one this doesn't know, and `approve` instead of `auto` for any write but UNTRUSTED_AUTO_TOOLS when
    the agent receives file-derived content, unless ALLOW_AUTO_AFTER_UNTRUSTED_READ."""
    pairs = set(tools)
    untrusted = (
        receives_untrusted_content(input_builder=input_builder, tools=pairs) and not allow_auto_after_untrusted_read
    )
    requested = write_policy if isinstance(write_policy, Mapping) else {}
    result: dict[str, WritePolicy] = {}
    for server, tool in sorted(pairs):
        if tool_kind(server, tool) != "W":
            continue
        policy = _policy(requested.get(tool))
        if untrusted and policy is WritePolicy.AUTO and tool not in UNTRUSTED_AUTO_TOOLS:
            policy = WritePolicy.APPROVE
        result[tool] = policy
    return result


@dataclass(frozen=True)
class AgentPolicy:
    """What one agent may do on one MCP server: TOOLS, its allowlist there (read and write tools, by name), and
    WRITE_POLICY, the effective policy of each write tool in it. A tool not in TOOLS may not be called; a write tool
    without an entry in WRITE_POLICY is `deny`."""

    tools: frozenset[str] = frozenset()
    write_policy: Mapping[str, WritePolicy] = field(default_factory=dict)
    receives_untrusted_content: bool = False

    def allows(self, tool: str) -> bool:
        return tool in self.tools

    def write_policy_for(self, tool: str) -> WritePolicy:
        """The effective policy of the write tool TOOL; `deny` when it isn't in the allowlist."""
        if tool not in self.tools:
            return WritePolicy.DENY
        return self.write_policy.get(tool, WritePolicy.DENY)


# An agent run whose definition gave nothing: no tools
NO_TOOLS = AgentPolicy()

# The trigger_type of a test run: an editor's draft definition run once, acting as the editor, as the agent would run
# except that no write runs without a person's approval: `auto` becomes `approve`, `deny` stays (policy_of_test_run). Its agent_runs row carries the draft (with the forced policies) as its
# snapshot, and web-api reads the run's policy from that snapshot instead of the stored definition of the same name
TEST_TRIGGER = "test"


def _held(policy: WritePolicy) -> WritePolicy:
    return WritePolicy.APPROVE if policy is WritePolicy.AUTO else policy


def require_approval(policy: AgentPolicy) -> AgentPolicy:
    """POLICY with every `auto` write tool set to `approve`; `approve` and `deny` stay: a test run's writes all wait
    for a person, and a denied tool is refused as for the agent itself. Its allowlist and read tools are kept."""
    return AgentPolicy(
        tools=policy.tools,
        write_policy={tool: _held(p) for tool, p in policy.write_policy.items()},
        receives_untrusted_content=policy.receives_untrusted_content,
    )


def policy_of_test_run(snapshot: Any) -> AgentPolicy:
    """The policy of a test run on the `nemesis` server, from its definition snapshot (the draft as stored on the run):
    the draft's allowlist and its output handler's tools, with the draft's write policy (after the untrusted-read rule,
    the override off) and every `auto` among them `approve`; `deny`, or no policy, stays `deny`. Anything not shaped
    like a definition allows nothing."""
    if not isinstance(snapshot, Mapping):
        return NO_TOOLS
    policy = agent_policy(
        toolsets=snapshot.get("toolsets"),
        write_policy=snapshot.get("write_policy"),
        input_builder=snapshot.get("input_builder"),
        allow_auto_after_untrusted_read=False,
        output_handler=snapshot.get("output_handler"),
    )
    return require_approval(policy)


def held_write_policy(
    *, tools: Iterable[tuple[str, str]], write_policy: Mapping[str, Any] | None
) -> dict[str, WritePolicy]:
    """What a test run's snapshot stores for each write tool among TOOLS ((server, tool) pairs), by name: WRITE_POLICY's,
    `approve` instead of `auto`, `deny` when it has none or one this doesn't know."""
    requested = write_policy if isinstance(write_policy, Mapping) else {}
    return {
        tool: _held(_policy(requested.get(tool)))
        for server, tool in sorted(set(tools))
        if tool_kind(server, tool) == "W"
    }


def agent_policy(
    *,
    toolsets: Any,
    write_policy: Any,
    input_builder: str | None,
    allow_auto_after_untrusted_read: bool | None,
    output_handler: Any = None,
    server: str = NEMESIS_SERVER,
) -> AgentPolicy:
    """The AgentPolicy on SERVER of a definition with these columns (as stored, or as the agents service's models).
    The allowlist is SERVER's entries of TOOLSETS plus the tools OUTPUT_HANDLER writes with (HANDLER_TOOLS, on the
    `nemesis` server), and only tools the catalog knows on it; the untrusted-read rule counts the content tools of
    every entry."""
    pairs = allowed_tools(toolsets) | {(NEMESIS_SERVER, tool) for tool in handler_tools(output_handler)}
    effective = effective_write_policy(
        tools=pairs,
        write_policy=write_policy if isinstance(write_policy, Mapping) else None,
        input_builder=input_builder,
        allow_auto_after_untrusted_read=allow_auto_after_untrusted_read is True,
    )
    tools = frozenset(tool for s, tool in pairs if s == server and tool_kind(s, tool) is not None)
    return AgentPolicy(
        tools=tools,
        write_policy={tool: policy for tool, policy in effective.items() if tool in tools},
        receives_untrusted_content=receives_untrusted_content(input_builder=input_builder, tools=pairs),
    )
