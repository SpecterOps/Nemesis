"""Which MCP tools a caller may see and call, and what happens to a write (the permissions are listed in docs/mcp.md).

Every tool needs the existing Nemesis permission its REST route or Hasura permission uses, so MCP never grants more
than the rest of the product. A tool the caller holds the permission for in no project is left out of `tools/list`
and refused if called anyway (server.py does both, from this table). Permissions are held per project, through
grants (with the tool switched on there): a read reaches the projects where the caller holds it, a write the one
project it names, where the caller must hold it (actions.check_project).

Writes go through two decision points, in this order:

- permission (TOOLS, may_call, then actions.check_project in the call's project): may this caller make this write?
  Row-level security decides whether the objects it names are in the caller's projects (the write tool looks them
  up as the caller);
- policy (resolve): for a write the caller may make, `auto` (run it now), `approve` (queue it for a person) or `deny`
  (refuse it). A policy can hold back a write the caller may make; it never allows one the caller may not.

A caller sees a write tool when it may call it and its policy is not `deny` (visible_tools).

Agent runs (a Caller with agent_run_id, caller.py) are narrowed further by their agent's definition, as
common.agent_policy reads it (the same code the agents service checks definitions with): a tool outside the agent's
allowlist is neither listed nor callable, whatever the run's principal holds (allowlisted, may_use), and a write's
policy is the definition's for that tool after the untrusted-read rule, never more than the run's principal may do.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from common.agent_policy import WritePolicy
from common.auth.permissions import Permission
from common.auth.principal import Principal
from web_api.mcp.caller import Caller


class ToolKind(StrEnum):
    READ = "R"
    WRITE = "W"


class Policy(StrEnum):
    """What happens to a write the caller is allowed to make."""

    AUTO = "auto"  # runs at once
    APPROVE = "approve"  # waits for a person to approve or reject it
    DENY = "deny"  # refused


@dataclass(frozen=True)
class ToolPolicy:
    """What calling a tool takes: every permission in PERMISSIONS (none: any signed-in caller). WITH_WRITES: the tool
    goes with the write tools (get_action): like them, it is open to outside clients only while write tools are enabled
    (MCP_ENABLE_WRITE_TOOLS), and to agent runs always (server.NemesisMcp.open_to)."""

    kind: ToolKind
    permissions: frozenset[Permission]
    with_writes: bool = False

    def allows(self, principal: Principal) -> bool:
        return all(principal.has(permission) for permission in self.permissions)


def _read(*permissions: Permission) -> ToolPolicy:
    return ToolPolicy(ToolKind.READ, frozenset(permissions))


def _write(permission: Permission) -> ToolPolicy:
    return ToolPolicy(ToolKind.WRITE, frozenset({permission}))


# A tool can only be registered once it has an entry here (server.py), so a tool can't ship without stating
# who may call it. Each tool needs the permission its REST route or GraphQL table needs (docs/mcp.md):
# - a read tool is listed and callable while the caller holds its permissions in at least one project; what it reads
#   spans every project where they do, row-level security keeping each row to its own project and permission;
# - a write tool likewise, and each call then needs the permission in the one project it writes to
#   (actions.check_project).
# Finer checks inside a tool (findings sections, the credential kinds of search_extracted_data) are the tool's own.
TOOLS: dict[str, ToolPolicy] = {
    "get_overview": _read(Permission.FILES_LIST),
    "get_reference": _read(Permission.FILES_LIST),
    "browse": _read(Permission.FILES_LIST),
    "search_files": _read(Permission.FILES_LIST),
    "search_content": _read(Permission.FILES_VIEW),  # files' text, as the document search
    "get_file": _read(Permission.FILES_LIST),  # its enrichments and transforms only where files:View is held (RLS)
    "read_file": _read(Permission.FILES_VIEW),  # a file's content, as GET /files/{object_id}
    "get_enrichment": _read(Permission.FILES_VIEW),
    "search_findings": _read(Permission.FINDINGS_LIST),
    "get_finding": _read(Permission.FINDINGS_VIEW),
    "search_extracted_data": _read(Permission.FILES_VIEW),
    # Any signed-in caller, for its own actions only (actions.py); there are no actions without write tools
    "get_action": ToolPolicy(ToolKind.READ, frozenset(), with_writes=True),
    "create_finding": _write(Permission.FINDINGS_CREATE),
    "triage_finding": _write(Permission.FINDINGS_TRIAGE),
    "tag_file": _write(Permission.FILES_TAG),
    "add_transform": _write(Permission.FILES_ADD_TRANSFORM),
    "run_enrichment": _write(Permission.FILES_RUN_ENRICHMENT),  # as POST /enrichments/{enrichment_name}
    "submit_dpapi_credential": _write(Permission.CREDENTIALS_SUBMIT_DPAPI),  # as POST /dpapi/credentials
    "start_decompile": _write(Permission.FILES_RUN_ENRICHMENT),  # as POST /decompile
    # Registered while the LLM services are configured (NEMESIS_LLM). The agents service also checks the target
    # agent's own run_permission (and what its writes need) in the run's project, as for POST /agents/{name}/runs
    "run_agent": _write(Permission.ASSISTANTS_RUN_ANALYSIS),
}

# What an outside client's write does under MCP_EXTERNAL_WRITE_POLICY=default, per tool. The rule for a new write
# tool: `auto` only if it is additive (it hides and overwrites nothing an analyst sees), starts no work and spends
# nothing; otherwise `approve`. A write tool without an entry here can't be registered (server.py), and resolve()
# refuses it whatever the setting: never `auto` by omission.
EXTERNAL_DEFAULTS: dict[str, Policy] = {
    "tag_file": Policy.AUTO,  # adding; a call that removes tags is approve (its Prepared.floor, resolve)
    "add_transform": Policy.AUTO,
    "triage_finding": Policy.APPROVE,  # hides findings from analysts (false_positive)
    "create_finding": Policy.APPROVE,  # analyst-visible, and can start a triage run that spends inference budget
    "run_enrichment": Policy.APPROVE,  # starts work, can overwrite results
    "start_decompile": Policy.APPROVE,  # starts work
    "submit_dpapi_credential": Policy.APPROVE,  # starts work with a secret
    "run_agent": Policy.APPROVE,  # spends inference budget
}


def policy_for(name: str) -> ToolPolicy:
    """The tool's entry in TOOLS; KeyError for a tool that has none."""
    return TOOLS[name]


def may_call(principal: Principal | None, name: str) -> bool:
    """Whether PRINCIPAL may call the tool NAME: its permissions allow it. Nobody may call a tool without an entry,
    and nobody calls anything without being signed in. (Whether a write the caller may make runs, waits or is
    refused is resolve's answer, asked after this one.)"""
    policy = TOOLS.get(name)
    return principal is not None and policy is not None and policy.allows(principal)


def _is_agent(caller: Caller) -> bool:
    """Whether CALLER is (or claims to be) an agent: what the agent's definition allows applies to it."""
    return caller.is_agent_run or caller.agent_name is not None or caller.agent_policy is not None


def allowlisted(caller: Caller | None, name: str) -> bool:
    """Whether CALLER's agent definition lets it use the tool NAME: always for an outside client; for an agent run,
    only a tool in its allowlist (Caller.agent_policy), and nothing for one without a policy or a run."""
    if caller is None:
        return False
    if not _is_agent(caller):
        return True
    return caller.is_agent_run and caller.agent_policy is not None and caller.agent_policy.allows(name)


def may_use(caller: Caller | None, name: str) -> bool:
    """Whether CALLER may call the tool NAME: its principal may (may_call) and, for an agent run, the tool is in the
    agent's allowlist. A call that fails this is refused as an unknown tool would be (server.py)."""
    return caller is not None and may_call(caller.principal, name) and allowlisted(caller, name)


def _external_write_policy() -> str:
    """MCP_EXTERNAL_WRITE_POLICY (validated at startup: default, approve or auto)."""
    from web_api.settings import get_settings  # noqa: PLC0415  (settings are read when asked, not at import)

    return get_settings().mcp_external_write_policy


# Least to most strict: a combination of two policies takes the later one
_STRICTNESS = (Policy.AUTO, Policy.APPROVE, Policy.DENY)


def stricter(policy: Policy, floor: Policy | None) -> Policy:
    """The stricter of POLICY and FLOOR (deny > approve > auto); POLICY when FLOOR is None. A floor only ever makes a
    write wait or be refused: it never turns approve into auto, or deny into anything else."""
    if floor is None:
        return policy
    return max(policy, floor, key=_STRICTNESS.index)


def resolve(caller: Caller | None, tool: str, *, floor: Policy | None = None) -> Policy:
    """What happens to CALLER's call of the write tool TOOL: AUTO, APPROVE or DENY. Fails closed: anything this
    doesn't know (no caller, not a write tool, a tool without an EXTERNAL_DEFAULTS entry, a setting it doesn't
    recognise) is DENY.

    Permission first: a caller without the tool's permission is DENY here too, so a policy never allows a write the
    caller may not make.

    FLOOR: the call's own minimum (actions.Prepared.floor; tag_file's removing call is APPROVE). It is part of the
    per-tool defaults, so it applies under MCP_EXTERNAL_WRITE_POLICY=default only, and only ever makes the policy
    stricter (stricter()).

    - Outside clients (a user or service account with its own token): MCP_EXTERNAL_WRITE_POLICY. `default` takes the
      tool's EXTERNAL_DEFAULTS entry made stricter by FLOOR, `approve` queues every write, `auto` runs every write at
      once.
    - Agent runs: the effective write policy of the agent's definition for TOOL (Caller.agent_policy:
      common.agent_policy, so `approve` instead of `auto` after reading file content, except for the additive writes,
      unless the definition sets allow_auto_after_untrusted_read), made stricter by FLOOR: a tag_file call that
      removes tags waits for a person even for an agent with tag_file `auto`. A tool outside the allowlist, or a run
      without a policy, is DENY. MCP_EXTERNAL_WRITE_POLICY does not apply to agents.
    """
    if caller is None:
        return Policy.DENY
    entry = TOOLS.get(tool)
    if entry is None or entry.kind is not ToolKind.WRITE or not entry.allows(caller.principal):
        return Policy.DENY
    if _is_agent(caller):
        if not allowlisted(caller, tool) or caller.agent_policy is None:
            return Policy.DENY
        return stricter(_from_agent(caller.agent_policy.write_policy_for(tool)), floor)
    default = EXTERNAL_DEFAULTS.get(tool)
    if default is None:
        return Policy.DENY
    setting = _external_write_policy()
    if setting == "default":
        return stricter(default, floor)
    if setting == "approve":
        return Policy.APPROVE
    if setting == "auto":
        return Policy.AUTO
    return Policy.DENY


def _from_agent(policy: WritePolicy) -> Policy:
    """An agent definition's write policy as this module's (the same three values)."""
    return Policy(policy.value)


def visible(caller: Caller | None, name: str) -> bool:
    """Whether CALLER sees the tool NAME in its tool list: it may call it (may_use: for an agent run, it is in the
    allowlist too) and, for a write tool, its policy for it is not DENY."""
    if caller is None or not may_use(caller, name):
        return False
    return TOOLS[name].kind is not ToolKind.WRITE or resolve(caller, name) is not Policy.DENY


def visible_tools(caller: Caller | Principal | None, registered: Iterable[str]) -> set[str]:
    """The tools of REGISTERED that CALLER sees (a bare Principal is an outside client)."""
    who = Caller(principal=caller) if isinstance(caller, Principal) else caller
    return {name for name in registered if visible(who, name)}
