"""Which MCP tools a caller may see and call, and what happens to a write (the permissions are listed in docs/mcp.md).

Every tool needs the existing Nemesis permission its REST route or Hasura permission uses, so MCP never grants more
than the rest of the product. A tool the caller lacks a permission for is left out of `tools/list` and refused if
called anyway (server.py does both, from this table).

Writes go through two decision points, in this order:

- permission (TOOLS, may_call): may this caller make this write at all? Row-level security then decides whether the
  objects it names are in the caller's projects (the write tool looks them up as the caller);
- policy (resolve): for a write the caller may make, `auto` (run it now), `approve` (queue it for a person) or `deny`
  (refuse it). A policy can hold back a write the caller may make; it never allows one the caller may not.

A caller sees a write tool when it may call it and its policy is not `deny` (visible_tools).
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum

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
    """What calling a tool takes: every permission in PERMISSIONS (none: any signed-in caller), and CONDITION when
    the tool has one (something about the caller that isn't a permission). WITH_WRITES: the tool exists only while
    write tools are enabled (MCP_ENABLE_WRITE_TOOLS), like the write tools themselves (get_action)."""

    kind: ToolKind
    permissions: frozenset[Permission]
    condition: Callable[[Principal], bool] | None = None
    with_writes: bool = False

    def allows(self, principal: Principal) -> bool:
        return all(principal.has(permission) for permission in self.permissions) and (
            self.condition is None or self.condition(principal)
        )


def _read(*permissions: Permission) -> ToolPolicy:
    return ToolPolicy(ToolKind.READ, frozenset(permissions))


def _write(permission: Permission) -> ToolPolicy:
    return ToolPolicy(ToolKind.WRITE, frozenset({permission}))


def _no_project_limit(principal: Principal) -> bool:
    """The caller's token is not limited to some projects. (The active project doesn't count: it narrows what a
    request reads by choice, and run_readonly_sql says it ignores it.)"""
    return principal.token_projects is None


# run_readonly_sql reads every project: mcp_readonly's row-level security policies don't look at the caller, and
# SQL the caller writes could change the settings that name the caller anyway. So it is only for callers who may
# read everything it can: every project (projects:AccessAll and a token with no project limit) and every kind of
# table it reads (files, findings, the browser credential tables).
RUN_SQL = ToolPolicy(
    ToolKind.READ,
    frozenset(
        {
            Permission.MCP_RUN_SQL,
            Permission.FILES_READ,
            Permission.FINDINGS_READ,
            Permission.CREDENTIALS_READ,
            Permission.PROJECTS_ACCESS_ALL,
        }
    ),
    _no_project_limit,
)

# A tool can only be registered once it has an entry here (server.py), so a tool can't ship without stating
# who may call it. Finer checks inside a tool (findings sections, the credential kinds of search_extracted_data)
# are the tool's own.
TOOLS: dict[str, ToolPolicy] = {
    "get_overview": _read(Permission.FILES_READ),
    "get_reference": _read(Permission.FILES_READ),
    "browse": _read(Permission.FILES_READ),
    "search_files": _read(Permission.FILES_READ),
    "search_content": _read(Permission.FILES_READ),
    "get_file": _read(Permission.FILES_READ),
    "read_file": _read(Permission.FILES_READ),
    "get_enrichment": _read(Permission.FILES_READ),
    "search_findings": _read(Permission.FINDINGS_READ),
    "get_finding": _read(Permission.FINDINGS_READ),
    "search_extracted_data": _read(Permission.FILES_READ),
    "run_readonly_sql": RUN_SQL,
    # Any signed-in caller, for its own actions only (actions.py); there are no actions without write tools
    "get_action": ToolPolicy(ToolKind.READ, frozenset(), with_writes=True),
    "create_finding": _write(Permission.FINDINGS_CREATE),
    "triage_finding": _write(Permission.FINDINGS_TRIAGE),
    "tag_file": _write(Permission.FILES_ANNOTATE),
    "add_transform": _write(Permission.TRANSFORMS_CREATE),
    "run_enrichment": _write(Permission.ENRICHMENTS_RUN),  # as POST /enrichments/{enrichment_name}
    "submit_dpapi_credential": _write(Permission.CREDENTIALS_SUBMIT),  # as POST /dpapi/credentials
    "start_decompile": _write(Permission.ENRICHMENTS_RUN),  # as POST /decompile
}

# The write tools' entries, added to TOOLS as each tool is built (one permission each):
#   triage_finding: findings:Triage     tag_file: files:Annotate     add_transform: transforms:Create
#   create_finding: findings:Create     run_enrichment, start_decompile: enrichments:Run
#   submit_dpapi_credential: credentials:Submit     run_agent: agents:Run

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
    - Agent runs: DENY. No agent calls this server yet; their policy will come from the agent's definition (its
      allowlist, and `approve` at most after reading file content unless the definition says otherwise), resolved
      here behind the same function.
    """
    if caller is None:
        return Policy.DENY
    entry = TOOLS.get(tool)
    if entry is None or entry.kind is not ToolKind.WRITE or not entry.allows(caller.principal):
        return Policy.DENY
    if caller.is_agent_run or caller.agent_name is not None:
        return Policy.DENY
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


def may_run_sql(principal: Principal | None) -> bool:
    """Whether PRINCIPAL may call run_readonly_sql: the one test for it, used by the tool and the schema topic."""
    return may_call(principal, "run_readonly_sql")


def visible(caller: Caller | None, name: str) -> bool:
    """Whether CALLER sees the tool NAME in its tool list: it may call it and, for a write tool, its policy for it is
    not DENY."""
    if caller is None or not may_call(caller.principal, name):
        return False
    return TOOLS[name].kind is not ToolKind.WRITE or resolve(caller, name) is not Policy.DENY


def visible_tools(caller: Caller | Principal | None, registered: Iterable[str]) -> set[str]:
    """The tools of REGISTERED that CALLER sees (a bare Principal is an outside client)."""
    who = Caller(principal=caller) if isinstance(caller, Principal) else caller
    return {name for name in registered if visible(who, name)}
