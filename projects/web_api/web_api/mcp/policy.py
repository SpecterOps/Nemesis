"""Which MCP tools a caller may see and call (the permissions are listed in docs/mcp.md).

Every tool needs the existing Nemesis permission its REST route or Hasura permission uses, so MCP never grants more
than the rest of the product. A tool the caller lacks a permission for is left out of `tools/list` and refused if
called anyway (server.py does both, from this table).

Phase 1 scope: external callers and read tools only. Write tools, per-caller write policy and agent-run allowlists
come with Phases 3a and 4.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum

from common.auth.permissions import Permission
from common.auth.principal import Principal


class ToolKind(StrEnum):
    READ = "R"
    WRITE = "W"


@dataclass(frozen=True)
class ToolPolicy:
    """What calling a tool takes: every permission in PERMISSIONS (none: any signed-in caller), and CONDITION when
    the tool has one (something about the caller that isn't a permission)."""

    kind: ToolKind
    permissions: frozenset[Permission]
    condition: Callable[[Principal], bool] | None = None

    def allows(self, principal: Principal) -> bool:
        return all(principal.has(permission) for permission in self.permissions) and (
            self.condition is None or self.condition(principal)
        )


def _read(*permissions: Permission) -> ToolPolicy:
    return ToolPolicy(ToolKind.READ, frozenset(permissions))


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
}


def policy_for(name: str) -> ToolPolicy:
    """The tool's entry in TOOLS; KeyError for a tool that has none."""
    return TOOLS[name]


def may_call(principal: Principal | None, name: str) -> bool:
    """Whether PRINCIPAL may see and call the tool NAME. Nobody may call a tool without an entry, and nobody calls
    anything without being signed in."""
    policy = TOOLS.get(name)
    return principal is not None and policy is not None and policy.allows(principal)


def may_run_sql(principal: Principal | None) -> bool:
    """Whether PRINCIPAL may call run_readonly_sql: the one test for it, used by the tool and the schema topic."""
    return may_call(principal, "run_readonly_sql")


def visible_tools(principal: Principal | None, registered: Iterable[str]) -> set[str]:
    """The tools of REGISTERED that PRINCIPAL sees."""
    return {name for name in registered if may_call(principal, name)}
