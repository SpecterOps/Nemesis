"""Which MCP tools a caller may see and call (the permissions are listed in docs/mcp.md).

Every tool needs the existing Nemesis permission its REST route or Hasura permission uses, so MCP never grants more
than the rest of the product. A tool the caller lacks a permission for is left out of `tools/list` and refused if
called anyway (server.py does both, from this table).

Phase 1 scope: external callers and read tools only. Write tools, per-caller write policy and agent-run allowlists
come with Phases 3a and 4.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from common.auth.permissions import Permission
from common.auth.principal import Principal


class ToolKind(StrEnum):
    READ = "R"
    WRITE = "W"


@dataclass(frozen=True)
class ToolPolicy:
    """What calling a tool takes: every permission in PERMISSIONS (none: any signed-in caller)."""

    kind: ToolKind
    permissions: frozenset[Permission]

    def allows(self, principal: Principal) -> bool:
        return all(principal.has(permission) for permission in self.permissions)


def _read(*permissions: Permission) -> ToolPolicy:
    return ToolPolicy(ToolKind.READ, frozenset(permissions))


# A tool can only be registered once it has an entry here (server.py), so a tool can't ship without stating
# who may call it. Finer checks inside a tool (findings sections, the credential kinds of search_extracted_data)
# are the tool's own.
# Not yet here: run_readonly_sql, whose permission (mcp:RunSql) and conditions arrive with the tool.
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
}


def policy_for(name: str) -> ToolPolicy:
    """The tool's entry in TOOLS; KeyError for a tool that has none."""
    return TOOLS[name]


def may_call(principal: Principal | None, name: str) -> bool:
    """Whether PRINCIPAL may see and call the tool NAME. Nobody may call a tool without an entry, and nobody calls
    anything without being signed in."""
    policy = TOOLS.get(name)
    return principal is not None and policy is not None and policy.allows(principal)


def visible_tools(principal: Principal | None, registered: Iterable[str]) -> set[str]:
    """The tools of REGISTERED that PRINCIPAL sees."""
    return {name for name in registered if may_call(principal, name)}
