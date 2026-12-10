"""The roles a new deployment starts with.

Two kinds:
- system roles: one per account (auth.users.role_id), Nemesis-wide permissions only;
- project roles: held through grants, in one project or (a standing grant) in all of them. Several add up.

Every role is an explicit list of permissions, these included: nothing is given by rule. web-api writes them at
startup when they are missing; administrators may change them afterwards, except the system role Admin, which is
rewritten at every start so that the deployment always has a role holding every system permission.
A test fails when a tool permission is in none of these roles, or a role names a permission that doesn't exist.
"""

from dataclasses import dataclass

from common.auth.permissions import PROJECT_PERMISSIONS, SYSTEM_PERMISSIONS, Permission
from common.workspaces import MCP, TOOLS, read_permissions, tool_permissions

SYSTEM = "system"
PROJECT = "project"

ADMIN = "Admin"
PROJECT_CREATOR = "Project Creator"
MEMBER = "Member"

PROJECT_MANAGER = "Project Manager"
LEAD = "Lead"
OPERATOR = "Operator"
OP_SUPPORT = "Op Support"


@dataclass(frozen=True)
class SeededRole:
    name: str
    kind: str
    description: str
    permissions: frozenset[Permission]
    # Whether a grant of the role keeps access during the project's retention by default (the grant dialog's
    # initial value; set per grant)
    retention_access: bool = False


_OWN = frozenset({Permission.TOKENS_MANAGE, Permission.CONNECTORS_MANAGE})

SYSTEM_ROLES: tuple[SeededRole, ...] = (
    SeededRole(ADMIN, SYSTEM, "Users, roles, groups, standing grants, settings and operations", SYSTEM_PERMISSIONS),
    SeededRole(
        PROJECT_CREATOR, SYSTEM, "Creates projects; held by project managers", _OWN | {Permission.PROJECTS_CREATE}
    ),
    SeededRole(MEMBER, SYSTEM, "Their own API tokens and connections; data access comes from grants", _OWN),
)


def _tool_role(tool: str, read_only: bool) -> SeededRole:
    spec = TOOLS[tool]
    actions = spec.read_actions if read_only else frozenset(spec.actions)
    if read_only:
        return SeededRole(f"{spec.title} Viewer", PROJECT, f"Reads in the {spec.title} tool", actions)
    return SeededRole(f"{spec.title} Operator", PROJECT, f"Every action of the {spec.title} tool", actions)


PROJECT_ROLES: tuple[SeededRole, ...] = (
    SeededRole(
        PROJECT_MANAGER,
        PROJECT,
        "Runs the project: its people and its dates, without its data",
        frozenset({Permission.PROJECT_VIEW, Permission.PROJECT_MANAGE_MEMBERS, Permission.PROJECT_MANAGE_LIFECYCLE}),
    ),
    SeededRole(LEAD, PROJECT, "Everything in the project", PROJECT_PERMISSIONS | tool_permissions()),
    SeededRole(
        OPERATOR,
        PROJECT,
        "Works with the project's data in every tool; approving MCP writes is the Lead's",
        (tool_permissions() - frozenset(MCP.actions)) | {Permission.PROJECT_VIEW},
    ),
    SeededRole(
        OP_SUPPORT,
        PROJECT,
        "Supports operations: reads every tool, switches tools and keeps the dates; keeps access in retention",
        read_permissions()
        | {Permission.PROJECT_VIEW, Permission.PROJECT_MANAGE_TOOLS, Permission.PROJECT_MANAGE_LIFECYCLE},
        retention_access=True,
    ),
    # A Viewer for each tool that has read actions (the MCP server has none: it only approves), an Operator for each
    *(
        _tool_role(tool, read_only)
        for tool in TOOLS
        for read_only in (True, False)
        if not read_only or TOOLS[tool].read_actions
    ),
)

SEEDED_ROLES: tuple[SeededRole, ...] = SYSTEM_ROLES + PROJECT_ROLES
