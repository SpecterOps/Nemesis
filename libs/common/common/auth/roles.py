"""The roles a new deployment starts with.

Two kinds:
- system roles: one per account (auth.users.role_id), Nemesis-wide permissions only;
- project roles: held through grants, in one project or (a global access grant) in all of them. Several add up.

Every role is an explicit list of permissions, these included: nothing is given by rule. web-api writes them at
startup when they are missing; administrators may change them afterwards, except the system role Admin, which is
rewritten at every start so that the deployment always has a role holding every system permission.
A test fails when a tool permission is in none of these roles, or a role names a permission that doesn't exist.
"""

from dataclasses import dataclass

from common.auth.permissions import PROJECT_PERMISSIONS, SYSTEM_PERMISSIONS, Permission
from common.workspaces import MCP, read_permissions, tool_permissions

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
    SeededRole(
        ADMIN,
        SYSTEM,
        "Runs the deployment: accounts, groups, roles, global access grants, tools, settings, detection rules, operations "
        "tools; creates projects",
        SYSTEM_PERMISSIONS,
    ),
    SeededRole(
        PROJECT_CREATOR,
        SYSTEM,
        "Creates projects and names their first Lead; otherwise as a Member",
        _OWN | {Permission.PROJECTS_CREATE},
    ),
    SeededRole(
        MEMBER,
        SYSTEM,
        "Signs in and manages their own API tokens and connections; the default for people who work in projects",
        _OWN,
    ),
)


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
)

SEEDED_ROLES: tuple[SeededRole, ...] = SYSTEM_ROLES + PROJECT_ROLES
