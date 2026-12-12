"""The roles a new deployment starts with.

Two kinds, with the same five names where both apply, so that a person's system role and the project role they are
usually granted read the same:
- system roles: Nemesis-wide permissions only, held through grants to an account or a group it belongs to;
- project roles: held through grants, in one project or (a global access grant) in all of them.
Grants of either kind add up.

| Name     | System role (what they do in Nemesis)                  | Project role (what they do in a project)           |
|----------|--------------------------------------------------------|----------------------------------------------------|
| Admin    | everything, sensitive and destructive actions included | (none: give Lead, in a project or in every one)    |
| Support  | keeps the deployment running; sees every project       | reads the data, switches tools, keeps the dates    |
| Pm       | creates projects; sees every project                   | runs the project: people and dates; no data        |
| Manager  | sees every project                                     | runs the project: people and dates; no data        |
| Operator | signs in; works through their grants                   | works with the project's data                      |
| Lead     | (none)                                                 | everything in the project, deleting its data too   |
| Agent    | (none)                                                 | what the automated agents' service account does    |

Every role is an explicit list of permissions, these included: nothing is given by rule. web-api writes them at
every start as defined here, and they can't be changed or deleted: other permissions go in custom roles.
A test fails when a tool permission is in none of these roles, or a role names a permission that doesn't exist.
"""

from dataclasses import dataclass

from common.auth.permissions import PROJECT_PERMISSIONS, SYSTEM_PERMISSIONS, Permission
from common.workspaces import read_permissions, tool_permissions

SYSTEM = "system"
PROJECT = "project"

ADMIN = "Admin"
SUPPORT = "Support"
PM = "Pm"
MANAGER = "Manager"
OPERATOR = "Operator"
LEAD = "Lead"
AGENT = "Agent"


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
        "Full access to Nemesis, sensitive and destructive actions included: accounts, groups, roles, global access "
        "grants, tools, settings, detection rules, operations tools, deleting every project's data",
        SYSTEM_PERMISSIONS,
    ),
    SeededRole(
        SUPPORT,
        SYSTEM,
        "Keeps Nemesis running without sensitive or destructive actions: health and queues, settings, detection "
        "rules; sees every project's details (not its data)",
        _OWN
        | {Permission.SYSTEM_READ, Permission.SETTINGS_MANAGE, Permission.YARA_MANAGE, Permission.PROJECTS_VIEW_ALL},
    ),
    SeededRole(
        PM,
        SYSTEM,
        "Creates projects and names their first Lead, and sees every project's details (not its data)",
        _OWN | {Permission.PROJECTS_CREATE, Permission.PROJECTS_VIEW_ALL},
    ),
    SeededRole(
        MANAGER,
        SYSTEM,
        "Sees every project's details (not its data): who is on each, its dates and tools",
        _OWN | {Permission.PROJECTS_VIEW_ALL},
    ),
    SeededRole(
        OPERATOR,
        SYSTEM,
        "Signs in and manages their own API tokens and connections; works in the projects their grants give",
        _OWN,
    ),
)


PROJECT_ROLES: tuple[SeededRole, ...] = (
    SeededRole(
        LEAD, PROJECT, "Everything in the project, deleting its data included", PROJECT_PERMISSIONS | tool_permissions()
    ),
    SeededRole(
        PM,
        PROJECT,
        "Runs the project: its people and dates, without its data or deleting it",
        frozenset({Permission.PROJECT_VIEW, Permission.PROJECT_MANAGE_MEMBERS, Permission.PROJECT_MANAGE_DATES}),
    ),
    SeededRole(
        MANAGER,
        PROJECT,
        "Decides who is on the project and its dates, without its data or deleting it",
        frozenset({Permission.PROJECT_VIEW, Permission.PROJECT_MANAGE_MEMBERS, Permission.PROJECT_MANAGE_DATES}),
    ),
    SeededRole(
        OPERATOR,
        PROJECT,
        "Works with the project's data in every tool, approving MCP actions included",
        tool_permissions() | {Permission.PROJECT_VIEW},
    ),
    SeededRole(
        SUPPORT,
        PROJECT,
        "Supports operations: reads every tool, switches tools and keeps the dates; keeps access in retention",
        read_permissions()
        | {Permission.PROJECT_VIEW, Permission.PROJECT_MANAGE_TOOLS, Permission.PROJECT_MANAGE_DATES},
        retention_access=True,
    ),
    # For the automated agents' service account (triage-agent): what the built-in agents' triggered runs do. web-api
    # gives it to that account in every project at the first start; an administrator confines the agents by revoking
    # that grant and giving the role per project. Triggered triage runs where the account holds assistants:RunTriage.
    SeededRole(
        AGENT,
        PROJECT,
        "The automated agents' service account: reads files and findings, triages findings and annotates files",
        frozenset(
            {
                Permission.FILES_LIST,
                Permission.FILES_VIEW,
                Permission.FILES_TAG,
                Permission.FILES_ADD_TRANSFORM,
                Permission.FINDINGS_LIST,
                Permission.FINDINGS_VIEW,
                Permission.FINDINGS_TRIAGE,
                Permission.FINDINGS_CREATE,
                Permission.ASSISTANTS_RUN_TRIAGE,
            }
        ),
    ),
)

SEEDED_ROLES: tuple[SeededRole, ...] = SYSTEM_ROLES + PROJECT_ROLES
