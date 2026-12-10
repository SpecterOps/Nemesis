"""The permission catalogue: every permission Nemesis checks, in three groups.

- System permissions are Nemesis-wide: accounts, roles, settings, operations. A system role (one per account) holds
  them. They give no project's data.
- Project permissions are about one project: seeing it, its grants, its tools and its dates.
- Tool permissions are the actions of a tool of a workspace (common.workspaces), named `<tool>:<Action>`. They reach
  a project's data only through that tool.

Project and tool permissions are held through grants (a project role in a project, or in every project for a
global access grant); several grants add up. common.workspaces says which tool each tool permission belongs to, and a
test keeps the two the same.
"""

from enum import StrEnum


class Permission(StrEnum):
    # --- system ---------------------------------------------------------------------------------------------
    USERS_MANAGE = "users:Manage"  # accounts, service accounts, disabling, password resets
    GROUPS_MANAGE = "groups:Manage"  # groups and their mapping to the identity provider's groups
    ROLES_MANAGE = "roles:Manage"  # define system and project roles
    PROJECTS_MANAGE_GLOBAL_ACCESS = "projects:ManageGlobalAccess"  # global access grants (every project)
    PROJECTS_CREATE = "projects:Create"  # create a project, with its first Lead and its dates
    TOOLS_MANAGE_GLOBAL = "tools:ManageGlobal"  # switch tools on and off for the deployment
    SETTINGS_MANAGE = "settings:Manage"  # deployment settings: alerts, agent prompts, symbol stores, connectors
    YARA_MANAGE = "yara:Manage"  # detection rules
    SYSTEM_READ = "system:Read"  # health, queues, workflows, storage figures
    # The operations tools (Grafana, RabbitMQ, LiteLLM, Phoenix, Hasura's console): they see every project's data
    SYSTEM_OPERATE = "system:Operate"
    SYSTEM_RESET = "system:Reset"  # deletes the data of every project
    TOKENS_MANAGE = "tokens:Manage"  # the caller's own API tokens and command-line sign-ins
    CONNECTORS_MANAGE = "connectors:Manage"  # the caller's own connections to connectors

    # --- project --------------------------------------------------------------------------------------------
    PROJECT_VIEW = "project:View"  # the project's description, dates, phase, grants and history
    PROJECT_MANAGE_MEMBERS = "project:ManageMembers"  # create, change and revoke the project's grants
    PROJECT_MANAGE_TOOLS = "project:ManageTools"  # switch tools on and off in the project
    PROJECT_MANAGE_LIFECYCLE = "project:ManageLifecycle"  # end date, retention, deleting the data now

    # --- tools (common.workspaces) --------------------------------------------------------------------------
    FILES_LIST = "files:List"  # files, their metadata, listings and links
    FILES_VIEW = "files:View"  # a file's content and analysis: enrichments, transforms, text, search
    FILES_DOWNLOAD = "files:Download"
    FILES_UPLOAD = "files:Upload"
    FILES_MARK_VIEWED = "files:MarkViewed"
    FILES_TAG = "files:Tag"  # tags and feedback
    FILES_RUN_ENRICHMENT = "files:RunEnrichment"  # enrichment modules and decompilers
    FILES_LINK = "files:Link"  # dismissing suggested file links
    FILES_ADD_TRANSFORM = "files:AddTransform"  # attach a document (a translation, a summary) to a file (MCP)
    FINDINGS_LIST = "findings:List"
    FINDINGS_VIEW = "findings:View"
    FINDINGS_TRIAGE = "findings:Triage"
    FINDINGS_CREATE = "findings:Create"  # raise a finding on a file (MCP)
    CREDENTIALS_VIEW_DPAPI = "credentials:ViewDpapi"
    CREDENTIALS_SUBMIT_DPAPI = "credentials:SubmitDpapi"
    CREDENTIALS_VIEW_CHROMIUM = "credentials:ViewChromium"  # browser logins, cookies, keys, history and downloads
    REPORTS_VIEW = "reports:View"
    REPORTS_GENERATE = "reports:Generate"  # AI-written summaries and PDFs
    ASSISTANTS_CHAT = "assistants:Chat"
    ASSISTANTS_RUN_ANALYSIS = "assistants:RunAnalysis"  # the AI agents run on a file
    ASSISTANTS_RUN_TRIAGE = "assistants:RunTriage"
    MCP_APPROVE_ACTIONS = "mcp:ApproveActions"  # approve or reject other callers' queued MCP writes in the project


SYSTEM_PERMISSIONS: frozenset[Permission] = frozenset(
    {
        Permission.USERS_MANAGE,
        Permission.GROUPS_MANAGE,
        Permission.ROLES_MANAGE,
        Permission.PROJECTS_MANAGE_GLOBAL_ACCESS,
        Permission.PROJECTS_CREATE,
        Permission.TOOLS_MANAGE_GLOBAL,
        Permission.SETTINGS_MANAGE,
        Permission.YARA_MANAGE,
        Permission.SYSTEM_READ,
        Permission.SYSTEM_OPERATE,
        Permission.SYSTEM_RESET,
        Permission.TOKENS_MANAGE,
        Permission.CONNECTORS_MANAGE,
    }
)

PROJECT_PERMISSIONS: frozenset[Permission] = frozenset(
    {
        Permission.PROJECT_VIEW,
        Permission.PROJECT_MANAGE_MEMBERS,
        Permission.PROJECT_MANAGE_TOOLS,
        Permission.PROJECT_MANAGE_LIFECYCLE,
    }
)

# Everything else is an action of a tool (common.workspaces lists which)
TOOL_PERMISSIONS: frozenset[Permission] = frozenset(Permission) - SYSTEM_PERMISSIONS - PROJECT_PERMISSIONS

# What a project role may hold
PROJECT_ROLE_PERMISSIONS: frozenset[Permission] = PROJECT_PERMISSIONS | TOOL_PERMISSIONS

# System permissions an API token limited to some projects can't use: they reach every project (or wipe them,
# or act for accounts that reach them).
REQUIRES_ALL_PROJECTS = frozenset(
    {
        Permission.SYSTEM_OPERATE,
        Permission.SYSTEM_RESET,
        Permission.USERS_MANAGE,
        Permission.GROUPS_MANAGE,
        Permission.ROLES_MANAGE,
        Permission.PROJECTS_MANAGE_GLOBAL_ACCESS,
        Permission.PROJECTS_CREATE,
        Permission.TOOLS_MANAGE_GLOBAL,
    }
)


def permission_group(permission: Permission) -> str:
    """'system', 'project' or 'tool'."""
    if permission in SYSTEM_PERMISSIONS:
        return "system"
    if permission in PROJECT_PERMISSIONS:
        return "project"
    return "tool"


def tool_of(permission: str) -> str | None:
    """The tool a tool permission belongs to (its prefix), None for a system or project permission."""
    try:
        known = Permission(permission)
    except ValueError:
        return None
    return known.value.split(":", 1)[0] if known in TOOL_PERMISSIONS else None


def validate_permissions(names: list[str] | set[str] | frozenset[str], kind: str) -> frozenset[Permission]:
    """The permissions named, for a role of KIND ('system' or 'project'). ValueError naming the unknown ones, or the
    ones a role of that kind can't hold."""
    unknown = sorted(set(names) - {p.value for p in Permission})
    if unknown:
        raise ValueError(f"Unknown permission(s): {', '.join(unknown)}")
    permissions = frozenset(Permission(name) for name in names)
    allowed = SYSTEM_PERMISSIONS if kind == "system" else PROJECT_ROLE_PERMISSIONS
    wrong = sorted(p.value for p in permissions - allowed)
    if wrong:
        other = "project or tool" if kind == "system" else "system"
        raise ValueError(f"A {kind} role can't hold {other} permissions: {', '.join(wrong)}")
    return permissions
