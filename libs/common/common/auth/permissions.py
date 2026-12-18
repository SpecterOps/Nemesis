"""The permission catalogue: every permission Nemesis checks, in three groups.

- System permissions are Nemesis-wide: accounts, roles, settings, operations. System roles hold them, given to an
  account or a group by grants; several add up. They give no project's data.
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
    # every project's description, dates, members, tools and history, read-only, without its data
    PROJECTS_VIEW_ALL = "projects:ViewAll"
    TOOLS_MANAGE_GLOBAL = "tools:ManageGlobal"  # switch tools on and off for the deployment
    SETTINGS_MANAGE = "settings:Manage"  # deployment settings: alerts, agent prompts, symbol stores, connectors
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
    PROJECT_MANAGE_DATES = "project:ManageDates"  # name, description, dates, retention; never brings deletion forward
    PROJECT_DELETE_DATA = "project:DeleteData"  # delete the data now, or move its deletion date earlier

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
    YARA_VIEW = "yara:View"  # the project's YARA rules, their text and whether they compile
    YARA_MANAGE = "yara:Manage"  # add, change, enable and disable the project's YARA rules


SYSTEM_PERMISSIONS: frozenset[Permission] = frozenset(
    {
        Permission.USERS_MANAGE,
        Permission.GROUPS_MANAGE,
        Permission.ROLES_MANAGE,
        Permission.PROJECTS_MANAGE_GLOBAL_ACCESS,
        Permission.PROJECTS_CREATE,
        Permission.PROJECTS_VIEW_ALL,
        Permission.TOOLS_MANAGE_GLOBAL,
        Permission.SETTINGS_MANAGE,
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
        Permission.PROJECT_MANAGE_DATES,
        Permission.PROJECT_DELETE_DATA,
    }
)

# What each permission allows, in a sentence for the people who give it (GET /permissions; the role editor shows it)
DESCRIPTIONS: dict[Permission, str] = {
    Permission.USERS_MANAGE: "Create, change, disable and delete accounts, and reset their passwords.",
    Permission.GROUPS_MANAGE: "Create groups, choose their members and map them to identity provider groups.",
    Permission.ROLES_MANAGE: "Create, change and delete system and project roles.",
    Permission.PROJECTS_MANAGE_GLOBAL_ACCESS: "Give access to every project at once.",
    Permission.PROJECTS_CREATE: "Create projects (this gives no access to them).",
    Permission.PROJECTS_VIEW_ALL: "See every project's description, dates, members, tools and history, but none of "
    "its data.",
    Permission.TOOLS_MANAGE_GLOBAL: "Switch tools on or off for the whole deployment.",
    Permission.SETTINGS_MANAGE: "Change deployment settings: alerts, agent prompts, symbol stores and connectors.",
    Permission.SYSTEM_READ: "See the deployment's health, queues, workflows and storage.",
    Permission.SYSTEM_OPERATE: "Open the operations tools (Grafana, RabbitMQ, LiteLLM, Phoenix, Hasura), which show "
    "every project's data.",
    Permission.SYSTEM_RESET: "Delete the data of every project.",
    Permission.TOKENS_MANAGE: "Create and revoke your own API tokens, and sign in the command-line tools.",
    Permission.CONNECTORS_MANAGE: "Connect your own account to connectors (the chatbot's external services).",
    Permission.PROJECT_VIEW: "See the project's description, dates, access and history.",
    Permission.PROJECT_MANAGE_MEMBERS: "Give, change and revoke access to the project.",
    Permission.PROJECT_MANAGE_TOOLS: "Switch tools on or off in the project.",
    Permission.PROJECT_MANAGE_DATES: "Change the project's name, description, dates and retention, without bringing its "
    "data's deletion forward.",
    Permission.PROJECT_DELETE_DATA: "Delete the project's data now, or move its deletion date earlier.",
    Permission.FILES_LIST: "List the project's files with their names, metadata and links.",
    Permission.FILES_VIEW: "Open files: their content, enrichments, extracted text and search.",
    Permission.FILES_DOWNLOAD: "Save files to your computer.",
    Permission.FILES_UPLOAD: "Upload files to the project.",
    Permission.FILES_MARK_VIEWED: "Mark files as viewed.",
    Permission.FILES_TAG: "Tag files and give feedback on them.",
    Permission.FILES_RUN_ENRICHMENT: "Run enrichment modules and decompilers on files.",
    Permission.FILES_LINK: "Dismiss suggested links between files.",
    Permission.FILES_ADD_TRANSFORM: "Attach documents, such as translations or summaries, to files (MCP).",
    Permission.FINDINGS_LIST: "List and search the project's findings.",
    Permission.FINDINGS_VIEW: "Open a finding with its details.",
    Permission.FINDINGS_TRIAGE: "Triage findings: mark them true or false positives, or for review.",
    Permission.FINDINGS_CREATE: "Raise findings on files (MCP).",
    Permission.CREDENTIALS_VIEW_DPAPI: "See DPAPI master keys, backup keys and decrypted secrets.",
    Permission.CREDENTIALS_SUBMIT_DPAPI: "Submit DPAPI credentials (passwords, keys) to decrypt more secrets.",
    Permission.CREDENTIALS_VIEW_CHROMIUM: "See browser logins, cookies, keys, history and downloads.",
    Permission.REPORTS_VIEW: "See the project's reports.",
    Permission.REPORTS_GENERATE: "Generate reports, including AI-written summaries and PDFs.",
    Permission.ASSISTANTS_CHAT: "Use the AI chatbot on the project's data.",
    Permission.ASSISTANTS_RUN_ANALYSIS: "Run the AI agents on a file.",
    Permission.ASSISTANTS_RUN_TRIAGE: "Have the AI agents triage findings.",
    Permission.MCP_APPROVE_ACTIONS: "Approve or reject changes other callers queued through MCP in the project.",
    Permission.YARA_VIEW: "See the project's YARA rules and whether they compile.",
    Permission.YARA_MANAGE: "Add, change, enable and disable the project's YARA rules.",
}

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
        Permission.PROJECTS_VIEW_ALL,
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
