"""Workspaces and their tools: the built-in task areas of Nemesis, as access is granted to them.

A workspace holds one or more tools; a tool is a set of actions, each a permission `<tool>:<Action>`
(common.auth.permissions). What a person may do in a project is the union of the tool permissions of the project
roles they hold there, and a tool is usable only while it is switched on for the deployment and in the project.

Adding a tool: declare it here with its permissions (marking the read actions) and whether it sends data outside
Nemesis, then add its permissions to the seeded roles (common.auth.roles). Tests fail until both are done.

External integrations (OUTBOUND) are switches without permissions of their own, for the background work that sends a
project's data outside Nemesis: alert notifications, secret validation against outside APIs, and the chatbot's
connectors to outside MCP servers. They are switched like tools (auth.tool_settings for the deployment,
auth.project_tools per project, both needed) and start off in every new project. Sending project data to the LLM is
the AI assistants tool itself (ASSISTANTS), not a second switch.
"""

from dataclasses import dataclass

from common.auth.permissions import Permission


@dataclass(frozen=True)
class Tool:
    name: str  # the permissions' prefix
    title: str
    description: str
    actions: tuple[Permission, ...]
    read_actions: frozenset[Permission]  # the actions that only read
    # Sends project data outside Nemesis (an LLM provider): it starts switched off in each new project
    sends_data_out: bool = False

    @property
    def default_in_project(self) -> bool:
        """Whether the tool starts switched on in a new project."""
        return not self.sends_data_out


@dataclass(frozen=True)
class Workspace:
    name: str
    title: str
    tools: tuple[Tool, ...]


FILES = Tool(
    "files",
    "Files",
    "Submitted files, their analysis, listings and links",
    (
        Permission.FILES_LIST,
        Permission.FILES_VIEW,
        Permission.FILES_DOWNLOAD,
        Permission.FILES_UPLOAD,
        Permission.FILES_MARK_VIEWED,
        Permission.FILES_TAG,
        Permission.FILES_RUN_ENRICHMENT,
        Permission.FILES_LINK,
        Permission.FILES_ADD_TRANSFORM,
    ),
    frozenset({Permission.FILES_LIST, Permission.FILES_VIEW, Permission.FILES_DOWNLOAD}),
)
FINDINGS = Tool(
    "findings",
    "Findings",
    "What the analysis found in the files, and its triage",
    (Permission.FINDINGS_LIST, Permission.FINDINGS_VIEW, Permission.FINDINGS_TRIAGE, Permission.FINDINGS_CREATE),
    frozenset({Permission.FINDINGS_LIST, Permission.FINDINGS_VIEW}),
)
CREDENTIALS = Tool(
    "credentials",
    "Credentials",
    "DPAPI key material and browser data (logins, cookies, history, downloads)",
    (Permission.CREDENTIALS_VIEW_DPAPI, Permission.CREDENTIALS_SUBMIT_DPAPI, Permission.CREDENTIALS_VIEW_CHROMIUM),
    frozenset({Permission.CREDENTIALS_VIEW_DPAPI, Permission.CREDENTIALS_VIEW_CHROMIUM}),
)
REPORTS = Tool(
    "reports",
    "Reports",
    "Reports over sources and the project",
    (Permission.REPORTS_VIEW, Permission.REPORTS_GENERATE),
    frozenset({Permission.REPORTS_VIEW}),
)
ASSISTANTS = Tool(
    "assistants",
    "AI assistants",
    "The chatbot and the AI agents: they send project data to the configured language model",
    (Permission.ASSISTANTS_CHAT, Permission.ASSISTANTS_RUN_ANALYSIS, Permission.ASSISTANTS_RUN_TRIAGE),
    frozenset({Permission.ASSISTANTS_CHAT}),
    sends_data_out=True,
)

# What the MCP server offers beyond the other tools' own actions (its read and write tools take those): deciding
# other callers' queued writes. The server itself follows each caller's permissions.
MCP = Tool(
    "mcp",
    "MCP server",
    "Approving other callers' queued MCP writes",
    (Permission.MCP_APPROVE_ACTIONS,),
    frozenset(),
)

# The project's own YARA rules. While it is off, none of them runs on the project's files (the enrichment modules'
# built-in YARA checks, which recognise file types, still do).
YARA = Tool(
    "yara",
    "YARA rules",
    "The project's YARA rules, which raise findings when they match its files; while off, none of them runs",
    (Permission.YARA_VIEW, Permission.YARA_MANAGE),
    frozenset({Permission.YARA_VIEW}),
)

FILE_TRIAGE = Workspace("file_triage", "File Triage", (FILES, FINDINGS, CREDENTIALS, REPORTS, ASSISTANTS, MCP, YARA))

WORKSPACES: tuple[Workspace, ...] = (FILE_TRIAGE,)

TOOLS: dict[str, Tool] = {tool.name: tool for workspace in WORKSPACES for tool in workspace.tools}

ALERTS = Tool(
    "alerts",
    "Alert notifications",
    "Findings and notices sent to alert destinations outside Nemesis",
    (),
    frozenset(),
    sends_data_out=True,
)
SECRET_VALIDATION = Tool(
    "secret_validation",
    "Secret validation",
    "Secrets found in files are tried against the outside services they belong to, to tell live ones apart",
    (),
    frozenset(),
    sends_data_out=True,
)
CONNECTORS = Tool(
    "mcp_connectors",
    "Connectors",
    "The chatbot calls the outside MCP servers its users connected, with what they ask about the project",
    (),
    frozenset(),
    sends_data_out=True,
)

# The external integrations, switches only: listed and switched with the tools, but hold no permissions and are no workspace
OUTBOUND = Workspace("outbound", "External integrations", (ALERTS, SECRET_VALIDATION, CONNECTORS))

# Every switch: the tools and the external integrations, by name
SWITCHES: dict[str, Tool] = {tool.name: tool for group in (*WORKSPACES, OUTBOUND) for tool in group.tools}

# What the AI assistants read for a caller, by kind of data. A caller who lacks some of these gets answers built
# from less (the UI warns before a run).
ASSISTANT_READS: tuple[Permission, ...] = (
    Permission.FILES_LIST,
    Permission.FILES_VIEW,
    Permission.FINDINGS_LIST,
    Permission.FINDINGS_VIEW,
    Permission.CREDENTIALS_VIEW_DPAPI,
    Permission.CREDENTIALS_VIEW_CHROMIUM,
)


def tool_permissions() -> frozenset[Permission]:
    """Every permission of every tool."""
    return frozenset(p for tool in TOOLS.values() for p in tool.actions)


def read_permissions() -> frozenset[Permission]:
    """The read actions of every tool."""
    return frozenset(p for tool in TOOLS.values() for p in tool.read_actions)
