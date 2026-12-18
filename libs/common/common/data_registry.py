"""Every table Nemesis keeps, and how long its rows live.

Data has no expiration of its own: it is deleted with its project. For that to reach everything, each table is
declared here once, with what it holds:

- RAW: project data. Deleted when the project's retention ends.
- RETAINED: project data that is anonymized or metadata only. Deleted when the project's longer, retained-data
  retention ends. (Nothing is classed as retained yet.)
- SHELL: what stays of a project after its data is gone: its name, dates, grants with their history, tool switches
  and the record of the deletion.
- GLOBAL: belongs to the deployment, not to a project (accounts, settings, rules).

A new table is added to the schema and declared here; the tests in libs/common/tests/test_data_registry.py fail
until it is, and until a RAW or RETAINED table has a ``project_id`` column and the trigger that closes it with its
project (reject_closed_project in infra/postgres/01-schema.sql).

Project data outside the database is declared too (STORES): stored objects, workflow state, queued messages and
scratch files. Housekeeping deletes a project from each, and counts its expunge as verified only when every table and
every store reports nothing of the project left (projects/housekeeping, a test there keeps a check for each store).
"""

from dataclasses import dataclass
from enum import StrEnum


class Retention(StrEnum):
    RAW = "raw"
    RETAINED = "retained"
    SHELL = "shell"
    GLOBAL = "global"


class ProjectFrom(StrEnum):
    """Where a row's ``project_id`` comes from."""

    WRITER = "writer"  # whoever inserts the row gives it
    FILE = "file"  # copied from the row's file (object_id) by the set_project_from_file trigger
    FINDING = "finding"  # copied from the row's finding (finding_id) by the set_project_from_finding trigger


@dataclass(frozen=True)
class Table:
    name: str
    retention: Retention
    project_from: ProjectFrom = ProjectFrom.WRITER
    # Deleted by its own step of the expunge, not with the other rows (project_keys: once the objects are gone)
    own_step: bool = False


def _raw(name: str, project_from: ProjectFrom = ProjectFrom.WRITER) -> Table:
    return Table(name, Retention.RAW, project_from)


# Project data, in the order a project's rows are deleted: a row before the rows it refers to.
_PROJECT_DATA = (
    # The chats (what users asked the chatbot and its answers, which quote the project's data): a turn before its
    # chat, both before the agent runs their turns were
    _raw("chat_messages"),
    _raw("chat_sessions"),
    # The agents' runs (model input and output about the project's files and findings), then the batches that
    # started them: before the files and findings they refer to
    _raw("agent_runs"),
    _raw("agent_batches"),
    _raw("findings", ProjectFrom.FILE),  # before its triage history: findings.triage_id points into it
    _raw("findings_triage_history", ProjectFrom.FINDING),
    # The MCP server's writes (queued, uploads awaiting their bytes, done): after the triage entries that point at them
    _raw("mcp_actions"),
    # The project's YARA rules (they may name what the project looks for)
    _raw("yara_rules"),
    _raw("enrichments", ProjectFrom.FILE),
    _raw("plaintext_content", ProjectFrom.FILE),
    _raw("files_feedback", ProjectFrom.FILE),
    _raw("files_view_history", ProjectFrom.FILE),
    _raw("workflows"),
    _raw("container_processing"),
    # Pending archive-worker requests (only which project has one, until when)
    _raw("archive_worker_requests"),
    _raw("chromium.history"),
    _raw("chromium.downloads"),
    _raw("chromium.logins"),  # logins and cookies before the state keys they refer to
    _raw("chromium.cookies"),
    _raw("chromium.chrome_keys"),
    _raw("chromium.state_keys"),
    _raw("dpapi.masterkeys"),
    _raw("dpapi.domain_backup_keys"),
    _raw("dpapi.system_credentials"),
    _raw("file_listings"),
    _raw("file_linkings"),
    _raw("transforms", ProjectFrom.FILE),
    _raw("files_enriched"),
    _raw("files"),
    # The key the project's objects are encrypted with: deleting it makes any copy of them unreadable
    Table("project_keys", Retention.RAW, own_step=True),
)

# What stays of a project: its row, the record of its deletion, who had access (grants and their history), its
# tool switches, where its finding alerts go and which findings are alerted on
_SHELL = (
    "projects",
    "project_expunge_runs",
    "auth.grants",
    "auth.grant_events",
    "auth.project_tools",
    "auth.project_alert_destinations",
    "auth.project_alert_settings",
    # The version of its YARA rule set and whether it had the seed rules
    "yara_rulesets",
)

_GLOBAL = (
    "file_tags",
    # The rules each new project starts with (the mounted rule files)
    "yara_seed_rules",
    # The agents themselves, what each spent, the global pause and the LiteLLM keys made for them: no project's data
    "agent_definitions",
    "agent_spend",
    "agent_global_pause",
    "agent_litellm_keys",
    "auth.deployment_alert_destinations",
    "symbol_stores",
    # When housekeeping's cleanup last ran: no project's data
    "housekeeping_status",
    # Dapr's own tables. dapr_state holds workflow state, which does contain project data: it is declared as a store
    # (STORES, workflow state), found by the project's ID in its keys.
    "dapr.dapr_state",
    "dapr.dapr_metadata",
    "auth.roles",
    "auth.role_permissions",
    "auth.groups",
    "auth.group_members",
    "auth.tool_settings",
    "auth.users",
    "auth.login_failures",
    "auth.sessions",
    "auth.operations_passes",
    "auth.oidc_logins",
    "auth.sso_codes",
    "auth.api_tokens",
    "auth.delegated_tokens",
    "auth.cli_codes",
    "auth.cli_logins",
    "auth.cli_access_tokens",
    "auth.connectors",
    "auth.user_connections",
    "auth.connector_logins",
)

TABLES: tuple[Table, ...] = (
    *_PROJECT_DATA,
    *(Table(name, Retention.SHELL) for name in _SHELL),
    *(Table(name, Retention.GLOBAL) for name in _GLOBAL),
)


def project_tables(*, own_step: bool = False) -> tuple[str, ...]:
    """The tables that hold project data (RAW or RETAINED), in deletion order: the ones deleted together (or, with
    ``own_step``, the ones deleted by a step of their own)."""
    return tuple(
        table.name
        for table in TABLES
        if table.retention in (Retention.RAW, Retention.RETAINED) and table.own_step is own_step
    )


class StoreKind(StrEnum):
    OBJECTS = "objects"  # the object store: every object under the project's prefix (<project id>/)
    WORKFLOW_STATE = "workflow_state"  # Dapr workflow instances and their state (dapr_state rows)
    QUEUES = "queues"  # RabbitMQ messages that name the project
    SCRATCH = "scratch"  # each service's temporary files (/tmp/nemesis/<project id>/, mounted containers)


@dataclass(frozen=True)
class Store:
    """Project data kept outside the database tables."""

    kind: StoreKind
    retention: Retention


STORES: tuple[Store, ...] = tuple(Store(kind, Retention.RAW) for kind in StoreKind)
