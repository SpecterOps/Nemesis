"""The tables the web interface lists with a filter (web_api.data.routes): what each one may be read, filtered and
sorted on, and the permission it needs.

A table's columns are read from the database the first time it is listed (pg_attribute), less those named in
`exclude`; the database's row-level security policies (infra/postgres/01-schema.sql) decide which rows a caller sees,
with the same permission as `permission` here.
"""

from dataclasses import dataclass, field, replace
from typing import Any

from common.auth.permissions import Permission
from web_api.data.query import Relation, TableSpec

# Postgres type (format_type) -> the filter's column type
_TYPES = {
    "text": "text",
    "character varying": "text",
    "character": "text",
    "citext": "text",
    "smallint": "int",
    "integer": "int",
    "bigint": "int",
    "real": "float",
    "double precision": "float",
    "numeric": "float",
    "boolean": "bool",
    "timestamp with time zone": "timestamp",
    "timestamp without time zone": "timestamp",
    "date": "timestamp",
    "uuid": "uuid",
    "bytea": "bytea",
    "json": "json",
    "jsonb": "json",
    "text[]": "text[]",
    "character varying[]": "text[]",
}


def column_type(pg_type: str) -> str:
    """The filter's type for a Postgres type as format_type writes it, e.g. 'character varying(255)[]'."""
    array = pg_type.endswith("[]")
    base = pg_type.removesuffix("[]").split("(")[0].strip()
    return _TYPES.get(base + "[]" if array else base, "other")


@dataclass(frozen=True)
class Listed:
    spec: TableSpec  # its columns are filled in from the database (resolve)
    permission: Permission
    exclude: frozenset[str] = field(default_factory=frozenset)


# A file's findings count, shown only where the caller may list findings (as the findings themselves are)
_FINDINGS_COUNT = (
    "CASE WHEN t.project_id = ANY ((SELECT auth.current_projects('findings:List'))::uuid[]) THEN t.findings_total END"
)

# The caller's own latest view of a file (the list marks what they have seen), as a list of at most one
_MY_LATEST_VIEW = """COALESCE((SELECT json_agg(v) FROM (
    SELECT h.username, h."timestamp" FROM files_view_history h
    WHERE h.object_id = t.object_id AND h.username = current_setting('nemesis.username', true)
    ORDER BY h."timestamp" DESC LIMIT 1) v), '[]'::json)"""

_TRIAGE_ENTRY = (
    "h.id, h.automated, h.username, h.value, h.explanation, h.confidence, h.true_positive_context, h.timestamp,"
    " h.action_id"
)

_FINDING_FILE = """(SELECT json_build_object('path', fe.path, 'agent_id', fe.agent_id, 'source', fe.source,
    'magic_type', fe.magic_type) FROM files_enriched fe WHERE fe.object_id = t.object_id)"""

_LATEST_TRIAGE = f"""COALESCE((SELECT json_agg(x) FROM (
    SELECT {_TRIAGE_ENTRY} FROM findings_triage_history h WHERE h.finding_id = t.finding_id
    ORDER BY h."timestamp" DESC, h.id DESC LIMIT 1) x), '[]'::json)"""  # noqa: S608 (constants only)

_VIEWS = Relation(
    "public.files_view_history", "r.object_id = t.object_id", {"username": "text", "timestamp": "timestamp"}
)
_LATEST_ENTRY = Relation(
    "public.findings_triage_history",
    "r.id = t.triage_id",
    {"action_id": "int", "automated": "bool", "username": "text", "value": "text"},
)


def _credential(name: str, sql_name: str, permission: Permission) -> Listed:
    return Listed(TableSpec(name, sql_name, "id", {}), permission)


TABLES: dict[str, Listed] = {
    listed.spec.name: listed
    for listed in (
        Listed(
            TableSpec(
                "files_enriched",
                "public.files_enriched",
                "object_id",
                {},
                computed={"findings_count": (_FINDINGS_COUNT, "int")},
                relations={"files_view_histories": _VIEWS},
                nested={"files_view_histories": _MY_LATEST_VIEW},
            ),
            Permission.FILES_LIST,
            exclude=frozenset({"findings_total"}),
        ),
        Listed(
            TableSpec(
                "findings",
                "public.findings",
                "finding_id",
                {},
                relations={"findings_triage_history": _LATEST_ENTRY},
                nested={"files_enriched": _FINDING_FILE, "finding_triage_histories": _LATEST_TRIAGE},
            ),
            Permission.FINDINGS_LIST,
        ),
        Listed(
            TableSpec("container_processing", "public.container_processing", "container_id", {}), Permission.FILES_LIST
        ),
        Listed(TableSpec("file_linkings", "public.file_linkings", "linking_id", {}), Permission.FILES_LIST),
        _credential("chromium_history", "chromium.history", Permission.CREDENTIALS_VIEW_CHROMIUM),
        _credential("chromium_downloads", "chromium.downloads", Permission.CREDENTIALS_VIEW_CHROMIUM),
        _credential("chromium_logins", "chromium.logins", Permission.CREDENTIALS_VIEW_CHROMIUM),
        _credential("chromium_cookies", "chromium.cookies", Permission.CREDENTIALS_VIEW_CHROMIUM),
        _credential("chromium_state_keys", "chromium.state_keys", Permission.CREDENTIALS_VIEW_CHROMIUM),
        _credential("chromium_chrome_keys", "chromium.chrome_keys", Permission.CREDENTIALS_VIEW_CHROMIUM),
        _credential("dpapi_masterkeys", "dpapi.masterkeys", Permission.CREDENTIALS_VIEW_DPAPI),
        _credential("dpapi_domain_backup_keys", "dpapi.domain_backup_keys", Permission.CREDENTIALS_VIEW_DPAPI),
        _credential("dpapi_system_credentials", "dpapi.system_credentials", Permission.CREDENTIALS_VIEW_DPAPI),
    )
}

_COLUMNS_SQL = """
    SELECT a.attname, format_type(a.atttypid, a.atttypmod)
    FROM pg_attribute a
    WHERE a.attrelid = %s::regclass AND a.attnum > 0 AND NOT a.attisdropped
    ORDER BY a.attnum
"""

_resolved: dict[str, TableSpec] = {}


def resolve(listed: Listed, conn: Any) -> TableSpec:
    """The table's spec with its columns read from the database (once)."""
    spec = _resolved.get(listed.spec.name)
    if spec is None:
        with conn.cursor() as cur:
            cur.execute(_COLUMNS_SQL, (listed.spec.sql_name,))
            columns = {name: column_type(pg_type) for name, pg_type in cur.fetchall() if name not in listed.exclude}
        if not columns:
            raise RuntimeError(f"{listed.spec.sql_name} has no columns")
        spec = replace(listed.spec, columns=columns)
        _resolved[listed.spec.name] = spec
    return spec
