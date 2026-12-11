"""The data the web interface shows and the changes it makes (/data/...), read and written as the caller.

Every query runs on web_api.db.user_db(): as `nemesis_api`, whose row-level security policies show only the rows of
the caller's projects where they hold the table's permission (infra/postgres/01-schema.sql). A route also checks the
permission itself, so a caller without it gets 403 rather than an empty answer, and a write checks the caller's
permission in the project of the row it changes.

The lists (files, findings, the credential tables, containers, file links) take a filter, a sort and a page
(web_api.data.query); the rest are plain routes.
"""

import asyncio
from collections.abc import AsyncGenerator, Callable
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

import psycopg
from common.auth.deps import any_project, bound_caller, caller, require, require_any
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.logger import get_logger
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from psycopg import sql
from psycopg.rows import dict_row
from pydantic import BaseModel, Field, TypeAdapter
from sse_starlette import EventSourceResponse, ServerSentEvent
from web_api.auth.deps import authenticator
from web_api.data.change_stream import MIN_SECONDS_BETWEEN_LOOKS, change_hub
from web_api.data.query import QueryError, count_query, rows_query, summary_queries
from web_api.data.tables import TABLES, Listed, resolve
from web_api.db import user_db

logger = get_logger(__name__)

router = APIRouter(prefix="/data", tags=["data"])

READ_TIMEOUT_MS = 30_000
# The permissions of the listed tables: each table's own is checked in the route
_LIST_PERMISSIONS = tuple(dict.fromkeys(listed.permission for listed in TABLES.values()))


def _read(work: Callable[[Any], Any]) -> Any:
    """WORK(connection) in one read-only transaction as the caller, with their username at hand for queries
    (nemesis.username)."""
    principal = caller()
    with user_db().connection(read_only=True, statement_timeout_ms=READ_TIMEOUT_MS) as conn:
        conn.execute("SELECT set_config('nemesis.username', %s, true)", (principal.username,))
        return work(conn)


def _write(work: Callable[[Any], Any]) -> Any:
    with user_db().connection() as conn:
        return work(conn)


async def _run(fn: Callable[[Any], Any], *, write: bool = False) -> Any:
    try:
        return await asyncio.to_thread(_write if write else _read, fn)
    except QueryError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except (psycopg.errors.DataError, psycopg.errors.InvalidTextRepresentation) as e:
        raise HTTPException(status_code=400, detail=f"A value doesn't fit its field: {e.diag.message_primary}") from e
    except psycopg.errors.QueryCanceled as e:
        raise HTTPException(status_code=503, detail="The query took too long; narrow the filter") from e


def _listed(table: str, principal: Principal) -> Listed:
    listed = TABLES.get(table)
    if listed is None:
        raise HTTPException(status_code=404, detail=f"No table {table}")
    if not principal.has(listed.permission):
        raise HTTPException(status_code=403, detail=f"Missing permission: {listed.permission.value}")
    return listed


def _fetch_all(conn: Any, query: Any, params: Any = None) -> list[dict[str, Any]]:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(query, params)
        return cur.fetchall()


def _fetch_one(conn: Any, query: Any, params: Any = None) -> dict[str, Any] | None:
    with conn.cursor(row_factory=dict_row) as cur:
        cur.execute(query, params)
        return cur.fetchone()


# ---------------------------------------------------------------------------------------------------------------------
# Lists


class RowsRequest(BaseModel):
    where: dict[str, Any] | None = Field(
        None, description="Filter (web_api.data.query), e.g. {'severity': {'_gte': 7}}"
    )
    order_by: list[dict[str, str]] | dict[str, str] | None = Field(
        None, description="[{field: asc|desc|..._nulls_last}]"
    )
    limit: int = Field(100, ge=0, le=2000)
    offset: int = Field(0, ge=0)
    columns: list[str] | None = Field(None, description="Fields to return (default: every column)")
    count: bool = Field(False, description="Also count every row the filter matches")


class CountRequest(BaseModel):
    where: dict[str, Any] | None = None


class SummaryRequest(BaseModel):
    where: dict[str, Any] | None = None
    column: str
    top: int = Field(10, ge=1, le=100)


@router.post(
    "/tables/{table}/rows",
    dependencies=[Depends(require_any(*_LIST_PERMISSIONS))],
    summary="A page of a table's rows",
    description="The rows of TABLE matching `where`, sorted by `order_by` (then the key) and paged; with `count`, "
    "also how many rows match. Only the rows of the caller's projects exist for the query.",
)
async def table_rows(table: str, body: RowsRequest) -> dict[str, Any]:
    listed = _listed(table, caller())

    def work(conn: Any) -> dict[str, Any]:
        spec = resolve(listed, conn)
        rows = _fetch_all(conn, rows_query(spec, body.where, body.order_by, body.limit, body.offset, body.columns))
        result: dict[str, Any] = {"rows": rows}
        if body.count:
            with conn.cursor() as cur:
                cur.execute(count_query(spec, body.where))
                result["total"] = cur.fetchone()[0]
        return result

    return await _run(work)


@router.post(
    "/tables/{table}/count",
    dependencies=[Depends(require_any(*_LIST_PERMISSIONS))],
    summary="How many of a table's rows match a filter",
)
async def table_count(table: str, body: CountRequest) -> dict[str, int]:
    listed = _listed(table, caller())

    def work(conn: Any) -> dict[str, int]:
        with conn.cursor() as cur:
            cur.execute(count_query(resolve(listed, conn), body.where))
            return {"count": cur.fetchone()[0]}

    return await _run(work)


@router.post(
    "/tables/{table}/summary",
    dependencies=[Depends(require_any(*_LIST_PERMISSIONS))],
    summary="Summary of one column over the rows matching a filter",
    description="Rows, empty cells, distinct values, min/max/average of a number column, and its most common values.",
)
async def table_summary(table: str, body: SummaryRequest) -> dict[str, Any]:
    listed = _listed(table, caller())

    def work(conn: Any) -> dict[str, Any]:
        spec = resolve(listed, conn)
        totals_sql, values_sql = summary_queries(spec, body.where, body.column, body.top)
        with conn.cursor() as cur:
            cur.execute(totals_sql)
            totals = cur.fetchone()
            cur.execute(values_sql)
            top = [{"value": value, "count": n} for value, n in cur.fetchall()]
        rows, empty, distinct, *stats = totals
        numeric = {"min": stats[0], "max": stats[1], "avg": stats[2]} if stats and stats[0] is not None else None
        return {"rows": rows, "empty": empty, "distinct": distinct, "numeric": numeric, "top": top}

    return await _run(work)


# ---------------------------------------------------------------------------------------------------------------------
# What changed: the web interface reloads what it shows when a value moves. It is told over the stream; the plain
# route answers once, for scripts

_CHANGES = """
    SELECT (SELECT max(created_at) FROM files_enriched) AS files,
           (SELECT max(finding_id) FROM findings) AS findings,
           (SELECT max(id) FROM findings_triage_history) AS triage,
           (SELECT max(id) FROM files_view_history) AS views,
           (SELECT count(*) FROM container_processing
            WHERE status IN ('submitted', 'processing', 'extracting', 'extracted')) AS active_containers
"""


@router.get(
    "/changes",
    dependencies=[Depends(require())],
    summary="Markers of the latest changes",
    description="The newest file, finding, triage entry and file view, and the containers being processed, in the "
    "caller's projects: a page reloads when one of them moves.",
)
async def changes() -> dict[str, Any]:
    return await _run(lambda conn: _fetch_one(conn, _CHANGES))


# Streams of this worker looking at the same moment (a wake-up reaches all of them at once): the rest wait their
# turn, so they never take every database connection and worker thread from the other requests
_LOOKS_AT_ONCE = 4
_looks = asyncio.Semaphore(_LOOKS_AT_ONCE)
# A comment line this often keeps proxies from closing a quiet stream, and tells the client it is alive
STREAM_PING_SECONDS = 15
# Written as the response of GET /data/changes is (a timestamp ends in Z): a client may compare the two
_MARKERS_JSON = TypeAdapter(dict[str, Any] | None)


def _changes_as_caller_now(request: Request) -> dict[str, Any] | None:
    """(blocking) The markers as a new request of the stream's caller would get them now: the caller is
    authenticated again (HTTPException once the session, the account or the access to the active project ended), and
    the query runs as them."""
    request.app.dependency_overrides.get(authenticator, authenticator)(request)
    with bound_caller(request.state.principal):
        return _read(lambda conn: _fetch_one(conn, _CHANGES))


async def _change_events(request: Request) -> AsyncGenerator[ServerSentEvent]:
    """The caller's markers now, then again whenever they have moved. Ends when the caller is refused or the
    database can't be asked: the client connects again, and is then answered like any request."""
    change_hub.start()
    loop = asyncio.get_running_loop()
    sent = None
    while True:
        signal = change_hub.signal
        looked_at = loop.time()
        try:
            async with _looks:
                markers = await asyncio.to_thread(_changes_as_caller_now, request)
        except HTTPException:
            return
        except Exception as e:
            logger.warning("Ending a change stream: its markers can't be read", error_type=type(e).__name__)
            return
        data = _MARKERS_JSON.dump_json(markers).decode()
        if data != sent:
            sent = data
            yield ServerSentEvent(data=data, event="changes")
        await change_hub.wait(signal)
        await asyncio.sleep(max(0.0, looked_at + MIN_SECONDS_BETWEEN_LOOKS - loop.time()))


@router.get(
    "/changes/stream",
    dependencies=[Depends(require())],
    response_class=EventSourceResponse,
    summary="The markers of the latest changes, as they move",
    description="A server-sent event stream (text/event-stream). A `changes` event carries what GET /data/changes "
    "answers: one when the stream opens, then one each time a value has moved for the caller (at most one a second). "
    "Comment lines keep a quiet stream open. The stream ends when the caller's access does, or the server restarts: "
    "connect again.",
)
async def changes_stream(request: Request) -> EventSourceResponse:
    return EventSourceResponse(_change_events(request), ping=STREAM_PING_SECONDS, send_timeout=30)


# ---------------------------------------------------------------------------------------------------------------------
# A file

_FILE = """
    SELECT fe.object_id, fe.agent_id, fe.source, fe.project_id, json_build_object('name', p.name) AS project,
           fe.timestamp, fe.path, fe.file_name, fe.extension, fe.size, fe.magic_type, fe.mime_type, fe.is_plaintext,
           fe.is_container, fe.originating_object_id, fe.originating_container_id, fe.nesting_level,
           fe.file_creation_time, fe.file_access_time, fe.file_modification_time, fe.security_info, fe.hashes,
           fe.file_tags, fe.created_at, fe.updated_at,
           COALESCE((SELECT json_agg(json_build_object('enrichment_id', e.enrichment_id, 'module_name', e.module_name,
                       'created_at', e.created_at, 'updated_at', e.updated_at) ORDER BY e.enrichment_id)
                     FROM enrichments e WHERE e.object_id = fe.object_id), '[]'::json) AS enrichments,
           COALESCE((SELECT json_agg(json_build_object('metadata', tr.metadata, 'type', tr.type,
                       'transform_object_id', tr.transform_object_id) ORDER BY tr.transform_id)
                     FROM transforms tr WHERE tr.object_id = fe.object_id), '[]'::json) AS transforms,
           CASE WHEN fe.project_id = ANY ((SELECT auth.current_projects('findings:List'))::uuid[])
                THEN (SELECT count(*) FROM findings f WHERE f.object_id = fe.object_id) END AS findings_count
    FROM files_enriched fe LEFT JOIN projects p ON p.id = fe.project_id
    WHERE fe.object_id = %(id)s
"""

# Transforms of the files derived from this one that the viewer shows on the parent (DERIVED_TRANSFORM_TYPES)
_DERIVED_TRANSFORMS = """
    SELECT tr.metadata, tr.type, tr.transform_object_id
    FROM transforms tr JOIN files_enriched child ON child.object_id = tr.object_id
    WHERE child.originating_object_id = %(id)s AND tr.type = ANY(%(types)s)
    ORDER BY tr.transform_id
"""

_TRANSFORMS = """
    SELECT fe.updated_at,
           COALESCE((SELECT json_agg(json_build_object('metadata', tr.metadata, 'type', tr.type,
                       'transform_object_id', tr.transform_object_id) ORDER BY tr.transform_id)
                     FROM transforms tr WHERE tr.object_id = fe.object_id), '[]'::json) AS transforms
    FROM files_enriched fe WHERE fe.object_id = %(id)s
"""


def _not_found(object_id: UUID) -> HTTPException:
    return HTTPException(status_code=404, detail=f"File {object_id} not found")


@router.get(
    "/files/{object_id}",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    summary="A file, with its enrichments and transforms",
    description="`derived_transforms` are the transforms of the given types (`derived_types`) of the files derived "
    "from this one.",
)
async def file_details(object_id: UUID, derived_types: list[str] = Query(default=[])) -> dict[str, Any]:
    def work(conn: Any) -> dict[str, Any]:
        file = _fetch_one(conn, _FILE, {"id": object_id})
        if file is None:
            raise _not_found(object_id)
        derived = (
            _fetch_all(conn, _DERIVED_TRANSFORMS, {"id": object_id, "types": derived_types}) if derived_types else []
        )
        return {"file": file, "derived_transforms": derived}

    return await _run(work)


@router.get(
    "/files/{object_id}/transforms",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    summary="A file's transforms, and when the file last changed",
)
async def file_transforms(object_id: UUID) -> dict[str, Any]:
    def work(conn: Any) -> dict[str, Any]:
        row = _fetch_one(conn, _TRANSFORMS, {"id": object_id})
        if row is None:
            raise _not_found(object_id)
        return row

    return await _run(work)


@router.get(
    "/files/{object_id}/enrichments/{enrichment_id}",
    dependencies=[Depends(require(Permission.FILES_VIEW))],
    summary="The result of one of a file's enrichments",
)
async def enrichment_result(object_id: UUID, enrichment_id: int) -> dict[str, Any]:
    def work(conn: Any) -> dict[str, Any]:
        row = _fetch_one(
            conn,
            "SELECT result_data FROM enrichments WHERE object_id = %s AND enrichment_id = %s",
            (object_id, enrichment_id),
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Enrichment not found")
        return row

    return await _run(work)


@router.get(
    "/files/{object_id}/workflows",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    summary="The enrichment workflows of a file",
)
async def file_workflows(object_id: UUID) -> list[dict[str, Any]]:
    return await _run(
        lambda conn: _fetch_all(
            conn,
            "SELECT wf_id, enrichments_success, enrichments_failure, status, runtime_seconds, start_time"
            " FROM workflows WHERE object_id = %s ORDER BY start_time",
            (object_id,),
        )
    )


@router.get(
    "/files/{object_id}/feedback",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    summary="The feedback left on a file",
)
async def file_feedback(object_id: UUID) -> list[dict[str, Any]]:
    return await _run(
        lambda conn: _fetch_all(
            conn,
            "SELECT missing_parser, missing_file_viewer, sensitive_info_not_detected, comments, timestamp, username"
            " FROM files_feedback WHERE object_id = %s",
            (object_id,),
        )
    )


def _file_project(conn: Any, object_id: UUID) -> UUID:
    row = _fetch_one(conn, "SELECT project_id FROM files_enriched WHERE object_id = %s", (object_id,))
    if row is None:
        raise _not_found(object_id)
    return row["project_id"]


def _check_in(principal: Principal, project_id: UUID, permission: Permission) -> None:
    if not principal.has_in(project_id, permission):
        raise HTTPException(status_code=403, detail=f"Missing permission: {permission.value}")


class Feedback(BaseModel):
    missing_parser: bool
    missing_file_viewer: bool
    sensitive_info_not_detected: bool
    comments: str | None = Field(None, max_length=10_000)


@router.put(
    "/files/{object_id}/feedback",
    dependencies=[Depends(require(Permission.FILES_TAG))],
    summary="Leave (or replace) feedback on a file",
)
async def put_file_feedback(object_id: UUID, body: Feedback) -> dict[str, Any]:
    principal = caller()

    def work(conn: Any) -> dict[str, Any]:
        _check_in(principal, _file_project(conn, object_id), Permission.FILES_TAG)
        row = _fetch_one(
            conn,
            """INSERT INTO files_feedback (object_id, username, automated, missing_parser, missing_file_viewer,
                   sensitive_info_not_detected, comments)
               VALUES (%(id)s, %(user)s, false, %(mp)s, %(mv)s, %(si)s, %(comments)s)
               ON CONFLICT (object_id) DO UPDATE SET username = EXCLUDED.username, automated = false,
                   missing_parser = EXCLUDED.missing_parser, missing_file_viewer = EXCLUDED.missing_file_viewer,
                   sensitive_info_not_detected = EXCLUDED.sensitive_info_not_detected, comments = EXCLUDED.comments
               RETURNING object_id, timestamp""",
            {
                "id": object_id,
                "user": principal.username,
                "mp": body.missing_parser,
                "mv": body.missing_file_viewer,
                "si": body.sensitive_info_not_detected,
                "comments": body.comments,
            },
        )
        assert row is not None
        return row

    return await _run(work, write=True)


class FileTags(BaseModel):
    file_tags: list[str] = Field(..., max_length=200)


@router.put(
    "/files/{object_id}/tags",
    dependencies=[Depends(require(Permission.FILES_TAG))],
    summary="Set a file's tags",
)
async def put_file_tags(object_id: UUID, body: FileTags) -> dict[str, Any]:
    principal = caller()

    def work(conn: Any) -> dict[str, Any]:
        _check_in(principal, _file_project(conn, object_id), Permission.FILES_TAG)
        row = _fetch_one(
            conn,
            "UPDATE files_enriched SET file_tags = %s WHERE object_id = %s RETURNING object_id, file_tags",
            (body.file_tags, object_id),
        )
        assert row is not None
        return row

    return await _run(work, write=True)


class FileViews(BaseModel):
    object_ids: list[UUID] = Field(..., min_length=1, max_length=2000)


@router.post(
    "/files/views",
    dependencies=[Depends(require(Permission.FILES_MARK_VIEWED))],
    summary="Mark files viewed by the caller",
    description="Only files of projects where the caller holds files:MarkViewed are marked; the answer says how many.",
)
async def mark_viewed(body: FileViews) -> dict[str, int]:
    principal = caller()

    def work(conn: Any) -> dict[str, int]:
        rows = _fetch_all(
            conn,
            "SELECT object_id, project_id FROM files_enriched WHERE object_id = ANY(%s)",
            (list(dict.fromkeys(body.object_ids)),),
        )
        ids = [r["object_id"] for r in rows if principal.has_in(r["project_id"], Permission.FILES_MARK_VIEWED)]
        if ids:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO files_view_history (object_id, username, automated)"
                    " SELECT unnest(%s::uuid[]), %s, false",
                    (ids, principal.username),
                )
        return {"affected_rows": len(ids)}

    return await _run(work, write=True)


@router.get("/file-tags", dependencies=[Depends(require(Permission.FILES_LIST))], summary="Every tag name")
async def file_tags() -> list[str]:
    return await _run(
        lambda conn: [r["tag_name"] for r in _fetch_all(conn, "SELECT tag_name FROM file_tags ORDER BY tag_name")]
    )


class NewTag(BaseModel):
    tag_name: str = Field(..., min_length=1, max_length=255)


@router.post("/file-tags", dependencies=[Depends(require(Permission.FILES_TAG))], summary="Add a tag name")
async def add_file_tag(body: NewTag) -> dict[str, str]:
    def work(conn: Any) -> dict[str, str]:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO file_tags (tag_name) VALUES (%s) ON CONFLICT DO NOTHING", (body.tag_name,))
        return {"tag_name": body.tag_name}

    return await _run(work, write=True)


class ListingStatuses(BaseModel):
    project_id: UUID
    source: str
    paths: list[str] = Field(..., max_length=5000)


@router.post(
    "/file-listings/statuses",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    summary="Collection status of paths in a source's file listing",
    description="`paths` are lower-case (file_listings.path_lower).",
)
async def listing_statuses(body: ListingStatuses) -> list[dict[str, Any]]:
    return await _run(
        lambda conn: _fetch_all(
            conn,
            "SELECT path, status, object_id FROM file_listings"
            " WHERE project_id = %s AND source = %s AND path_lower = ANY(%s)",
            (body.project_id, body.source, body.paths),
        )
    )


@router.delete(
    "/file-linkings/{linking_id}",
    dependencies=[Depends(require(Permission.FILES_LINK))],
    summary="Delete a link between files",
)
async def delete_linking(linking_id: int) -> Response:
    principal = caller()

    def work(conn: Any) -> None:
        row = _fetch_one(conn, "SELECT project_id FROM file_linkings WHERE linking_id = %s", (linking_id,))
        if row is None:
            raise HTTPException(status_code=404, detail="Link not found")
        _check_in(principal, row["project_id"], Permission.FILES_LINK)
        conn.execute("DELETE FROM file_linkings WHERE linking_id = %s", (linking_id,))

    await _run(work, write=True)
    return Response(status_code=204)


# ---------------------------------------------------------------------------------------------------------------------
# Findings


@router.get(
    "/findings/{finding_id}",
    dependencies=[Depends(require(Permission.FINDINGS_LIST))],
    summary="A finding, with its file and latest triage entry",
)
async def finding(finding_id: int) -> dict[str, Any]:
    listed = TABLES["findings"]

    def work(conn: Any) -> dict[str, Any]:
        spec = resolve(listed, conn)
        rows = _fetch_all(
            conn,
            rows_query(
                spec,
                {"finding_id": {"_eq": finding_id}},
                None,
                1,
                0,
                [*spec.columns, "files_enriched", "finding_triage_histories"],
            ),
        )
        if not rows:
            raise HTTPException(status_code=404, detail="Finding not found")
        return rows[0]

    return await _run(work)


TriageValue = Literal["true_positive", "false_positive", "needs_review"]


class TriageEntry(BaseModel):
    finding_id: int
    value: TriageValue


class Triage(BaseModel):
    entries: list[TriageEntry] = Field(..., min_length=1, max_length=5000)


@router.post(
    "/findings/triage",
    dependencies=[Depends(require(Permission.FINDINGS_TRIAGE))],
    summary="Triage findings",
    description="Records the caller's triage of each finding. 403, and nothing recorded, when the caller may not "
    "triage one of them; 404 when one is not theirs to see.",
)
async def triage(body: Triage) -> dict[str, int]:
    principal = caller()

    def work(conn: Any) -> dict[str, int]:
        ids = list({e.finding_id for e in body.entries})
        projects = {
            r["finding_id"]: r["project_id"]
            for r in _fetch_all(conn, "SELECT finding_id, project_id FROM findings WHERE finding_id = ANY(%s)", (ids,))
        }
        missing = [i for i in ids if i not in projects]
        if missing:
            raise HTTPException(status_code=404, detail=f"Finding {missing[0]} not found")
        for project_id in set(projects.values()):
            _check_in(principal, project_id, Permission.FINDINGS_TRIAGE)
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO findings_triage_history (finding_id, value, username, automated)"
                " SELECT f, v, %s, false FROM unnest(%s::bigint[], %s::text[]) AS e(f, v)",
                (principal.username, [e.finding_id for e in body.entries], [e.value for e in body.entries]),
            )
        return {"affected_rows": len(body.entries)}

    return await _run(work, write=True)


# ---------------------------------------------------------------------------------------------------------------------
# Search and the dashboard


class Search(BaseModel):
    search_query: str = Field(..., min_length=1, max_length=1000)
    path_pattern: str | None = None
    source_pattern: str | None = None
    agent_pattern: str | None = None
    start_date: datetime | None = None
    end_date: datetime | None = None
    max_results: int = Field(100, ge=1, le=1000)


@router.post(
    "/search",
    dependencies=[Depends(require(Permission.FILES_VIEW))],
    summary="Full-text search of the files' text",
    description="Patterns are LIKE patterns. The newest matching files first, one chunk each.",
)
async def search(body: Search) -> list[dict[str, Any]]:
    return await _run(
        lambda conn: _fetch_all(
            conn,
            "SELECT object_id, chunk_number, content, file_name, path, extension, agent_id, source, timestamp"
            " FROM search_documents(search_query => %(q)s, path_pattern => %(path)s, agent_pattern => %(agent)s,"
            " start_date => %(start)s, end_date => %(end)s, max_results => %(max)s, source_pattern => %(source)s)",
            {
                "q": body.search_query,
                "path": body.path_pattern,
                "agent": body.agent_pattern,
                "start": body.start_date,
                "end": body.end_date,
                "max": body.max_results,
                "source": body.source_pattern,
            },
        )
    )


_BUCKETS = {"5m": "5 minutes", "1h": "1 hour", "1d": "1 day"}


@router.get(
    "/timeline/files",
    dependencies=[Depends(require(Permission.FILES_LIST))],
    summary="Submitted files per interval",
    description="Files submitted (not derived from another) in [start, end), counted per `bucket` from `start`.",
)
async def files_timeline(
    start: datetime, end: datetime, bucket: Literal["5m", "1h", "1d"] = Query("1h")
) -> list[dict[str, Any]]:
    if end <= start:
        raise HTTPException(status_code=400, detail="end must be after start")
    return await _run(
        lambda conn: _fetch_all(
            conn,
            "SELECT date_bin(%(bucket)s::interval, created_at, %(start)s) AS start, count(*) AS count"
            " FROM files_enriched WHERE originating_object_id IS NULL"
            " AND created_at >= %(start)s AND created_at < %(end)s GROUP BY 1 ORDER BY 1",
            {"bucket": _BUCKETS[bucket], "start": start, "end": end},
        )
    )


# ---------------------------------------------------------------------------------------------------------------------
# Shared settings: Yara rules, agent prompts, alert settings, symbol stores

_YARA_LIST = "SELECT name, source, enabled, alert_enabled, compile_error, created_at, updated_at FROM yara_rules"


@router.get(
    "/yara-rules",
    dependencies=[Depends(require_any(Permission.FILES_VIEW, Permission.YARA_MANAGE))],
    summary="The Yara rules (without their text)",
)
@any_project
async def yara_rules() -> list[dict[str, Any]]:
    return await _run(lambda conn: _fetch_all(conn, _YARA_LIST + " ORDER BY name"))


@router.get(
    "/yara-rules/{name}",
    dependencies=[Depends(require_any(Permission.FILES_VIEW, Permission.YARA_MANAGE))],
    summary="A Yara rule, with its text",
)
@any_project
async def yara_rule(name: str) -> dict[str, Any]:
    def work(conn: Any) -> dict[str, Any]:
        row = _fetch_one(conn, "SELECT name, content FROM yara_rules WHERE name = %s", (name,))
        if row is None:
            raise HTTPException(status_code=404, detail="Rule not found")
        return row

    return await _run(work)


class NewYaraRule(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    content: str = Field(..., min_length=1)
    source: str | None = Field(None, max_length=255)
    enabled: bool = True
    alert_enabled: bool = True


@router.post("/yara-rules", dependencies=[Depends(require(Permission.YARA_MANAGE))], summary="Add a Yara rule")
@any_project
async def add_yara_rule(body: NewYaraRule) -> dict[str, Any]:
    def work(conn: Any) -> dict[str, Any]:
        try:
            row = _fetch_one(
                conn,
                "INSERT INTO yara_rules (name, content, source, enabled, alert_enabled)"
                " VALUES (%s, %s, %s, %s, %s) RETURNING name, content, source, enabled, alert_enabled, compile_error,"
                " created_at, updated_at",
                (body.name, body.content, body.source, body.enabled, body.alert_enabled),
            )
        except psycopg.errors.UniqueViolation as e:
            raise HTTPException(status_code=409, detail=f"A rule named {body.name} exists") from e
        assert row is not None
        return row

    return await _run(work, write=True)


class YaraRuleChange(BaseModel):
    content: str | None = Field(None, min_length=1)
    enabled: bool | None = None


@router.patch(
    "/yara-rules/{name}", dependencies=[Depends(require(Permission.YARA_MANAGE))], summary="Change a Yara rule"
)
@any_project
async def change_yara_rule(name: str, body: YaraRuleChange) -> dict[str, int]:
    changes = body.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(status_code=400, detail="Nothing to change")

    def work(conn: Any) -> dict[str, int]:
        sets: list[sql.Composable] = [sql.SQL("{} = {}").format(sql.Identifier(k), sql.Placeholder(k)) for k in changes]
        if "content" in changes:
            sets.append(sql.SQL("updated_at = now()"))
        with conn.cursor() as cur:
            cur.execute(
                sql.SQL("UPDATE yara_rules SET {} WHERE name = {}").format(
                    sql.SQL(", ").join(sets), sql.Placeholder("name")
                ),
                {**changes, "name": name},
            )
            if cur.rowcount == 0:
                raise HTTPException(status_code=404, detail="Rule not found")
            return {"affected_rows": cur.rowcount}

    return await _run(work, write=True)


@router.get(
    "/agent-prompts/{name}",
    dependencies=[Depends(require_any(Permission.ASSISTANTS_CHAT, Permission.SETTINGS_MANAGE))],
    summary="An agent's prompt",
)
@any_project
async def agent_prompt(name: str) -> dict[str, Any] | None:
    return await _run(
        lambda conn: _fetch_one(
            conn, "SELECT name, description, prompt, enabled FROM agent_prompts WHERE name = %s", (name,)
        )
    )


class AgentPrompt(BaseModel):
    prompt: str = Field(..., min_length=1)
    description: str | None = None


@router.put(
    "/agent-prompts/{name}",
    dependencies=[Depends(require(Permission.SETTINGS_MANAGE))],
    summary="Set an agent's prompt",
)
@any_project
async def put_agent_prompt(name: str, body: AgentPrompt) -> dict[str, str]:
    def work(conn: Any) -> dict[str, str]:
        conn.execute(
            "INSERT INTO agent_prompts (name, prompt, description, enabled) VALUES (%(name)s, %(prompt)s,"
            " %(description)s, true) ON CONFLICT (name) DO UPDATE SET prompt = EXCLUDED.prompt,"
            " description = COALESCE(EXCLUDED.description, agent_prompts.description), updated_at = now()",
            {"name": name, "prompt": body.prompt, "description": body.description},
        )
        return {"name": name}

    return await _run(work, write=True)


_ALERT_SETTINGS = (
    "alerting_enabled",
    "minimum_severity",
    "category_excluded",
    "category_included",
    "file_path_excluded_regex",
    "file_path_included_regex",
    "llm_triage_values_to_alert",
)


@router.get(
    "/alert-settings", dependencies=[Depends(require(Permission.SETTINGS_MANAGE))], summary="The alert settings"
)
@any_project
async def alert_settings() -> dict[str, Any] | None:
    return await _run(
        lambda conn: _fetch_one(conn, f"SELECT {', '.join(_ALERT_SETTINGS)} FROM alert_settings WHERE id = 1")  # noqa: S608
    )


class AlertSettings(BaseModel):
    alerting_enabled: bool | None = None
    minimum_severity: int | None = Field(None, ge=0, le=10)
    category_excluded: list[str] | None = None
    category_included: list[str] | None = None
    file_path_excluded_regex: list[str] | None = None
    file_path_included_regex: list[str] | None = None
    llm_triage_values_to_alert: list[str] | None = None


@router.patch(
    "/alert-settings",
    dependencies=[Depends(require(Permission.SETTINGS_MANAGE))],
    summary="Change the alert settings",
    description="Only the settings given change.",
)
@any_project
async def change_alert_settings(body: AlertSettings) -> dict[str, Any]:
    changes = body.model_dump(exclude_none=True)
    if not changes:
        raise HTTPException(status_code=400, detail="Nothing to change")

    def work(conn: Any) -> dict[str, Any]:
        conn.execute("INSERT INTO alert_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING")
        sets = sql.SQL(", ").join(sql.SQL("{} = {}").format(sql.Identifier(k), sql.Placeholder(k)) for k in changes)
        conn.execute(sql.SQL("UPDATE alert_settings SET {}, updated_at = now() WHERE id = 1").format(sets), changes)
        return changes

    return await _run(work, write=True)


_STORE_FIELDS = (
    "name, url, enabled, priority, auth_type, has_secret, last_status, last_error, last_checked_at, created_at,"
    " updated_at"
)


@router.get("/symbol-stores", dependencies=[Depends(require(Permission.SETTINGS_MANAGE))], summary="The symbol stores")
@any_project
async def symbol_stores() -> list[dict[str, Any]]:
    return await _run(
        lambda conn: _fetch_all(conn, f"SELECT {_STORE_FIELDS} FROM symbol_stores ORDER BY priority, name")  # noqa: S608
    )


class SymbolStore(BaseModel):
    name: str
    url: str
    enabled: bool = False
    priority: int = Field(100, ge=0, le=100_000)
    auth_type: Literal["none", "basic", "bearer"] = "none"
    auth_secret: str | None = None


class SymbolStoreChange(BaseModel):
    url: str | None = None
    enabled: bool | None = None
    priority: int | None = Field(None, ge=0, le=100_000)
    auth_type: Literal["none", "basic", "bearer"] | None = None
    auth_secret: str | None = Field(None, description="'' clears it")


def _store_check(e: psycopg.errors.CheckViolation) -> HTTPException:
    return HTTPException(status_code=400, detail=f"Invalid symbol store: {e.diag.constraint_name}")


@router.post(
    "/symbol-stores", dependencies=[Depends(require(Permission.SETTINGS_MANAGE))], summary="Add a symbol store"
)
@any_project
async def add_symbol_store(body: SymbolStore) -> dict[str, Any]:
    def work(conn: Any) -> dict[str, Any]:
        try:
            row = _fetch_one(
                conn,
                "INSERT INTO symbol_stores (name, url, enabled, priority, auth_type, auth_secret)"  # noqa: S608
                f" VALUES (%s, %s, %s, %s, %s, %s) RETURNING {_STORE_FIELDS}",
                (body.name, body.url, body.enabled, body.priority, body.auth_type, body.auth_secret or None),
            )
        except psycopg.errors.UniqueViolation as e:
            raise HTTPException(status_code=409, detail=f"A symbol store named {body.name} exists") from e
        except psycopg.errors.CheckViolation as e:
            raise _store_check(e) from e
        assert row is not None
        return row

    return await _run(work, write=True)


@router.patch(
    "/symbol-stores/{name}",
    dependencies=[Depends(require(Permission.SETTINGS_MANAGE))],
    summary="Change a symbol store",
)
@any_project
async def change_symbol_store(name: str, body: SymbolStoreChange) -> dict[str, Any]:
    changes = body.model_dump(exclude_unset=True)
    if "auth_secret" in changes and changes["auth_secret"] == "":
        changes["auth_secret"] = None
    if not changes:
        raise HTTPException(status_code=400, detail="Nothing to change")

    def work(conn: Any) -> dict[str, Any]:
        sets = sql.SQL(", ").join(sql.SQL("{} = {}").format(sql.Identifier(k), sql.Placeholder(k)) for k in changes)
        try:
            row = _fetch_one(
                conn,
                sql.SQL("UPDATE symbol_stores SET {}, updated_at = now() WHERE name = {} RETURNING {}").format(
                    sets, sql.Placeholder("name"), sql.SQL(_STORE_FIELDS)
                ),
                {**changes, "name": name},
            )
        except psycopg.errors.CheckViolation as e:
            raise _store_check(e) from e
        if row is None:
            raise HTTPException(status_code=404, detail="Symbol store not found")
        return row

    return await _run(work, write=True)


@router.delete(
    "/symbol-stores/{name}",
    dependencies=[Depends(require(Permission.SETTINGS_MANAGE))],
    summary="Delete a symbol store",
)
@any_project
async def delete_symbol_store(name: str) -> Response:
    def work(conn: Any) -> None:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM symbol_stores WHERE name = %s", (name,))
            if cur.rowcount == 0:
                raise HTTPException(status_code=404, detail="Symbol store not found")

    await _run(work, write=True)
    return Response(status_code=204)
