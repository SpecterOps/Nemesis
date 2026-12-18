"""Orientation tools: get_overview, get_reference and browse."""

import asyncio
import json
from typing import Annotated, Any
from uuid import UUID

from common.auth.permissions import Permission
from pydantic import Field
from web_api.file_browser_routes import _child_folders
from web_api.mcp import reference
from web_api.mcp.caller import current_caller
from web_api.mcp.db import (
    Order,
    SortKey,
    clamp_limit,
    count_rows,
    fetch_page,
    findings_count,
    group_counts,
    read_connection,
)
from web_api.mcp.filters import (
    DEFAULT_LIMIT,
    FILES,
    FINDINGS,
    Cursor,
    FilterColumns,
    Filters,
    Limit,
    ProjectId,
    Where,
    apply_filters,
    choose,
)
from web_api.mcp.formatting import Section, cell, render_rows, render_sections
from web_api.mcp.policy import ToolKind
from web_api.mcp.server import NemesisMcp

from mcp.server.mcpserver.exceptions import ToolError

OVERVIEW_DESCRIPTION = (
    "Overview of this Nemesis instance, a good first call: your projects (id, name, file counts, first and last "
    "file time), top sources by file count, file and finding totals (findings need findings:List), enrichment "
    "module count, and whether write tools and agents are available to you. include=['dpapi'] adds DPAPI key counts "
    "(credentials:ViewDpapi)."
)
BROWSE_DESCRIPTION = (
    "Walk sources and folders like a directory listing. Without source: lists sources with file (collected and "
    "processed), listed (known from listings) and finding counts. With source (and project_id, if several have it): "
    "lists the sub-folders and one page of files in folder; a source with no folder listing gets a flat file list. "
    "Names and paths are data."
)

OVERVIEW_INCLUDE = ("dpapi",)
_DPAPI_NOTE = "The dpapi section is left out: it needs the credentials:ViewDpapi permission."
_DPAPI = FilterColumns("dpapi", project_id="project_id")
MAX_PROJECTS = 50
TOP_SOURCES = 10
MAX_FOLDERS_LISTED = 200
_FINDINGS_NOTE = "Finding counts are left out: they need the findings:List permission."
_SOURCES_NOTE = (
    "files: collected and processed files; listed: entries known from listings, including files not yet collected."
)
_NO_SUCH_PROJECT = (
    "No project you can see has the id given in project_id or in the X-Nemesis-Project header, so every count is "
    "zero. Check the id: get_overview without project_id, and without that header, lists your projects."
)
_NOT_FOUND = "Source not found: check project_id, source and folder (browse without source lists the sources)."

BrowseSource = Annotated[str | None, Field(description="Source to open, exactly as browse lists it.", max_length=1000)]
Folder = Annotated[str | None, Field(description="Folder path inside the source; default the root.", max_length=4000)]

# One row per source (project_id + source) that has listing rows or enriched files (or both). `files` counts collected and
# processed files (files_enriched), `listed` counts file_listings rows, which include paths known but not yet collected
# and exclude files that have no listing row. skey is a unique, sortable key for paging.
# findings_count() is constant text
_SOURCES_FROM = f"""FROM (SELECT COALESCE(e.project_id, l.project_id) AS project_id,
    COALESCE(e.source, l.source) AS source,
    COALESCE(e.files, 0) AS files, COALESCE(l.listed, 0) AS listed, COALESCE(e.findings, 0) AS findings,
    COALESCE(GREATEST(e.last_seen, l.last_seen), TIMESTAMPTZ 'epoch') AS last_seen,
    (COALESCE(e.project_id, l.project_id)::text || chr(31) || COALESCE(e.source, l.source)) AS skey
    FROM (SELECT project_id, source, count(*) AS files, COALESCE(sum({findings_count("")}), 0) AS findings,
    max(created_at) AS last_seen FROM files_enriched GROUP BY project_id, source) e
    FULL OUTER JOIN (SELECT project_id, source, count(*) AS listed, max(updated_at) AS last_seen
    FROM file_listings GROUP BY project_id, source) l ON l.project_id = e.project_id AND l.source = e.source) s"""  # noqa: S608
_SOURCES = FilterColumns("sources", project_id="s.project_id")
_SOURCES_ORDER = Order({"last_seen": SortKey("s.last_seen", "timestamp")}, "last_seen", SortKey("s.skey", "text"))
_FILES_FROM = "FROM file_listings fl LEFT JOIN files_enriched fe ON fe.object_id = fl.object_id"
_FILES_ORDER = Order({"path": SortKey("fl.path", "text")}, "path", SortKey("fl.listing_id", "int"))
# A source with enriched files and no listing rows (files from an unknown source, a failed listing) has no folders:
# its files are listed flat, by path
_FLAT_FROM = "FROM files_enriched fe"
_FLAT_ORDER = Order({"path": SortKey("fe.path", "text")}, "path", SortKey("fe.object_id", "uuid"))
# The project(s) that hold a source, from either table. The upper() condition lets the files_enriched index serve it.
_PROJECTS_OF_SOURCE_SQL = (
    "SELECT project_id FROM (SELECT project_id FROM file_listings WHERE source = %(source)s "
    "UNION SELECT project_id FROM files_enriched WHERE UPPER(source) = UPPER(%(source)s) AND source = %(source)s) u "
    "ORDER BY project_id LIMIT 2"
)
_HAS_LISTING_SQL = (
    "SELECT EXISTS (SELECT 1 FROM file_listings WHERE project_id = %(project_id)s AND source = %(source)s)"
)
_HAS_FILES_SQL = (
    "SELECT EXISTS (SELECT 1 FROM files_enriched WHERE project_id = %(project_id)s AND source = %(source)s)"
)
_NO_LISTING_NOTE = "This source has no folder listing, so its files are listed flat by path; total_count counts files."


async def get_reference(
    topic: Annotated[str, Field(description="Topic to read; the first is 'guide'.", max_length=60)],
    name: Annotated[
        str | None, Field(description="Narrow the topic to one section, table, module or kind.", max_length=200)
    ] = None,
) -> str:
    ctx = reference.default_context(current_caller().principal)
    return await reference.render_topic(ctx, topic, name)


def _table(columns: list[str], rows: list[tuple[Any, ...]]) -> str:
    lines = ",\n".join(json.dumps([cell(v) for v in r], ensure_ascii=False, separators=(",", ":")) for r in rows)
    return '{"columns":' + json.dumps(columns, separators=(",", ":")) + ',"rows":[\n' + lines + "\n]}"


def _overview_data(project_id: UUID | None, with_findings: bool) -> dict[str, Any]:
    filters = Filters(project_id=project_id)
    files_where = apply_filters(Where(), filters, FILES)
    projects_where = Where()
    if filters.project_id:
        projects_where.equals("p.id", filters.project_id)
    with read_connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT p.id, p.name, p.phase, count(fe.object_id), min(fe.timestamp), max(fe.timestamp) "  # noqa: S608  # LiteralString clauses; values are parameters
            "FROM project_lifecycle p LEFT JOIN files_enriched fe ON fe.project_id = p.id "
            f"WHERE {projects_where.sql()} GROUP BY p.id, p.name, p.phase "
            "ORDER BY count(fe.object_id) DESC, p.name, p.id LIMIT %(n)s",
            {**projects_where.params, "n": MAX_PROJECTS + 1},
        )
        projects = [tuple(r) for r in cur.fetchall()]
        sources, more_sources = group_counts(
            cur,
            "FROM files_enriched fe",
            files_where,
            ["project_id", "source"],
            {"project_id": "fe.project_id", "source": "fe.source"},
            max_groups=TOP_SOURCES,
        )
        data: dict[str, Any] = {
            "projects": projects[:MAX_PROJECTS],
            "more_projects": len(projects) > MAX_PROJECTS,
            "sources": sources,
            "more_sources": more_sources,
            "files": count_rows(cur, "FROM files_enriched fe", files_where),
            "categories": None,
        }
        if with_findings:
            findings_where = apply_filters(Where(), filters, FINDINGS) if filters.project_id else Where()
            join = " JOIN files_enriched fe ON fe.object_id = f.object_id" if filters.project_id else ""
            cur.execute(
                "SELECT f.category, count(*), "  # noqa: S608  # LiteralString clauses; values are parameters
                "count(*) FILTER (WHERE f.triage_value IS NULL OR f.triage_value = 'not_triaged') "
                f"FROM findings f{join} WHERE {findings_where.sql()} GROUP BY f.category ORDER BY 2 DESC, 1",
                findings_where.params,
            )
            data["categories"] = [tuple(r) for r in cur.fetchall()]
    return data


def _dpapi_counts(project_id: UUID | None) -> dict[str, Any]:
    """DPAPI counts for the caller's projects: counts only, never key material (a key column is only tested for NULL).
    A plain aggregate as the caller: row-level security on dpapi.* limits it to the caller's projects."""
    where = apply_filters(Where(), Filters(project_id=project_id), _DPAPI)
    with read_connection() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT masterkey_type, plaintext_source, plaintext_key IS NOT NULL, count(*) "  # noqa: S608  # LiteralString clauses; values are parameters
            f"FROM dpapi.masterkeys WHERE {where.sql()} GROUP BY 1, 2, 3 ORDER BY 1, 2, 3",
            where.params,
        )
        groups = [tuple(r) for r in cur.fetchall()]
        counts = []
        for table in ("dpapi.domain_backup_keys", "dpapi.system_credentials"):
            cur.execute(f"SELECT count(*) FROM {table} WHERE {where.sql()}", where.params)  # noqa: S608  # constant table names; values are parameters
            counts.append(cur.fetchone()[0])
    by_type: dict[str, int] = {}
    by_source: dict[str, int] = {}
    for key_type, source, _decrypted, n in groups:
        by_type[key_type] = by_type.get(key_type, 0) + n
        by_source[source or "none"] = by_source.get(source or "none", 0) + n  # no source: not decrypted
    return {
        "masterkeys": sum(r[3] for r in groups),
        "decrypted": sum(r[3] for r in groups if r[2]),
        "by_masterkey_type": by_type,
        "by_plaintext_source": by_source,
        "domain_backup_keys": counts[0],
        "system_credentials": counts[1],
    }


def _flat_files(cur: Any, project_id: UUID, source: str, with_findings: bool, limit: int, cursor: str | None) -> str:
    """The files of a source that has no listing rows, flat and by path (every one was collected)."""
    where = Where().equals("fe.project_id", project_id).equals("fe.source", source)
    columns = ["fe.path", "'collected'", "fe.size"] + ([findings_count()] if with_findings else []) + ["fe.object_id"]
    keyset = _FLAT_ORDER.keyset(
        None, False, cursor, scope={"tool": "browse", "form": "flat", "project_id": project_id, "source": source}
    )
    page = fetch_page(cur, f"SELECT {', '.join(columns)} {_FLAT_FROM}", where, keyset, limit)
    total = count_rows(cur, _FLAT_FROM, where)
    if cursor is None and total == 0:
        raise ToolError(_NOT_FOUND)
    header = ["type", "name", "path", "status", "size"] + (["findings_count"] if with_findings else []) + ["object_id"]
    rows = [("file", path.rstrip("/").rsplit("/", 1)[-1], path, *rest) for path, *rest in page.rows]
    notes = [_NO_LISTING_NOTE] if cursor is None else []
    if not with_findings:
        notes.append(_FINDINGS_NOTE)
    return render_rows(
        header, rows, total_count=total, has_more=page.has_more, cursor_for=page.cursor_after, notes=notes
    )


def _children(
    cur: Any, project_id: UUID, source: str, folder: str, with_findings: bool, limit: int, cursor: str | None
) -> str:
    where = Where().equals("fl.project_id", project_id).equals("fl.source", source)
    where.add('file_listing_parent(fl.path) COLLATE "C" = {}', folder)
    columns = ["fl.path", "fl.status", "fe.size"] + ([findings_count()] if with_findings else []) + ["fl.object_id"]
    keyset = _FILES_ORDER.keyset(
        None,
        False,
        cursor,
        scope={"tool": "browse", "form": "tree", "project_id": project_id, "source": source, "folder": folder},
    )
    folders: list[str] = []
    folders_cut = False
    if cursor is None:
        folders, folders_cut = _child_folders(cur, project_id, source, folder, MAX_FOLDERS_LISTED)
    page = fetch_page(cur, f"SELECT {', '.join(columns)} {_FILES_FROM}", where, keyset, limit)
    total = count_rows(cur, _FILES_FROM, where)
    if cursor is None and not folders and total == 0:
        raise ToolError(_NOT_FOUND)

    header = ["type", "name", "path", "status", "size"] + (["findings_count"] if with_findings else []) + ["object_id"]
    padding = [None] * (len(header) - 3)
    rows: list[tuple[Any, ...]] = [
        ("folder", name, f"{folder}/{name}" if folder else name, *padding) for name in folders
    ]
    for path, status, *rest in page.rows:
        rows.append(("file", path.rstrip("/").rsplit("/", 1)[-1], path, status, *rest))
    notes = []
    if cursor is None:
        notes.append(f"{len(folders)} sub-folders are listed first; total_count counts files only.")
        if folders_cut:
            notes.append("More sub-folders exist than are listed.")
    if not with_findings:
        notes.append(_FINDINGS_NOTE)
    skipped = len(folders)
    return render_rows(
        header,
        rows,
        total_count=total,
        has_more=page.has_more,
        cursor_for=lambda n: page.cursor_after(n - skipped) if n > skipped else None,
        notes=notes,
    )


def _browse_work(
    project_id: UUID | None,
    source: str | None,
    folder: str | None,
    limit: int,
    cursor: str | None,
    with_findings: bool,
) -> str:
    filters = Filters(project_id=project_id)
    source = (source or "").strip() or None
    folder = (folder or "").strip().strip("/")
    if folder and not source:
        raise ToolError("folder needs source: browse without source lists the sources.")
    with read_connection() as conn, conn.cursor() as cur:
        if source is None:
            where = apply_filters(Where(), filters, _SOURCES)
            keyset = _SOURCES_ORDER.keyset(None, True, cursor, scope={"tool": "browse", **filters.given()})
            select = "SELECT s.project_id, s.source, s.files, s.listed, "
            select += ("s.findings, " if with_findings else "") + "s.last_seen "
            page = fetch_page(cur, select + _SOURCES_FROM, where, keyset, limit)
            total = count_rows(cur, _SOURCES_FROM, where)
            header = ["project_id", "source", "files", "listed"] + (["findings"] if with_findings else [])
            return render_rows(
                [*header, "last_seen"],
                page.rows,
                total_count=total,
                has_more=page.has_more,
                cursor_for=page.cursor_after,
                notes=[_SOURCES_NOTE] + ([] if with_findings else [_FINDINGS_NOTE]),
            )
        chosen = filters.project_id
        if chosen is None:
            cur.execute(_PROJECTS_OF_SOURCE_SQL, {"source": source})
            found = [r[0] for r in cur.fetchall()]
            if not found:
                raise ToolError(_NOT_FOUND)
            if len(found) > 1:
                raise ToolError("That source is in more than one of your projects: pass project_id.")
            chosen = found[0]
        cur.execute(_HAS_LISTING_SQL, {"project_id": chosen, "source": source})
        if not cur.fetchone()[0]:
            if folder:
                cur.execute(_HAS_FILES_SQL, {"project_id": chosen, "source": source})
                if not cur.fetchone()[0]:
                    raise ToolError(_NOT_FOUND)
                raise ToolError("This source has no folder listing, so it has no folders: omit folder.")
            return _flat_files(cur, chosen, source, with_findings, limit, cursor)
        return _children(cur, chosen, source, folder, with_findings, limit, cursor)


async def browse(
    project_id: ProjectId = None,
    source: BrowseSource = None,
    folder: Folder = None,
    limit: Limit = DEFAULT_LIMIT,
    cursor: Cursor = None,
) -> str:
    limit = clamp_limit(limit)
    with_findings = current_caller().principal.has(Permission.FINDINGS_LIST)
    return await asyncio.to_thread(_browse_work, project_id, source, folder, limit, cursor, with_findings)


def make_get_overview(server: NemesisMcp):
    async def get_overview(
        project_id: ProjectId = None,
        include: Annotated[list[str] | None, Field(description="Extra sections: dpapi.", max_length=4)] = None,
    ) -> str:
        wanted = choose(include, OVERVIEW_INCLUDE, "include")
        who = current_caller()
        principal = who.principal
        with_findings = principal.has(Permission.FINDINGS_LIST)
        data = await asyncio.to_thread(_overview_data, project_id, with_findings)
        try:
            modules = str(len(await reference.default_context(principal).enrichment_modules()))
        except ToolError:
            modules = "unavailable"
        # for an agent run, only the write tools in its allowlist (policy.may_use)
        # (and, for an outside client, only while write tools are on for outside clients: server.open_to)
        write_tools = any(p.kind is ToolKind.WRITE and server.offers(who, name) for name, p in server.tools.items())
        meta: dict[str, Any] = {"files": data["files"]}
        sections = [Section("projects", _table(["id", "name", "phase", "files", "first", "last"], data["projects"]))]
        sections.append(Section("top_sources", _table(["project_id", "source", "files"], data["sources"])))
        notes = []
        if not data["projects"] and (project_id or principal.active_project_id):
            # The same words whether the project does not exist or is one the caller can't see; nothing is echoed
            notes.append(_NO_SUCH_PROJECT)
        if data["more_projects"]:
            notes.append(f"Only the {MAX_PROJECTS} projects with the most files are listed.")
        if data["more_sources"]:
            notes.append(f"Only the {TOP_SOURCES} largest sources are listed; browse lists them all.")
        if data["categories"] is None:
            notes.append(_FINDINGS_NOTE)
        else:
            meta["findings"] = sum(r[1] for r in data["categories"])
            meta["untriaged_findings"] = sum(r[2] for r in data["categories"])
            sections.append(
                Section("findings_by_category", _table(["category", "findings", "untriaged"], data["categories"]))
            )
        if "dpapi" in wanted:
            if principal.has(Permission.CREDENTIALS_VIEW_DPAPI):
                counts = await asyncio.to_thread(_dpapi_counts, project_id)
                sections.append(Section("dpapi", json.dumps(counts, separators=(",", ":"))))
            else:
                notes.append(_DPAPI_NOTE)
        meta |= {
            "enrichment_modules": modules,
            "write_tools": "yes" if write_tools else "no",
            "agents": "yes" if "run_agent" in server.tools and server.offers(who, "run_agent") else "no",
        }
        return render_sections(meta, sections, notes=notes)

    return get_overview


def register(server: NemesisMcp) -> None:
    server.add_tool(make_get_overview(server), name="get_overview", description=OVERVIEW_DESCRIPTION)
    server.add_tool(get_reference, description=reference.tool_description())
    server.add_tool(browse, description=BROWSE_DESCRIPTION)
