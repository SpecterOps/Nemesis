"""search_extracted_data: structured records that parsers extracted into their own tables, one handler per `kind`.

A new kind is a new entry in KINDS (and in reference.EXTRACTED_DATA_KINDS, which the `extracted_data_kinds`
reference topic is generated from), not a new tool. The sorts and group_by names a kind offers come from that
reference entry, so the tool and the topic cannot disagree; this module only says which SQL each name means.

Rows are read as the caller, under row-level security: every table here (`chromium.logins`, `.cookies`, `.history`,
`.downloads` and `file_listings`) carries its own `project_id` column, and its policy shows a row only when that project
is one of the caller's.
"""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any

from pydantic import Field
from web_api.mcp.caller import current_caller
from web_api.mcp.db import Order, SortKey, clamp_limit, count_rows, fetch_page, group_counts, read_connection
from web_api.mcp.filters import (
    COOKIES,
    DEFAULT_LIMIT,
    FILE_LISTINGS,
    LOGINS,
    AgentId,
    Cursor,
    EndTime,
    FilterColumns,
    Filters,
    GroupBy,
    Limit,
    PathLike,
    ProjectId,
    Sort,
    Source,
    StartTime,
    Where,
    apply_filters,
    choose,
    contains_pattern,
    refuse_cursor_with_group_by,
)
from web_api.mcp.formatting import render_groups, render_rows
from web_api.mcp.reference import EXTRACTED_DATA_KINDS
from web_api.mcp.server import NemesisMcp

from mcp.server.mcpserver.exceptions import ToolError

_TEXT = 255


@dataclass(frozen=True)
class Params:
    """The kind-specific and shared text filters of one call, blank text already taken as not given."""

    url_or_host: str | None = None
    username: str | None = None
    browser: str | None = None
    decrypted_only: bool = False
    name: str | None = None
    not_expired: bool = False
    status: str | None = None

    def given(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v}


@dataclass(frozen=True)
class KindHandler:
    """The SQL of one kind. Every string is a constant of this module; sort and group_by names are the reference
    entry's, each mapped here to a column expression."""

    filter_columns: FilterColumns
    from_clause: str
    select: str  # the columns after the originating file's, in the order of COLUMNS
    columns: tuple[str, ...]  # the result's columns
    sorts: dict[str, SortKey]  # every name the reference lists; none may be NULL
    groups: dict[str, str]
    alias: str
    add_conditions: Callable[[Where, Params], None]
    kind_filters: frozenset[str]  # the text and flag filters (not the shared ones) this kind takes
    file_select: str  # source, project_id, the originating object_id and path: the first four columns of a row
    id_column: str = "id"  # the table's unique column, which breaks ties in the sort


_FILE_COLUMNS = ("source", "project_id", "object_id", "file_path")
_EPOCH = "COALESCE({}, 'epoch'::timestamptz)"
# The statuses of file_listings (its CHECK constraint)
LISTING_STATUSES = ("needs_to_be_collected", "not_exists", "collected", "not_wanted")
# The browser tables have no path or source-of-time columns of the shared names: say which column each filter uses
HISTORY = FilterColumns(
    "chromium.history",
    project_id="h.project_id",
    source="h.source",
    agent_id="h.agent_id",
    time="h.last_visit_time",
)
DOWNLOADS = FilterColumns(
    "chromium.downloads",
    project_id="d.project_id",
    source="d.source",
    agent_id="d.agent_id",
    path="d.download_path",
    time="d.start_time",
)


def _contains(where: Where, expression: str, term: str) -> None:
    where.add(f"{expression} ILIKE {{}} ESCAPE '\\'", contains_pattern(term))


def _login_conditions(where: Where, p: Params) -> None:
    if p.url_or_host:
        pattern = contains_pattern(p.url_or_host)
        where.add("(l.origin_url ILIKE {} ESCAPE '\\' OR l.signon_realm ILIKE {} ESCAPE '\\')", pattern, pattern)
    if p.username:
        # the account name saved with the login, or the profile's user the file came from
        pattern = contains_pattern(p.username)
        where.add("(l.username_value ILIKE {} ESCAPE '\\' OR l.username ILIKE {} ESCAPE '\\')", pattern, pattern)
    if p.browser:
        _contains(where, "l.browser", p.browser)
    if p.decrypted_only:
        where.add("l.is_decrypted IS TRUE")


def _cookie_conditions(where: Where, p: Params) -> None:
    if p.url_or_host:
        _contains(where, "c.host_key", p.url_or_host)
    if p.username:
        _contains(where, "c.username", p.username)
    if p.browser:
        _contains(where, "c.browser", p.browser)
    if p.name:
        _contains(where, "c.name", p.name)
    if p.decrypted_only:
        where.add("c.is_decrypted IS TRUE")
    if p.not_expired:
        where.add("(c.expires_utc IS NULL OR c.expires_utc > now())")


def _history_conditions(where: Where, p: Params) -> None:
    if p.url_or_host:
        _contains(where, "h.url", p.url_or_host)
    if p.username:
        _contains(where, "h.username", p.username)
    if p.browser:
        _contains(where, "h.browser", p.browser)
    if p.name:  # the page title
        _contains(where, "h.title", p.name)


def _download_conditions(where: Where, p: Params) -> None:
    if p.url_or_host:
        _contains(where, "d.url", p.url_or_host)
    if p.username:
        _contains(where, "d.username", p.username)
    if p.browser:
        _contains(where, "d.browser", p.browser)


def _listing_conditions(where: Where, p: Params) -> None:
    if p.status:
        where.add("fl.status = {}", p.status)


def _groups(a: str) -> dict[str, str]:
    names = ("source", "project_id", "browser", "username", "encryption_type", "is_decrypted")
    return {n: f"{a}.{n}" for n in names}


def _browser_groups(a: str) -> dict[str, str]:
    return {n: f"{a}.{n}" for n in ("source", "project_id", "browser", "username")}


def _host(a: str) -> str:
    """The host of a url (NULL when there is none): the part between '://' and the next '/', '?', '#' or ':'."""
    return rf"substring({a}.url from '^[A-Za-z][A-Za-z0-9+.-]*://([^/?#:]+)')"


def _file_join(a: str) -> str:
    return f"LEFT JOIN files_enriched fe ON fe.object_id = {a}.originating_object_id"


def _file(a: str) -> str:
    return f"{a}.source, {a}.project_id, {a}.originating_object_id, fe.path"


KINDS: dict[str, KindHandler] = {
    "browser_logins": KindHandler(
        filter_columns=LOGINS,
        from_clause=f"FROM chromium.logins l {_file_join('l')}",
        select=(
            "l.username, l.browser, l.origin_url, l.username_value, l.password_value_dec, l.is_decrypted, "
            "l.encryption_type, l.date_created, l.date_last_used, l.times_used"
        ),
        columns=(
            "username",
            "browser",
            "origin_url",
            "username_value",
            "password",
            "is_decrypted",
            "encryption_type",
            "date_created",
            "date_last_used",
            "times_used",
        ),
        sorts={
            "date_last_used": SortKey(_EPOCH.format("l.date_last_used"), "timestamp"),
            "times_used": SortKey("COALESCE(l.times_used, 0)", "int"),
            "date_created": SortKey(_EPOCH.format("l.date_created"), "timestamp"),
        },
        groups=_groups("l"),
        alias="l",
        add_conditions=_login_conditions,
        kind_filters=frozenset({"url_or_host", "username", "browser", "decrypted_only"}),
        file_select=_file("l"),
    ),
    "browser_cookies": KindHandler(
        filter_columns=COOKIES,
        from_clause=f"FROM chromium.cookies c {_file_join('c')}",
        select=(
            "c.username, c.browser, c.host_key, c.name, c.path, c.value_dec, c.expires_utc, c.last_access_utc, "
            "c.is_secure, c.is_httponly, c.samesite, c.is_decrypted"
        ),
        columns=(
            "username",
            "browser",
            "host_key",
            "name",
            "path",
            "value",
            "expires_utc",
            "last_access_utc",
            "is_secure",
            "is_httponly",
            "samesite",
            "is_decrypted",
        ),
        sorts={
            "last_access_utc": SortKey(_EPOCH.format("c.last_access_utc"), "timestamp"),
            "expires_utc": SortKey(_EPOCH.format("c.expires_utc"), "timestamp"),
            "creation_utc": SortKey(_EPOCH.format("c.creation_utc"), "timestamp"),
        },
        groups={**_groups("c"), "host_key": "c.host_key"},
        alias="c",
        add_conditions=_cookie_conditions,
        kind_filters=frozenset({"url_or_host", "username", "browser", "decrypted_only", "name", "not_expired"}),
        file_select=_file("c"),
    ),
    "browser_history": KindHandler(
        filter_columns=HISTORY,
        from_clause=f"FROM chromium.history h {_file_join('h')}",
        select="h.username, h.browser, h.url, h.title, h.visit_count, h.last_visit_time",
        columns=("username", "browser", "url", "title", "visit_count", "last_visit_time"),
        sorts={
            "last_visit_time": SortKey(_EPOCH.format("h.last_visit_time"), "timestamp"),
            "visit_count": SortKey("COALESCE(h.visit_count, 0)", "int"),
        },
        groups={**_browser_groups("h"), "host": _host("h")},
        alias="h",
        add_conditions=_history_conditions,
        kind_filters=frozenset({"url_or_host", "username", "browser", "name"}),
        file_select=_file("h"),
    ),
    "browser_downloads": KindHandler(
        filter_columns=DOWNLOADS,
        from_clause=f"FROM chromium.downloads d {_file_join('d')}",
        select="d.username, d.browser, d.url, d.download_path, d.start_time, d.end_time, d.total_bytes",
        columns=("username", "browser", "url", "download_path", "start_time", "end_time", "total_bytes"),
        sorts={
            "start_time": SortKey(_EPOCH.format("d.start_time"), "timestamp"),
            "end_time": SortKey(_EPOCH.format("d.end_time"), "timestamp"),
            "total_bytes": SortKey("COALESCE(d.total_bytes, 0)", "int"),
        },
        groups={**_browser_groups("d"), "host": _host("d")},
        alias="d",
        add_conditions=_download_conditions,
        kind_filters=frozenset({"url_or_host", "username", "browser"}),
        file_select=_file("d"),
    ),
    "file_listings": KindHandler(
        filter_columns=FILE_LISTINGS,
        from_clause="FROM file_listings fl",
        select="fl.status, fl.created_at, fl.updated_at",
        columns=("status", "created_at", "updated_at"),
        sorts={
            "updated_at": SortKey(_EPOCH.format("fl.updated_at"), "timestamp"),
            "created_at": SortKey(_EPOCH.format("fl.created_at"), "timestamp"),
            "path": SortKey("fl.path", "text"),
        },
        groups={n: f"fl.{n}" for n in ("source", "project_id", "status")},
        alias="fl",
        add_conditions=_listing_conditions,
        kind_filters=frozenset({"status"}),
        # the listed path, and the collected file's object_id (NULL until it is collected)
        file_select="fl.source, fl.project_id, fl.object_id, fl.path",
        id_column="listing_id",
    ),
}
KIND_FILTERS = ("url_or_host", "username", "browser", "decrypted_only", "name", "not_expired", "status")


def _check_against_reference() -> None:
    """The reference lists the kinds, sorts and group_by names callers are told about; each must have SQL here."""
    if set(KINDS) != set(EXTRACTED_DATA_KINDS):
        raise RuntimeError("extracted.KINDS and reference.EXTRACTED_DATA_KINDS list different kinds")
    for kind, spec in EXTRACTED_DATA_KINDS.items():
        handler = KINDS[kind]
        if set(spec.sort) != set(handler.sorts) or spec.sort[0] != next(iter(handler.sorts)):
            raise RuntimeError(f"{kind}: sorts differ from the reference ({spec.sort})")
        if set(spec.group_by) != set(handler.groups):
            raise RuntimeError(f"{kind}: group_by names differ from the reference ({spec.group_by})")


_check_against_reference()


def _description() -> str:
    return (
        "Search records extracted from files (browser data), or file_listings: files known about but not yet "
        f"collected. kind: {', '.join(KINDS)}; get_reference('extracted_data_kinds') lists each kind's fields, "
        "sorts, group_by names and filters. Browser data needs credentials:ViewChromium. "
        "start_time/end_time: the record's time (per kind)."
    )


def _text(value: str | None) -> str | None:
    value = value.strip() if isinstance(value, str) else value
    return value or None


async def search_extracted_data(
    kind: Annotated[str, Field(description="Kind of record.", max_length=60)],
    project_id: ProjectId = None,
    source: Source = None,
    agent_id: AgentId = None,
    start_time: StartTime = None,
    end_time: EndTime = None,
    url_or_host: Annotated[str | None, Field(description="URL or host contains this.", max_length=1000)] = None,
    username: Annotated[str | None, Field(description="User contains this.", max_length=_TEXT)] = None,
    browser: Annotated[str | None, Field(description="Browser contains this.", max_length=_TEXT)] = None,
    decrypted_only: Annotated[bool, Field(description="Decrypted only (logins, cookies).")] = False,
    name: Annotated[str | None, Field(description="Cookie name or page title contains.", max_length=_TEXT)] = None,
    not_expired: Annotated[bool, Field(description="browser_cookies: unexpired only.")] = False,
    status: Annotated[str | None, Field(description="file_listings: status.", max_length=_TEXT)] = None,
    path: PathLike = None,
    group_by: GroupBy = None,
    sort: Sort = None,
    limit: Limit = DEFAULT_LIMIT,
    cursor: Cursor = None,
) -> str:
    kind = _text(kind) or ""
    if kind not in KINDS:
        raise ToolError(f"Unknown kind {kind[:60]!r}. Valid values: {', '.join(KINDS)}.")
    handler = KINDS[kind]
    principal = current_caller().principal
    needs = EXTRACTED_DATA_KINDS[kind].needs
    if needs is not None and not principal.has(needs):
        raise ToolError(f"{kind} needs the {needs.value} permission, which you do not have.")
    params = Params(
        _text(url_or_host), _text(username), _text(browser), decrypted_only, _text(name), not_expired, _text(status)
    )
    for filter_name in KIND_FILTERS:
        if getattr(params, filter_name) and filter_name not in handler.kind_filters:
            applies = [k for k, h in KINDS.items() if filter_name in h.kind_filters]
            raise ToolError(f"{filter_name} applies only to {', '.join(applies)}.")
    if params.status and params.status not in LISTING_STATUSES:
        raise ToolError(f"Unknown status {params.status[:60]!r}. Valid values: {', '.join(LISTING_STATUSES)}.")
    filters = Filters(
        project_id=project_id,
        source=source,
        agent_id=agent_id,
        path=path,
        start_time=start_time,
        end_time=end_time,
    )
    where = apply_filters(Where(), filters, handler.filter_columns)
    handler.add_conditions(where, params)
    chosen_groups = choose(group_by, handler.groups, "group_by", max_count=3)
    refuse_cursor_with_group_by(chosen_groups, cursor)
    limit = clamp_limit(limit)

    order = Order(handler.sorts, next(iter(handler.sorts)), SortKey(f"{handler.alias}.{handler.id_column}", "int"))
    scope = {"tool": "search_extracted_data", "kind": kind, **filters.given(), **params.given()}
    keyset = None if chosen_groups else order.keyset(sort, True, cursor, scope=scope)

    def work() -> str:
        with read_connection() as conn, conn.cursor() as cur:
            if keyset is None:
                rows, truncated = group_counts(cur, handler.from_clause, where, chosen_groups, handler.groups)
                return render_groups(chosen_groups, rows, truncated=truncated)
            select = f"SELECT {handler.file_select}, {handler.select} {handler.from_clause}"
            page = fetch_page(cur, select, where, keyset, limit)
            total = count_rows(cur, handler.from_clause, where)
            return render_rows(
                (*_FILE_COLUMNS, *handler.columns),
                page.rows,
                total_count=total,
                has_more=page.has_more,
                cursor_for=page.cursor_after,
            )

    return await asyncio.to_thread(work)


def register(server: NemesisMcp) -> None:
    server.add_tool(search_extracted_data, description=_description())
