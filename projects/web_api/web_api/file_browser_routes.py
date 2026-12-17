"""
File browser queries over `file_listings` / `file_linkings`, which are kept per project and source.

The frontend File Browser used to download every listing row of a source (and, per folder, the
whole subtree below it) and build the tree in the browser, which does not work with hundreds of
thousands of listings per source. These helpers return one folder level at a time:

- files directly inside a folder come from an index range scan on
  idx_file_listings_browse (project_id, source, parent_path, path), paged with a keyset cursor (the last path
  returned). parent_path is a stored column ("C" collation), not an expression: these queries run under row level
  security, where a predicate on a function that is not leakproof is never an index condition;
- sub-folders are enumerated with a "loose index scan" (recursive CTE) over the same index: one
  index probe per distinct child folder, independent of how many files live below it.

Folder paths are the UI form: leading slashes stripped, '/'-separated, '' for the root.

Containers: a file extracted from a container has the container's path, '!/', then its path inside it
(common.container_paths), so a container's members sit below a folder '<container>!'. Such a folder is shown as the
container's contents only when the source has a container_processing row at that path (an import Nemesis ran), not
because of the '!' alone: a real folder may end in '!', and a member's path comes from the archive. When the archive
itself is a listed file of the folder, its row carries ``contents_path`` and the '<container>!' folder is not listed
beside it; otherwise (an uploaded or mounted container, which is not stored) the folder is listed with
``container: true``. ``containers`` names the containers the current folder is inside, outermost first.

Every query runs in a read-only transaction with a statement timeout (STATEMENT_TIMEOUT_MS): Postgres cancels a
statement that runs longer (psycopg.errors.QueryCanceled) rather than keep working for a request nobody waits for.
"""

from typing import Any, LiteralString
from uuid import UUID

from common.auth.scoped import ScopedPool
from common.container_paths import CONTAINER_MARKER

DEFAULT_PAGE_SIZE = 200
MAX_PAGE_SIZE = 1000
MAX_FOLDERS = 5000

COLLECTION_STATUS = "needs_to_be_collected"

# How long one statement may run. Under the 60 s request timeout web_api applies to these routes.
STATEMENT_TIMEOUT_MS = 30_000
# The answer (HTTP 504) when Postgres cancelled a statement that ran longer
TIMEOUT_DETAIL = "The file browser query took longer than 30 seconds. Try again shortly."

PARENT = "parent_path"


def _stored_forms(paths: list[str]) -> list[str]:
    """PATHS (UI form) as container_path may hold them: with or without the leading slash."""
    unique = list(dict.fromkeys(paths))
    return unique + ["/" + path for path in unique]


def _read(pool: ScopedPool):
    """One read-only transaction as the caller, each statement limited to STATEMENT_TIMEOUT_MS."""
    return pool.connection(read_only=True, statement_timeout_ms=STATEMENT_TIMEOUT_MS)


def _normalize_folder(path: str | None) -> str:
    return (path or "").strip("/")


def _like_escape(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def list_sources(pool: ScopedPool) -> list[dict[str, Any]]:
    """Every project's file listing sources (those the caller can see) with total and per-status counts."""
    with _read(pool) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT fl.project_id, p.name, fl.source, fl.status, COUNT(*) FROM file_listings fl "
                "JOIN projects p ON p.id = fl.project_id "
                "GROUP BY fl.project_id, p.name, fl.source, fl.status ORDER BY lower(p.name), fl.project_id, fl.source"
            )
            sources: dict[tuple[UUID, str], dict[str, Any]] = {}
            for project_id, project_name, source, status, count in cur.fetchall():
                entry = sources.setdefault(
                    (project_id, source),
                    {
                        "project_id": project_id,
                        "project_name": project_name,
                        "source": source,
                        "total_files": 0,
                        "status_counts": {},
                    },
                )
                entry["total_files"] += count
                entry["status_counts"][status] = count
    return list(sources.values())


def _child_folders(cur, project_id: UUID, source: str, folder: str, max_folders: int) -> tuple[list[str], bool]:
    """Names of the immediate sub-folders of `folder` (C/byte order), and whether the list was truncated."""
    params: dict[str, Any]
    if folder:
        lower = folder + "/"  # descendants' parents are 'folder/...'
        upper = folder + "0"  # '0' is the byte after '/'
        offset = len(folder) + 2  # 1-based start of the part after 'folder/'
        range_cond = f"{PARENT} > %(lower)s AND {PARENT} < %(upper)s"
        params = {"project_id": project_id, "source": source, "lower": lower, "upper": upper}
    else:
        offset = 1
        range_cond = f"{PARENT} > ''"
        params = {"project_id": project_id, "source": source}

    # child(p) = first path segment of parent p below `folder`; full child path = folder/child.
    child_expr = "split_part(substr({p}, %(offset)s), '/', 1)"
    params["offset"] = offset
    params["prefix"] = folder + "/" if folder else ""
    # Each child folder c contributes up to 2 visits: a parent equal to prefix||c (c holds files) and
    # parents under prefix||c||'/' (deeper folders). In byte order those two ranges are not adjacent
    # (siblings such as 'c-x' or 'c.y' sort in between), so step monotonically:
    #   - from a parent equal to prefix||c   -> the next strictly greater parent;
    #   - from a parent inside prefix||c||'/' -> the first parent >= prefix||c||'0' ('0' follows '/').
    # Each step's prefix||c and prefix||c||'0' are columns of the walk (child, skip): under row level security only a
    # leakproof comparison of the parent with a plain value is an index condition, and compared with an expression
    # (string functions are not leakproof) each skip would read the folder's rows from the start of its range.
    # OFFSET 0 keeps the step's subquery from being inlined three times.
    params["max_steps"] = 2 * max_folders + 2
    child = "%(prefix)s || " + child_expr.format(p="p.parent")
    cur.execute(
        f"""
        WITH RECURSIVE walk(parent, child, skip, n) AS (
            SELECT p.parent, {child}, {child} || '0', 1
            FROM (SELECT {PARENT} AS parent FROM file_listings
                  WHERE project_id = %(project_id)s AND source = %(source)s AND {range_cond}
                  ORDER BY {PARENT} LIMIT 1) p
            UNION ALL
            SELECT p.parent, {child}, {child} || '0', w.n + 1
            FROM walk w
            CROSS JOIN LATERAL (
                SELECT CASE
                           WHEN w.parent = w.child THEN
                               (SELECT {PARENT} FROM file_listings
                                WHERE project_id = %(project_id)s AND source = %(source)s AND {range_cond}
                                  AND {PARENT} > w.parent
                                ORDER BY {PARENT} LIMIT 1)
                           ELSE
                               (SELECT {PARENT} FROM file_listings
                                WHERE project_id = %(project_id)s AND source = %(source)s AND {range_cond}
                                  AND {PARENT} >= w.skip
                                ORDER BY {PARENT} LIMIT 1)
                       END AS parent
                OFFSET 0
            ) p
            WHERE w.parent IS NOT NULL AND w.n < %(max_steps)s
        )
        SELECT {child_expr.format(p="parent")} FROM walk WHERE parent IS NOT NULL
        """,  # noqa: S608  # LiteralString clauses; values are parameters
        params,
    )
    rows = cur.fetchall()
    names = list(dict.fromkeys(row[0] for row in rows))
    names.sort(key=lambda name: (name.lower(), name))
    truncated = len(rows) >= params["max_steps"] or len(names) > max_folders
    return names[:max_folders], truncated


def _parent_of(path: str) -> str:
    return path.rsplit("/", 1)[0] if "/" in path else ""


def _containers_of(cur, project_id: UUID, source: str, paths: list[str]) -> set[str]:
    """Which of PATHS (UI form) are the paths of containers this source had extracted."""
    if not paths:
        return set()
    cur.execute(
        "SELECT DISTINCT ltrim(container_path, '/') FROM container_processing "
        "WHERE project_id = %s AND source = %s AND container_path = ANY(%s)",
        [project_id, source, _stored_forms(paths)],
    )
    return {row[0] for row in cur.fetchall()}


def _with_contents(cur, project_id: UUID, source: str, paths: list[str]) -> set[str]:
    """Which of PATHS (UI form) are containers this source had extracted that have listed members."""
    if not paths:
        return set()
    # Members' parents are '<c>!' or start with '<c>!/'; in byte order those are in the range ['<c>!', '<c>!0').
    # One index probe per container. Under row level security only a leakproof comparison with a row's column is an
    # index condition, so the bounds are plain columns (of a materialized CTE: inlined, they would be expressions of
    # container_processing's columns, and concatenation is not leakproof), and the probe is a LATERAL subquery with a
    # LIMIT, which is not flattened into a join that reads every listing of the source.
    cur.execute(
        f"""
        WITH c AS MATERIALIZED (
            SELECT DISTINCT ltrim(container_path, '/') AS path,
                   ltrim(container_path, '/') || '{CONTAINER_MARKER}' AS contents,
                   ltrim(container_path, '/') || '{CONTAINER_MARKER}/' AS below,
                   ltrim(container_path, '/') || '{CONTAINER_MARKER}0' AS beyond
            FROM container_processing
            WHERE project_id = %(project_id)s AND source = %(source)s AND container_path = ANY(%(paths)s)
        )
        SELECT c.path FROM c
        CROSS JOIN LATERAL (
            SELECT 1 FROM file_listings
            WHERE project_id = %(project_id)s AND source = %(source)s
              AND {PARENT} >= c.contents AND {PARENT} < c.beyond AND ({PARENT} = c.contents OR {PARENT} >= c.below)
            LIMIT 1
        ) member
        """,  # noqa: S608  # LiteralString clauses; values are parameters
        {"project_id": project_id, "source": source, "paths": _stored_forms(paths)},
    )
    return {row[0] for row in cur.fetchall()}


def _listed_files(cur, project_id: UUID, source: str, paths: set[str]) -> dict[str, tuple[Any, str]]:
    """The listed files at PATHS (UI form): path -> (object_id, status)."""
    found: dict[str, tuple[Any, str]] = {}
    by_parent: dict[str, list[str]] = {}
    for path in paths:
        by_parent.setdefault(_parent_of(path), []).append(path)
    for parent, wanted in by_parent.items():
        cur.execute(
            "SELECT ltrim(path, '/'), object_id, status FROM file_listings "  # noqa: S608  # LiteralString clauses; values are parameters
            f"WHERE project_id = %s AND source = %s AND {PARENT} = %s AND ltrim(path, '/') = ANY(%s)",
            [project_id, source, parent, wanted],
        )
        for path, object_id, status in cur.fetchall():
            found[path] = (object_id, status)
    return found


def _ancestor_containers(cur, project_id: UUID, source: str, folder: str) -> list[dict[str, Any]]:
    """The containers FOLDER is inside, outermost first: their contents folder, name and (stored) file."""
    parts = folder.split("/") if folder else []
    candidates = [
        "/".join(parts[:i])[: -len(CONTAINER_MARKER)]
        for i in range(1, len(parts) + 1)
        if parts[i - 1].endswith(CONTAINER_MARKER) and len(parts[i - 1]) > len(CONTAINER_MARKER)
    ]
    containers = _containers_of(cur, project_id, source, candidates)
    files = _listed_files(cur, project_id, source, containers)
    return [
        {
            "path": path + CONTAINER_MARKER,
            "name": path.rsplit("/", 1)[-1],
            "object_id": str(files[path][0]) if path in files and files[path][0] else None,
        }
        for path in candidates
        if path in containers
    ]


def list_children(
    pool: ScopedPool,
    project_id: UUID,
    source: str,
    path: str | None = None,
    cursor: str | None = None,
    limit: int = DEFAULT_PAGE_SIZE,
    search: str | None = None,
) -> dict[str, Any]:
    """One level of the file tree: sub-folders (first page only) and a page of files."""
    folder = _normalize_folder(path)
    limit = max(1, min(limit, MAX_PAGE_SIZE))
    search = (search or "").strip()

    file_conds: list[LiteralString] = ["project_id = %(project_id)s", "source = %(source)s", f"{PARENT} = %(folder)s"]
    params: dict[str, Any] = {"project_id": project_id, "source": source, "folder": folder, "limit": limit + 1}
    if search:
        file_conds.append("regexp_replace(path, '^.*/', '') ILIKE %(pattern)s")
        params["pattern"] = f"%{_like_escape(search)}%"
    where = " AND ".join(file_conds)

    with _read(pool) as conn:
        with conn.cursor() as cur:
            prefix = f"{folder}/" if folder else ""
            folders: list[dict[str, Any]] = []
            folders_truncated = False
            if cursor is None:
                names, folders_truncated = _child_folders(cur, project_id, source, folder, MAX_FOLDERS)
                if search:
                    needle = search.lower()
                    names = [name for name in names if needle in name.lower()]
                # A '<name>!' folder that is a container's contents: listed as the container, or not at all when
                # the container is a listed file of this folder (its row leads into it)
                marked = [
                    prefix + name[: -len(CONTAINER_MARKER)]
                    for name in names
                    if name.endswith(CONTAINER_MARKER) and len(name) > len(CONTAINER_MARKER)
                ]
                containers = _containers_of(cur, project_id, source, marked)
                stored = set(_listed_files(cur, project_id, source, containers))
                for name in names:
                    path = prefix + name
                    container = path[: -len(CONTAINER_MARKER)] if name.endswith(CONTAINER_MARKER) else None
                    if container in stored:
                        continue
                    entry: dict[str, Any] = {"name": name, "path": path}
                    if container in containers:
                        entry["container"] = True
                    folders.append(entry)

            cur.execute(f"SELECT COUNT(*) FROM file_listings WHERE {where}", params)  # noqa: S608  # LiteralString clauses; values are parameters
            count_row = cur.fetchone()
            total_files = count_row[0] if count_row else 0

            page_where = where
            if cursor is not None:
                page_where += " AND path > %(cursor)s"
                params["cursor"] = cursor
            cur.execute(
                f"""
                SELECT path, object_id, status FROM file_listings
                WHERE {page_where}
                ORDER BY path
                LIMIT %(limit)s
                """,  # noqa: S608  # LiteralString clauses; values are parameters
                params,
            )
            rows = cur.fetchall()
            has_more = len(rows) > limit
            rows = rows[:limit]

            # Files of the page that are containers with listed members lead into them
            page_paths = [db_path.lstrip("/") for db_path, _, _ in rows]
            with_contents = _with_contents(cur, project_id, source, page_paths)
            ancestors = _ancestor_containers(cur, project_id, source, folder)

    files = []
    for db_path, object_id, status in rows:
        entry = {
            "name": db_path.rstrip("/").rsplit("/", 1)[-1],
            "path": db_path,
            "object_id": str(object_id) if object_id else None,
            "status": status,
        }
        if db_path.lstrip("/") in with_contents:
            entry["contents_path"] = db_path.lstrip("/") + CONTAINER_MARKER
        files.append(entry)
    return {
        "project_id": project_id,
        "source": source,
        "path": folder,
        "containers": ancestors,
        "folders": folders,
        "folders_truncated": folders_truncated,
        "files": files,
        "total_files": total_files,
        "next_cursor": files[-1]["path"] if has_more and files else None,
    }


def list_collection_paths(
    pool: ScopedPool,
    project_id: UUID,
    source: str,
    offset: int = 0,
    limit: int = DEFAULT_PAGE_SIZE,
    search: str | None = None,
) -> dict[str, Any]:
    """A page of the paths that still need collecting, with the linkings that require them."""
    limit = max(1, min(limit, MAX_PAGE_SIZE))
    offset = max(0, offset)
    search = (search or "").strip()

    conds: list[LiteralString] = ["project_id = %(project_id)s", "source = %(source)s", "status = %(status)s"]
    params: dict[str, Any] = {
        "project_id": project_id,
        "source": source,
        "status": COLLECTION_STATUS,
        "limit": limit,
        "offset": offset,
    }
    if search:
        conds.append("path ILIKE %(pattern)s")
        params["pattern"] = f"%{_like_escape(search)}%"
    where = " AND ".join(conds)

    with _read(pool) as conn:
        with conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) FROM file_listings WHERE {where}", params)  # noqa: S608  # LiteralString clauses; values are parameters
            count_row = cur.fetchone()
            total = count_row[0] if count_row else 0

            cur.execute(
                f"SELECT path FROM file_listings WHERE {where} ORDER BY path LIMIT %(limit)s OFFSET %(offset)s",  # noqa: S608  # LiteralString clauses; values are parameters
                params,
            )
            paths = [row[0] for row in cur.fetchall()]

            linkings: dict[str, list[dict[str, Any]]] = {}
            if paths:
                cur.execute(
                    """
                    SELECT lk.file_path_2, lk.file_path_1, lk.link_type, fl.object_id
                    FROM file_linkings lk
                    LEFT JOIN file_listings fl
                      ON fl.project_id = lk.project_id AND fl.source = lk.source AND fl.path = lk.file_path_1
                     AND fl.status = 'collected'
                    WHERE lk.project_id = %s AND lk.source = %s AND lk.file_path_2 = ANY(%s)
                    ORDER BY lk.linking_id
                    """,
                    [project_id, source, paths],
                )
                for required_path, required_by, link_type, object_id in cur.fetchall():
                    linkings.setdefault(required_path, []).append(
                        {
                            "requiredBy": required_by,
                            "requiredByObjectId": str(object_id) if object_id else None,
                            "reason": link_type,
                        }
                    )

    return {
        "project_id": project_id,
        "source": source,
        "total": total,
        "offset": offset,
        "limit": limit,
        "paths": [{"path": p, "linkings": linkings.get(p, [])} for p in paths],
    }
