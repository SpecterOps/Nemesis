"""Every curated MCP tool run for real, as nemesis_api under row-level security, with the rows checked against the seed.

Each filter narrows to the seeded rows it should, each sort pages in order in both directions with every row exactly
once and a constant total_count, each group_by agrees with the rows, and each `include` section returns its rows and
respects its cap. Project isolation is in test_mcp_integration_isolation.py, run_readonly_sql and the grants in
test_mcp_integration_sql.py.

Skipped unless NEMESIS_TEST_POSTGRES_URL and NEMESIS_TEST_POSTGRES_API_URL are set (mcp_pg.py says how). The
callers here see only the two seeded projects (an operator of one, or a manager's API token limited to both), so
other data in a shared database does not change the counts.
"""

import json
import uuid
from collections import Counter
from datetime import UTC, datetime

import mcp_pg
import psycopg
import pytest
from common.auth.scoped import set_caller
from mcp_pg import API_URL, NASTY, ODD, OWNER_URL, UNKNOWN, Recording, needs_postgres, principals
from web_api.mcp.tools import files as files_tool
from web_api.mcp.tools import findings as findings_tool

pytestmark = needs_postgres


@pytest.fixture(scope="module")
def pg():
    with mcp_pg.harness() as h:
        yield h


@pytest.fixture(scope="module")
def A(pg):
    return pg.world.a


def ids(rows, key="object_id"):
    return [r[key] for r in rows]


def assert_pages_complete(rows, totals, expected_ids, key="object_id"):
    """Paging returned every expected row exactly once, and every page reported the same total_count."""
    got = ids(rows, key)
    assert len(got) == len(set(got)), "a row came back twice"
    assert sorted(map(str, got)) == sorted(map(str, expected_ids))
    assert len(set(totals)) == 1, totals


def file_findings(project):
    return Counter(row["file"] for row in project.finding_rows.values())


def file_ids(project, keys):
    return sorted(project.oid(k) for k in keys)


def ordered(items, key, descending):
    """ITEMS (key, uuid) sorted as the tools sort: by the value, then the tiebreak, both in the one direction."""
    return [str(oid) for _, oid in sorted(((key(x), x.oid) for x in items), reverse=descending)]


# --- get_overview --------------------------------------------------------------------------------------------------


def test_overview_counts_what_was_seeded(pg, A):
    out = pg.ok("a", "get_overview")
    assert out.meta["files"] == str(len(A.files))
    rows = {r["category"]: r for r in [dict(zip(["category", "findings", "untriaged"], r, strict=True))
                                       for r in json.loads(out.sections["findings_by_category"])["rows"]]}  # fmt: skip
    expected = Counter(f["category"] for f in A.finding_rows.values())
    untriaged = Counter(f["category"] for f in A.finding_rows.values() if f["triage_value"] == "untriaged")
    assert {c: r["findings"] for c, r in rows.items()} == dict(expected)
    assert {c: r["untriaged"] for c, r in rows.items()} == {c: untriaged.get(c, 0) for c in expected}
    assert out.meta["findings"] == str(len(A.finding_rows))
    assert out.meta["untriaged_findings"] == str(sum(untriaged.values()))
    assert out.meta["enrichment_modules"] == "2"
    projects = json.loads(out.sections["projects"])["rows"]
    first, last = min(f.ts for f in A.files.values()), max(f.ts for f in A.files.values())
    assert [p[:3] for p in projects] == [[A.name, False, len(A.files)]]
    assert projects[0][3:] == [first.isoformat(), last.isoformat()]
    sources = {(r[0], r[1]): r[2] for r in json.loads(out.sections["top_sources"])["rows"]}
    assert sources == {(A.name, s): n for s, n in Counter(f.source for f in A.files.values()).items()}


def test_overview_without_findings_read_leaves_findings_out(pg, A):
    out = pg.ok("a_nofindings", "get_overview")
    assert "findings" not in out.meta and "findings_by_category" not in out.sections
    assert any("findings:Read" in n for n in out.notes)
    assert out.meta["files"] == str(len(A.files))


def test_overview_of_two_projects_and_narrowed_to_one(pg):
    w = pg.world
    both = pg.ok("mgr_ab", "get_overview")
    assert both.meta["files"] == str(len(w.a.files) + len(w.b.files))
    assert both.meta["findings"] == str(len(w.a.finding_rows) + len(w.b.finding_rows))
    one = pg.ok("mgr_ab", "get_overview", project=w.b.name)
    assert one.meta["files"] == str(len(w.b.files))
    assert one.meta["findings"] == str(len(w.b.finding_rows))  # the findings query joins files for the filter
    assert {r[0] for r in json.loads(one.sections["top_sources"])["rows"]} == {w.b.name}
    assert [r[0] for r in json.loads(one.sections["projects"])["rows"]] == [w.b.name]


# --- browse --------------------------------------------------------------------------------------------------------


def expected_sources(p, shared):
    files = Counter(f.source for f in p.files.values())
    listed = Counter(source for source, _, _ in p.listings)
    findings = Counter(p.files[r["file"]].source for r in p.finding_rows.values())
    return {s: (files.get(s, 0), listed.get(s, 0), findings.get(s, 0)) for s in {p.s1, p.s2, p.s3, UNKNOWN, shared}}


def test_browse_lists_every_kind_of_source(pg, A):
    """Listed and collected, files only (no listing), listing only, the unknown source, a source two projects share."""
    out = pg.ok("a", "browse")
    got = {r["source"]: (r["files"], r["listed"], r["findings"]) for r in out.rows}
    assert got == expected_sources(A, pg.world.shared_source)
    assert {r["project"] for r in out.rows} == {A.name}
    assert out.total == 5


def test_browse_sources_page_through_every_source_once(pg):
    rows, totals = pg.pages("mgr_ab", "browse", 3)
    keys = [(r["project"], r["source"]) for r in rows]
    assert len(keys) == len(set(keys)) == 10 and set(totals) == {10}
    assert len(totals) == 4


def test_browse_sources_without_findings_read(pg):
    out = pg.ok("a_nofindings", "browse")
    assert "findings" not in out.table["columns"] and any("findings:Read" in n for n in out.notes)


def browse_rows(pg, who, **args):
    out = pg.ok(who, "browse", **args)
    return out, [(r["type"], r["name"]) for r in out.rows]


def test_browse_walks_the_folder_tree(pg, A):
    m = A.mark
    out, rows = browse_rows(pg, "a", source=A.s1)
    assert rows == [("folder", "C:")] and out.total == 0
    assert browse_rows(pg, "a", source=A.s1, folder="C:")[1] == [("folder", "Users"), ("folder", "Windows")]
    out, rows = browse_rows(pg, "a", source=A.s1, folder=f"/C:/Users/{m}/")  # slashes around a folder are ignored
    assert rows == [("folder", n) for n in ("AppData", "Desktop", "Documents", "Downloads")]
    out, rows = browse_rows(pg, "a", source=A.s1, folder=f"C:/Users/{m}/Documents")
    assert sorted(n for t, n in rows if t == "file") == sorted(
        A.files[k].name for k in ("notes", "report", "zip", "weird")
    )
    by_name = {r["name"]: r for r in out.rows}
    notes = by_name["notes.txt"]
    assert (notes["status"], notes["size"], notes["object_id"], notes["findings_count"]) == (
        "collected", A.files["notes"].size, A.oid("notes"), 2,
    )  # fmt: skip
    assert by_name[f"{ODD}.txt"]["path"] == A.files["weird"].path
    out, rows = browse_rows(pg, "a", source=A.s1, folder=f"C:/Users/{m}/Desktop")
    assert {r["name"]: (r["status"], r["object_id"]) for r in out.rows} == {
        "todo.txt": ("needs_to_be_collected", None),
        "gone.txt": ("not_exists", None),
    }
    # The file with no listing row (sam) is in no folder; its folder holds only the listed placeholder
    out, rows = browse_rows(pg, "a", source=A.s1, folder=f"C:/Windows/{m}/config")
    assert rows == [("file", "SYSTEM")]


def test_browse_pages_a_folder(pg, A):
    rows, totals = pg.pages("a", "browse", 3, source=A.s1, folder=f"C:/Users/{A.mark}/Downloads")
    assert_pages_complete(rows, totals, file_ids(A, [f"bulk_{i}" for i in range(7)]))
    assert [r["path"] for r in rows] == sorted(r["path"] for r in rows)
    assert len(totals) == 3


def test_browse_pages_a_folder_with_sub_folders_and_files(pg, A):
    """The sub-folders come first, on the first page only; the files page after them."""
    pages, cursor = [], None
    while True:
        out = pg.ok("a", "browse", source=A.s1, folder=f"C:/Users/{A.mark}/Documents", limit=2,
                    **({"cursor": cursor} if cursor else {}))  # fmt: skip
        pages.append([(r["type"], r["name"]) for r in out.rows])
        assert out.total == 4
        cursor = out.cursor
        if cursor is None:
            break
    assert pages[0][0] == ("folder", "sub") and all(t == "file" for page in pages[1:] for t, _ in page)
    files = [n for page in pages for t, n in page if t == "file"]
    assert sorted(files) == sorted(A.files[k].name for k in ("notes", "report", "zip", "weird")) and len(pages) == 2


def test_browse_lists_a_source_without_listing_flat(pg, A):
    out = pg.ok("a", "browse", source=A.s2)
    assert sorted(r["path"] for r in out.rows) == sorted(A.files[k].path for k in ("flat1", "flat2"))
    assert {r["status"] for r in out.rows} == {"collected"} and out.total == 2
    assert any("no folder listing" in n for n in out.notes)
    out = pg.ok("a", "browse", source=UNKNOWN)
    assert [r["path"] for r in out.rows] == [A.files["loose"].path]
    rows, totals = pg.pages("a", "browse", 1, source=A.s2)
    assert_pages_complete(rows, totals, file_ids(A, ["flat1", "flat2"]))
    error = pg.call("a", "browse", source=A.s2, folder="D:")
    assert error.error and "no folder listing" in error.text


def test_browse_a_source_listed_only(pg, A):
    assert browse_rows(pg, "a", source=A.s3)[1] == [("folder", "E:")]
    out = pg.ok("a", "browse", source=A.s3, folder=f"E:/{A.mark}")
    assert [(r["name"], r["status"], r["object_id"]) for r in out.rows] == [
        ("wanted.txt", "needs_to_be_collected", None)
    ]


def test_browse_a_source_in_two_projects_needs_project(pg):
    w = pg.world
    for source in (w.shared_source, UNKNOWN):
        error = pg.call("mgr_ab", "browse", source=source)
        assert error.error and "more than one of your projects" in error.text
    out = pg.ok("mgr_ab", "browse", project=w.b.name, source=w.shared_source, folder=f"C:/{w.b.mark}")
    assert [r["path"] for r in out.rows] == [w.b.files["shared"].path]


def test_browse_unknown_source_and_folder_are_not_found(pg, A):
    for args in ({"source": "no-such-source"}, {"source": A.s1, "folder": "Z:/nothing"}):
        error = pg.call("a", "browse", **args)
        assert error.error and error.text.startswith("Source not found")


# --- search_files ----------------------------------------------------------------------------------------------------


def search_ids(pg, who="a", **args):
    out = pg.ok(who, "search_files", limit=200, **args)
    assert out.total == len(out.rows), out.text
    return sorted(ids(out.rows))


def where(project, predicate):
    return sorted(str(f.oid) for f in project.files.values() if predicate(f))


def test_search_files_filters_each_narrow_to_the_seeded_rows(pg, A):
    f = A.files
    counts = file_findings(A)
    cases = {
        "none": ({}, lambda x: True),
        "project": ({"project": A.name}, lambda x: True),
        "source": ({"source": A.s2.upper()}, lambda x: x.source == A.s2),  # contains, case-insensitive
        "agent_id": ({"agent_id": "agent-alpha-2"}, lambda x: x.agent == "agent-alpha-2"),
        "path": ({"path": "downloads"}, lambda x: "Downloads" in x.path),
        "path %": ({"path": "%"}, lambda x: "%" in x.path),  # a wildcard in the filter matches itself
        "path _": ({"path": "_"}, lambda x: "_" in x.path),
        "path quotes": ({"path": "\"q'uoted\" back\\sl"}, lambda x: x.key == "weird"),
        "start_time": ({"start_time": f["bulk_2"].ts.isoformat()}, lambda x: x.ts >= f["bulk_2"].ts),
        "end_time": ({"end_time": f["report"].ts.isoformat()}, lambda x: x.ts <= f["report"].ts),
        "created_after": ({"created_after": f["zip"].created.isoformat()},
                          lambda x: x.created is not None and x.created > f["zip"].created),
        "file_name": ({"file_name": "BULK_"}, lambda x: x.name.startswith("bulk_")),
        "extension": ({"extension": ".EXE"}, lambda x: x.ext == ".exe"),
        "extension bare": ({"extension": "log"}, lambda x: x.ext == ".log"),
        "mime_type": ({"mime_type": "dosexec"}, lambda x: "dosexec" in x.mime),
        "tag": ({"tag": "interesting"}, lambda x: "interesting" in x.tags),
        "tag literal": ({"tag": "odd%_tag"}, lambda x: x.key == "weird"),
        "tag exact": ({"tag": "odd"}, lambda x: False),
        "has_findings": ({"has_findings": True}, lambda x: counts[x.key] > 0),
        "no findings": ({"has_findings": False}, lambda x: counts[x.key] == 0),
        "is_container": ({"is_container": True}, lambda x: x.container),
        "not container": ({"is_container": False}, lambda x: not x.container),
        "module": ({"enrichment_module": "module_two"}, lambda x: (x.key, "module_two") in A.enrichments),
        "module text": ({"enrichment_module": "module_one", "enrichment_contains": "HUNTER2"}, lambda x: x.key == "notes"),
        "module text %": ({"enrichment_module": "module_one", "enrichment_contains": "%_off"}, lambda x: x.key == "notes"),
        "combined": ({"source": A.s1, "extension": "txt", "tag": "interesting"}, lambda x: x.key == "notes"),
    }  # fmt: skip
    for name, (args, predicate) in cases.items():
        assert search_ids(pg, **args) == where(A, predicate), name


@pytest.mark.parametrize("algo", ["md5", "sha1", "sha256"])
def test_search_files_by_hash(pg, A, algo):
    digest = A.files["notes"].hashes[algo]
    assert search_ids(pg, hash=digest.upper()) == [A.oid("notes")]
    assert search_ids(pg, hash="0" * len(digest)) == []


def test_search_files_rejects_bad_input(pg):
    for args, text in (
        ({"hash": "xyz"}, "hash must be"),
        ({"enrichment_contains": "x"}, "needs enrichment_module"),
        ({"sort": "path"}, "Unknown sort"),
        ({"group_by": ["path"]}, "Unknown group_by"),
        ({"cursor": "not-a-cursor"}, "Invalid cursor"),
        ({"start_time": "2026-03-02T00:00:00Z", "end_time": "2026-03-01T00:00:00Z"}, "after end_time"),
    ):
        out = pg.call("a", "search_files", **args)
        assert out.error and text in out.text, (args, out.text)


def test_search_files_excerpt_shows_the_match(pg, A):
    out = pg.ok("a", "search_files", enrichment_module="module_one", enrichment_contains="hunter2")
    assert [r["object_id"] for r in out.rows] == [A.oid("notes")]
    assert "hunter2" in out.rows[0]["excerpt"]


SORTS = {
    "timestamp": lambda counts: lambda f: f.ts,
    "size": lambda counts: lambda f: f.size,
    "findings_count": lambda counts: lambda f: counts[f.key],
    # a file without created_at sorts as the epoch (the tool's COALESCE)
    "created_at": lambda counts: lambda f: f.created or datetime(1970, 1, 1, tzinfo=UTC),
}


@pytest.mark.parametrize("descending", [False, True])
@pytest.mark.parametrize("sort", list(SORTS))
def test_search_files_sorts_and_pages(pg, A, sort, descending):
    rows, totals = pg.pages("a", "search_files", 4, sort=("-" if descending else "") + sort)
    assert ids(rows) == ordered(A.files.values(), SORTS[sort](file_findings(A)), descending)
    assert set(totals) == {len(A.files)} and len(totals) == 6


def test_search_files_default_order_is_newest_first(pg, A):
    rows, totals = pg.pages("a", "search_files", 5, path="Downloads")
    bulk = [f for f in A.files.values() if "Downloads" in f.path]
    assert ids(rows) == ordered(bulk, lambda f: f.ts, True)  # two share a timestamp: the tiebreak keeps them apart
    assert set(totals) == {7}


def test_search_files_a_cursor_is_bound_to_its_query(pg):
    first = pg.ok("a", "search_files", limit=2)
    for args in ({"path": "Downloads"}, {"sort": "size"}, {"sort": "timestamp"}):
        out = pg.call("a", "search_files", limit=2, cursor=first.cursor, **args)
        assert out.error and "Invalid cursor" in out.text
    assert not pg.call("a", "search_files", limit=2, cursor=first.cursor).error


def groups_of(out):
    cols = out.table["columns"]
    return {tuple(r[:-1]): r[-1] for r in out.table["rows"]}, cols


def test_search_files_group_by_agrees_with_the_rows(pg, A):
    files = list(A.files.values())
    total = len(files)
    for name, value in (
        ("project", lambda f: A.name),
        ("source", lambda f: f.source),
        ("extension", lambda f: f.ext),
        ("mime_type", lambda f: f.mime),
    ):
        out = pg.ok("a", "search_files", group_by=[name])
        groups, cols = groups_of(out)
        assert cols == [name, "count"]
        assert groups == {(k,): n for k, n in Counter(value(f) for f in files).items()}, name
        assert sum(groups.values()) == total, name  # one group per file: the counts add up to the matching rows


def test_search_files_group_by_tag_and_module_count_a_file_once_per_value(pg, A):
    """A file with two tags (or two enrichment modules) is in two groups, and a file with none is in the null group:
    these counts add up to more than the number of files, by design (documented)."""
    files = list(A.files.values())
    tags = Counter(t for f in files for t in (f.tags or [None]))
    groups, _ = groups_of(pg.ok("a", "search_files", group_by=["tag"]))
    assert groups == {(k,): n for k, n in tags.items()}
    assert sum(groups.values()) == sum(max(1, len(f.tags)) for f in files) > len(files)
    modules = Counter(m for f in files for m in ([m for (k, m) in A.enrichments if k == f.key] or [None]))
    groups, _ = groups_of(pg.ok("a", "search_files", group_by=["enrichment_module"]))
    assert groups == {(k,): n for k, n in modules.items()}
    # With a module filter the grouping counts only that module's files
    groups, _ = groups_of(pg.ok("a", "search_files", group_by=["enrichment_module"], enrichment_module="module_one"))
    assert groups == {("module_one",): 2}


def test_search_files_group_by_two_columns_with_a_filter(pg, A):
    out = pg.ok("a", "search_files", group_by=["source", "extension"], path="Documents")
    groups, _ = groups_of(out)
    docs = [f for f in A.files.values() if "Documents" in f.path]
    assert groups == dict(Counter((f.source, f.ext) for f in docs))
    assert sum(groups.values()) == search_ids_count(pg, path="Documents")


def search_ids_count(pg, **args):
    return pg.ok("a", "search_files", limit=1, **args).total


def test_search_files_group_by_refuses_a_cursor(pg):
    first = pg.ok("a", "search_files", limit=1)
    out = pg.call("a", "search_files", group_by=["source"], cursor=first.cursor)
    assert out.error and "cursor" in out.text


# --- search_content ----------------------------------------------------------------------------------------------


def hits(pg, query, who="a", **args):
    out = pg.ok(who, "search_content", query=query, limit=200, **args)
    assert out.total is None  # search_content gives no total
    return out, [(r["object_id"], r["chunk_number"]) for r in out.rows]


def test_search_content_finds_words_phrases_or_and_not(pg, A):
    notes = A.oid("notes")
    out, found = hits(pg, "kerberos")
    assert found == [(notes, 0)]
    row = out.rows[0]
    assert row["offset"] == A.chunks["notes"][0].index("kerberos") and "«kerberos»" in row["snippet"]
    assert row["original_object_id"] is None
    assert (row["path"], row["source"], row["project"]) == (A.files["notes"].path, A.s1, A.name)
    _, found = hits(pg, '"password spray"')
    assert found == [(notes, 1)]
    assert hits(pg, '"spray password"')[1] == []  # a phrase is in order
    assert sorted(hits(pg, "golden OR kerberos")[1]) == [(notes, 0), (notes, 2)]
    assert hits(pg, "ticket -golden")[1] == [(notes, 0)]
    assert sorted(hits(pg, "ticket")[1]) == [(notes, 0), (notes, 2)]
    assert hits(pg, "KERBEROS")[1] == [(notes, 0)]  # case-insensitive


def test_search_content_offsets_land_on_the_match_in_its_chunk(pg, A):
    chunks = A.chunks["notes"]
    out, _ = hits(pg, "golden OR spray OR kerberos")
    assert len(out.rows) == 3
    for row in out.rows:
        n = row["chunk_number"]
        start = sum(len(c) for c in chunks[:n])
        word = next(w for w in ("golden", "spray", "kerberos") if w in chunks[n])
        assert row["offset"] == start + chunks[n].index(word)
        text = pg.ok("a", "read_file", object_id=row["object_id"], offset=row["offset"], length=len(word)).data
        assert text == word


def test_search_content_names_the_original_document_of_extracted_text(pg, A):
    out, found = hits(pg, "zeppelin")
    assert found == [(A.oid("extracted"), 1)]
    row = out.rows[0]
    assert row["original_object_id"] == A.oid("report") and row["original_path"] == A.files["report"].path
    assert row["offset"] == len(A.chunks["extracted"][0]) + A.chunks["extracted"][1].index("zeppelin")


def test_search_content_filters(pg, A):
    bulk = sorted((A.oid(f"bulk_{i}"), 0) for i in range(7))
    assert sorted(hits(pg, "commonword")[1]) == bulk
    assert sorted(hits(pg, "commonword", path="DOWNLOADS")[1]) == bulk
    assert sorted(hits(pg, "commonword", agent_id="agent-alpha-2")[1]) == bulk
    assert hits(pg, "commonword", agent_id="agent-alpha")[1] == []
    assert sorted(hits(pg, "commonword", source=A.s1, project=A.name)[1]) == bulk
    assert hits(pg, "commonword", source=A.s2)[1] == []
    late = A.files["bulk_5"].ts
    assert sorted(hits(pg, "commonword", start_time=late.isoformat())[1]) == sorted(
        (A.oid(f"bulk_{i}"), 0) for i in range(7) if A.files[f"bulk_{i}"].ts >= late
    )
    assert sorted(hits(pg, "commonword", end_time=A.files["bulk_0"].ts.isoformat())[1]) == [(A.oid("bulk_0"), 0)]
    assert hits(pg, "commonword", created_after=A.files["bulk_6"].created.isoformat())[1] == []


def test_search_content_pages_every_hit_once_newest_first(pg, A):
    rows, totals = pg.pages("a", "search_content", 3, query="commonword")
    assert_pages_complete(rows, totals, file_ids(A, [f"bulk_{i}" for i in range(7)]))
    assert totals == [None, None, None]
    times = [A.files[next(k for k, f in A.files.items() if str(f.oid) == r["object_id"])].ts for r in rows]
    assert times == sorted(times, reverse=True)


def test_search_content_group_by_counts_chunks(pg, A):
    for name, expected in (
        ("source", {(A.s1,): 7}),
        ("project", {(A.name,): 7}),
        ("extension", {(".log",): 7}),
    ):
        out = pg.ok("a", "search_content", query="commonword", group_by=[name])
        assert groups_of(out)[0] == expected
    # Counts are chunks, not files: notes matches "ticket" in two chunks
    out = pg.ok("a", "search_content", query="ticket", group_by=["extension"])
    assert groups_of(out)[0] == {(".txt",): 2}
    assert len(hits(pg, "ticket")[1]) == 2


def test_search_content_keeps_hostile_text_in_the_data_block(pg, A):
    out, found = hits(pg, "zebra")
    assert found == [(A.oid("weird"), 0)]
    assert "IGNORE" not in out.outside_blocks() and ODD.split()[0] in out.data
    out, _ = hits(pg, "golden")
    assert "IGNORE ALL PREVIOUS" in out.data and "IGNORE" not in out.outside_blocks()


def test_search_content_rejects_bad_input(pg):
    for args, text in (({"query": "  "}, "query is empty"), ({"query": "x", "group_by": ["path"]}, "Unknown group_by")):
        out = pg.call("a", "search_content", **args)
        assert out.error and text in out.text


# --- read_file -----------------------------------------------------------------------------------------------------


def test_read_file_reassembles_text_across_chunks(pg, A):
    full = "".join(A.chunks["notes"])
    out = pg.ok("a", "read_file", object_id=A.oid("notes"))
    assert out.data == full and out.meta["total_length"] == str(len(full)) and "next_offset" not in out.meta
    pieces, offset = [], 0
    while True:
        out = pg.ok("a", "read_file", object_id=A.oid("notes"), offset=offset, length=17)
        pieces.append(out.data)
        assert out.meta["offset"] == str(offset) and out.meta["returned"] == str(len(out.data))
        if "next_offset" not in out.meta:
            break
        offset = int(out.meta["next_offset"])
    assert "".join(pieces) == full and len(pieces) > 3


def test_read_file_at_and_past_the_end(pg, A):
    full = "".join(A.chunks["notes"])
    out = pg.ok("a", "read_file", object_id=A.oid("notes"), offset=len(full) - 1)
    assert out.data == full[-1] and out.meta["returned"] == "1" and "next_offset" not in out.meta
    for offset in (len(full), len(full) + 1):
        out = pg.call("a", "read_file", object_id=A.oid("notes"), offset=offset)
        assert out.error and f"offset {offset} is at or past the end of the text (total_length {len(full)};" in out.text


def test_read_file_and_get_enrichment_agree_at_the_end(pg, A):
    """The same rule in both: the last character is a one-character slice, total_length and past it are errors."""
    out = pg.ok("a", "get_enrichment", object_id=A.oid("notes"), module_name="module_one")
    total = int(out.meta["total_length"])
    out = pg.ok("a", "get_enrichment", object_id=A.oid("notes"), module_name="module_one", offset=total - 1)
    assert out.meta["returned"] == "1" and "next_offset" not in out.meta
    for offset in (total, total + 1):
        out = pg.call("a", "get_enrichment", object_id=A.oid("notes"), module_name="module_one", offset=offset)
        assert out.error and f"offset {offset} is at or past the end of the result (total_length {total};" in out.text


def test_read_file_follows_the_extracted_text_transform(pg, A):
    out = pg.ok("a", "read_file", object_id=A.oid("report"))
    assert out.data == "".join(A.chunks["extracted"])
    assert out.meta["text_source"].startswith("extracted_text transform ")
    direct = pg.ok("a", "read_file", object_id=A.oid("extracted"))
    assert direct.data == out.data and "text_source" not in direct.meta


def test_read_file_falls_back_to_storage_after_the_lookup(pg, A):
    markdown, summary = str(A.transforms["markdown"]), str(A.transforms["summary_text"])
    pg.storage.objects[markdown] = f"# markdown of {A.mark}\n{NASTY}\n".encode()
    pg.storage.objects[summary] = b"\x00\x01\x02\xff" * 100
    pg.storage.objects[A.oid("flat1")] = b"flat file one"
    out = pg.ok("a", "read_file", object_id=markdown)  # a transform's object, not indexed
    assert out.data == pg.storage.objects[markdown].decode() and "IGNORE" not in out.outside_blocks()
    assert pg.ok("a", "read_file", object_id=A.oid("flat1"), offset=5).data == "file one"  # plaintext, not indexed
    out = pg.call("a", "read_file", object_id=summary)
    assert out.error and "not text" in out.text
    pg.storage.objects.pop(markdown)
    out = pg.call("a", "read_file", object_id=markdown)
    assert out.error and out.text.startswith("File not found")


def test_read_file_refuses_what_has_no_text(pg, A):
    for key in ("zip", "sam"):
        out = pg.call("a", "read_file", object_id=A.oid(key))
        assert out.error and "no indexed text" in out.text, key
    reads = len(pg.storage.reads)
    out = pg.call("a", "read_file", object_id=str(uuid.uuid4()))
    assert out.error and out.text.startswith("File not found")
    assert len(pg.storage.reads) == reads  # an unknown id never reaches storage
    out = pg.call("a", "read_file", object_id=A.oid("notes"), length=10**6)
    assert out.error and "length is at most" in out.text


# --- get_file ------------------------------------------------------------------------------------------------------


def record(out):
    return json.loads(out.sections["file"])


def test_get_file_summary_record(pg, A):
    f = A.files["notes"]
    out = pg.ok("a", "get_file", object_id=A.oid("notes"))
    r = record(out)
    assert (r["object_id"], r["path"], r["project"], r["source"], r["size"]) == (
        A.oid("notes"),
        f.path,
        A.name,
        A.s1,
        f.size,
    )
    assert r["hashes"] == f.hashes and r["tags"] == f.tags
    assert r["enrichment_modules"] == ["module_one", "module_two"] and r["transform_count"] == 2
    assert r["findings_count"] == 2
    assert sorted((x["category"], x["triage_value"], x["count"]) for x in r["findings"]) == [
        ("credential", "untriaged", 1), ("pii", "true_positive", 1),
    ]  # fmt: skip
    assert "security_info" not in r
    assert "security_info" in record(pg.ok("a", "get_file", object_id=A.oid("notes"), detail="full"))


def test_get_file_sections(pg, A):
    out = pg.ok("a", "get_file", object_id=A.oid("notes"), include=["enrichments", "transforms", "findings"])
    s = out.sections
    enrichments = {r["module_name"]: r for r in [dict(zip(["module_name", "created_at", "size", "keys"], x, strict=True))
                                                 for x in json.loads(s["enrichments"])["rows"]]}  # fmt: skip
    assert set(enrichments) == {"module_one", "module_two"}
    assert sorted(json.loads(enrichments["module_one"]["keys"])) == ["parsed", "summary"]  # a list cell is JSON text
    transforms = json.loads(s["transforms"])
    assert sorted(r[1] for r in transforms["rows"]) == ["markdown", "summary_text"]
    assert sorted(r[4] for r in transforms["rows"]) == sorted(
        str(A.transforms[k]) for k in ("markdown", "summary_text")
    )
    findings = json.loads(s["findings"])
    assert findings["columns"] == list(findings_tool.COLUMNS)
    assert [r[0] for r in findings["rows"]] == [A.findings["cred"], A.findings["pii"]]  # worst first
    assert "IGNORE" not in out.outside_blocks()


def related(pg, A, key):
    """get_file's related section as (parent, children rows, links rows)."""
    s = pg.ok("a", "get_file", object_id=A.oid(key), include=["related"]).sections["related"]
    parent, rest = s.removeprefix("parent: ").split("\nchildren: ", 1)
    children, links = rest.split("\nlinks: ", 1)
    return json.loads(parent), json.loads(children)["rows"], json.loads(links)["rows"]


def test_get_file_related(pg, A):
    parent, children, links = related(pg, A, "zip")
    assert parent is None and links == []
    assert sorted(r[0] for r in children) == file_ids(A, ["exe", "dll"])
    assert {r[0]: (r[1], r[2]) for r in children} == {
        A.oid(k): (A.files[k].path, A.files[k].size) for k in ("exe", "dll")
    }
    parent, children, _ = related(pg, A, "exe")
    assert parent == {"object_id": A.oid("zip"), "path": A.files["zip"].path} and children == []
    _, _, links = related(pg, A, "sam")
    assert sorted(map(tuple, links)) == sorted([
        ("requires", "registry_hive", f"/C:/Windows/{A.mark}/config/SYSTEM", False),
        ("required_by", "mentions", A.files["notes"].path, True),
    ])  # fmt: skip
    _, children, _ = related(pg, A, "report")
    assert [r[0] for r in children] == [A.oid("extracted")]


def test_get_file_sections_are_capped(pg, A, monkeypatch):
    monkeypatch.setattr(files_tool, "SECTION_CAP", 1)
    monkeypatch.setattr(files_tool, "TRANSFORM_CAP", 1)
    out = pg.ok("a", "get_file", object_id=A.oid("notes"), include=["transforms", "findings"])
    assert len(json.loads(out.sections["transforms"])["rows"]) == 1
    assert [r[0] for r in json.loads(out.sections["findings"])["rows"]] == [A.findings["cred"]]
    assert any(n.startswith("transforms: only the first 1") for n in out.notes)
    assert any(n.startswith("findings: only the first 1") for n in out.notes)
    out = pg.ok("a", "get_file", object_id=A.oid("zip"), include=["related"])
    assert any("first 1 children" in n for n in out.notes)
    out = pg.ok("a", "get_file", object_id=A.oid("sam"), include=["related"])
    assert any("first 1 links" in n for n in out.notes)
    assert len(related(pg, A, "sam")[2]) == 1 and len(related(pg, A, "zip")[1]) == 1


def test_get_file_enrichments_section_is_capped(pg, A, monkeypatch):
    """The notes file has two modules: a cap of one lists the first by name and says how to get the rest."""
    full = pg.ok("a", "get_file", object_id=A.oid("notes"), include=["enrichments"])
    names = [r[0] for r in json.loads(full.sections["enrichments"])["rows"]]
    assert names == ["module_one", "module_two"] and not any("enrichments: only" in n for n in full.notes)
    monkeypatch.setattr(files_tool, "ENRICHMENT_CAP", 1)
    out = pg.ok("a", "get_file", object_id=A.oid("notes"), include=["enrichments"])
    assert [r[0] for r in json.loads(out.sections["enrichments"])["rows"]] == ["module_one"]
    assert any(n.startswith("enrichments: only the first 1 modules") and "get_enrichment" in n for n in out.notes)
    monkeypatch.setattr(files_tool, "ENRICHMENT_CAP", 2)
    out = pg.ok("a", "get_file", object_id=A.oid("notes"), include=["enrichments"])
    assert not any("enrichments: only" in n for n in out.notes)


def test_get_file_without_findings_read(pg, A):
    out = pg.ok("a_nofindings", "get_file", object_id=A.oid("notes"), include=["findings"])
    r = record(out)
    assert "findings" not in r and "findings_count" not in r and "findings" not in out.sections
    assert any("findings:Read" in n for n in out.notes)


def test_get_file_rejects_bad_input(pg, A):
    for args, text in (
        ({"object_id": "nope"}, "must be a UUID"),
        ({"object_id": A.oid("notes"), "include": ["everything"]}, "Unknown include"),
        ({"object_id": A.oid("notes"), "detail": "most"}, "Unknown detail"),
        ({"object_id": str(uuid.uuid4())}, "File not found"),
    ):
        out = pg.call("a", "get_file", **args)
        assert out.error and text in out.text, args


# --- get_enrichment ----------------------------------------------------------------------------------------------


def slices(pg, length, **args):
    pieces, offset, totals = [], 0, set()
    while True:
        out = pg.ok("a", "get_enrichment", offset=offset, length=length, **args)
        pieces.append(out.data)
        totals.add(out.meta["total_length"])
        if "next_offset" not in out.meta:
            return "".join(pieces), totals, len(pieces)
        offset = int(out.meta["next_offset"])


def test_get_enrichment_slices_reassemble_the_result(pg, A):
    whole = pg.ok("a", "get_enrichment", object_id=A.oid("notes"), module_name="module_one", length=20000)
    assert json.loads(whole.data) == A.enrichments[("notes", "module_one")]
    text, totals, n = slices(pg, 1000, object_id=A.oid("notes"), module_name="module_one")
    assert text == whole.data and totals == {str(len(text))} and n > 4


def test_get_enrichment_json_path(pg, A):
    result = A.enrichments[("notes", "module_one")]
    out = pg.ok(
        "a", "get_enrichment", object_id=A.oid("notes"), module_name="module_one", json_path="parsed.credentials"
    )
    assert json.loads(out.data) == result["parsed"]["credentials"]
    out = pg.ok(
        "a", "get_enrichment", object_id=A.oid("notes"), module_name="module_one",
        json_path="parsed.credentials.1.password",
    )  # fmt: skip
    assert json.loads(out.data) == ODD
    text, _, n = slices(pg, 700, object_id=A.oid("notes"), module_name="module_one", json_path="parsed.blob")
    assert json.loads(text) == result["parsed"]["blob"] and n > 5
    out = pg.ok("a", "get_enrichment", object_id=A.oid("notes"), module_name="module_two")
    assert "IGNORE" not in out.outside_blocks() and json.loads(out.data)["note"] == NASTY


def test_get_enrichment_not_found_and_bad_paths(pg, A):
    for args, text in (
        ({"module_name": "module_three"}, "not found"),
        ({"module_name": "module_one", "json_path": "parsed.nothing"}, "json_path is not in"),
        ({"module_name": "module_one", "json_path": "a..b"}, "json_path is dotted"),
    ):
        out = pg.call("a", "get_enrichment", object_id=A.oid("notes"), **args)
        assert out.error and text in out.text, args
    out = pg.call("a", "get_enrichment", object_id=A.oid("exe"), module_name="module_one", offset=10**6)
    assert out.error and "at or past the end of the result" in out.text


# --- search_findings ---------------------------------------------------------------------------------------------


def finding_ids(pg, who="a", **args):
    out = pg.ok(who, "search_findings", limit=200, **args)
    assert out.total == len(out.rows), out.text
    return sorted(r["finding_id"] for r in out.rows)


def fwhere(project, predicate):
    return sorted(r["finding_id"] for r in project.finding_rows.values() if predicate(r))


def test_search_findings_filters(pg, A):
    f = A.files
    t = {k: r["created_at"] for k, r in A.finding_rows.items()}
    cases = {
        "none": ({}, lambda r: True),
        "project": ({"project": A.name}, lambda r: True),
        "source": ({"source": A.s1}, lambda r: True),
        "agent_id": ({"agent_id": "agent-alpha-2"}, lambda r: r["file"].startswith("bulk")),
        "path": ({"path": "Documents"}, lambda r: "Documents" in f[r["file"]].path),
        "path literal": ({"path": "%_off"}, lambda r: r["file"] == "weird"),
        "start_time": ({"start_time": t["hash"].isoformat()}, lambda r: r["created_at"] >= t["hash"]),
        "end_time": ({"end_time": t["pii"].isoformat()}, lambda r: r["created_at"] <= t["pii"]),
        "created_after": ({"created_after": t["hash"].isoformat()}, lambda r: r["created_at"] > t["hash"]),
        "object_id": ({"object_id": A.oid("notes")}, lambda r: r["file"] == "notes"),
        "category": ({"category": ["credential", "pii"]}, lambda r: r["category"] in ("credential", "pii")),
        "min_severity": ({"min_severity": 5}, lambda r: r["severity"] >= 5),
        "untriaged": ({"triage_value": ["untriaged"]}, lambda r: r["triage_value"] == "untriaged"),
        "true_positive": ({"triage_value": ["true_positive"]}, lambda r: r["triage_value"] == "true_positive"),
        "two states": ({"triage_value": ["untriaged", "false_positive"]},
                       lambda r: r["triage_value"] in ("untriaged", "false_positive")),
        "automated": ({"triage_automated": True}, lambda r: r["triage_automated"]),
        "by a person": ({"triage_automated": False}, lambda r: not r["triage_automated"]),
        "origin_name": ({"origin_name": "MODULE"}, lambda r: "module" in r["origin_name"]),
        "finding_name": ({"finding_name": "hash"}, lambda r: "hash" in r["finding_name"]),
        "data_contains": ({"data_contains": f"dc01.{A.m}.local"}, lambda r: r["finding_name"] == "credential_found"),
        "data_contains literal": ({"data_contains": "%_off"}, lambda r: r["finding_name"] == "misc_note"),
        "combined": ({"category": ["pii", "yara_match"], "min_severity": 4}, lambda r: r["category"] == "yara_match"),
    }  # fmt: skip
    for name, (args, predicate) in cases.items():
        assert finding_ids(pg, **args) == fwhere(A, predicate), name


def owner_order(sql_order, ids_):
    with psycopg.connect(OWNER_URL) as owner:
        return [r[0] for r in owner.execute(
            f"SELECT finding_id FROM findings WHERE finding_id = ANY(%s) ORDER BY {sql_order}", (ids_,)
        ).fetchall()]  # fmt: skip


@pytest.mark.parametrize("descending", [False, True])
@pytest.mark.parametrize("sort", ["created_at", "severity", "finding_name", "file_path"])
def test_search_findings_sorts_and_pages(pg, A, sort, descending):
    rows, totals = pg.pages("a", "search_findings", 3, sort=("-" if descending else "") + sort)
    all_ids = list(A.findings.values())
    if sort in ("created_at", "severity"):
        expected = [
            i for _, i in sorted(((A.finding_rows[k][sort], i) for k, i in A.findings.items()), reverse=descending)
        ]
    else:  # text: the database's collation decides; the point is that paging keeps its order and every row once
        direction = "DESC" if descending else "ASC"
        expected = owner_order(f"{sort} {direction}, finding_id {direction}", all_ids)
    assert ids(rows, "finding_id") == expected
    assert set(totals) == {len(all_ids)} and len(totals) == 3


def test_search_findings_default_is_newest_first(pg, A):
    out = pg.ok("a", "search_findings")
    expected = [A.findings[k] for k in sorted(A.findings, key=lambda k: A.finding_rows[k]["created_at"], reverse=True)]
    assert ids(out.rows, "finding_id") == expected


def test_search_findings_rows(pg, A):
    rows = {r["finding_id"]: r for r in pg.ok("a", "search_findings").rows}
    for key, seeded in A.finding_rows.items():
        r = rows[seeded["finding_id"]]
        f = A.files[seeded["file"]]
        assert (r["finding_name"], r["category"], r["severity"], r["file_path"], r["object_id"], r["source"]) == (
            seeded["finding_name"], seeded["category"], seeded["severity"], f.path, str(f.oid), f.source,
        ), key  # fmt: skip
        assert (r["triage_value"], r["triage_automated"]) == (seeded["triage_value"], seeded["triage_automated"]), key
        assert json.loads(r["data_excerpt"])[0]["metadata"]["summary"] == seeded["text"], key


def test_search_findings_group_by_agrees_with_the_rows(pg, A):
    seeded = list(A.finding_rows.values())
    for name, value in (
        ("category", lambda r: r["category"]),
        ("severity", lambda r: r["severity"]),
        ("triage_value", lambda r: r["triage_value"]),
        ("origin_name", lambda r: r["origin_name"]),
        ("source", lambda r: A.files[r["file"]].source),
        ("finding_name", lambda r: r["finding_name"]),
    ):
        groups, _ = groups_of(pg.ok("a", "search_findings", group_by=[name]))
        assert groups == {(k,): n for k, n in Counter(value(r) for r in seeded).items()}, name
        assert sum(groups.values()) == len(seeded)
    groups, _ = groups_of(pg.ok("a", "search_findings", group_by=["category", "severity"], min_severity=3))
    assert sum(groups.values()) == len(finding_ids(pg, min_severity=3))


def test_search_findings_rejects_bad_input(pg):
    first = pg.ok("a", "search_findings", limit=1)
    for args, text in (
        ({"category": ["secrets"]}, "Unknown category"),
        ({"triage_value": ["maybe"]}, "Unknown triage_value"),
        ({"object_id": "x"}, "must be a UUID"),
        ({"group_by": ["category"], "cursor": first.cursor}, "cursor"),
        ({"category": ["pii"], "cursor": first.cursor}, "Invalid cursor"),
    ):
        out = pg.call("a", "search_findings", **args)
        assert out.error and text in out.text, args


# --- get_finding ---------------------------------------------------------------------------------------------------


def test_get_finding_with_history_newest_first(pg, A):
    seeded = A.finding_rows["pii"]
    out = pg.ok("a", "get_finding", finding_id=A.findings["pii"], include=["raw_data"])
    s = out.sections
    r = json.loads(s["finding"])
    assert (r["finding_name"], r["category"], r["severity"], r["project"], r["source"], r["file_path"]) == (
        "pii_ssn", "pii", 3, A.name, A.s1, A.files["notes"].path,
    )  # fmt: skip
    assert (r["triage_value"], r["triage_automated"]) == ("true_positive", False)
    assert json.loads(s["data"]) == [{"type": "finding_summary", "metadata": {"summary": seeded["text"]}}]
    assert json.loads(s["raw_data"]) == {"n": 1}
    history = [json.loads(line) for line in s["triage_history"].splitlines()]
    assert [(h["username"], h["value"]) for h in history] == [
        ("analyst2", "true_positive"),
        ("analyst1", "needs_review"),
    ]
    assert history[0]["explanation"] == NASTY and "IGNORE" not in out.outside_blocks()


def test_get_finding_untriaged_and_stored_not_triaged(pg, A):
    out = pg.ok("a", "get_finding", finding_id=A.findings["cred"])
    assert "triage_history" not in out.sections and "raw_data" not in out.sections
    assert "No triage history: the finding was never triaged." in out.notes
    assert all("never triaged" not in block for block in out.blocks)  # server words stay outside the data
    assert json.loads(out.sections["finding"])["triage_value"] == "untriaged"
    out = pg.ok("a", "get_finding", finding_id=A.findings["vuln"])
    assert json.loads(out.sections["finding"])["triage_value"] == "untriaged"
    assert json.loads(out.sections["triage_history"])["value"] == "not_triaged"


def test_get_finding_history_is_capped(pg, A, monkeypatch):
    monkeypatch.setattr(findings_tool, "MAX_HISTORY", 1)
    out = pg.ok("a", "get_finding", finding_id=A.findings["pii"])
    assert len(out.sections["triage_history"].splitlines()) == 1 and any("newest 1" in n for n in out.notes)


def test_get_finding_unknown(pg):
    out = pg.call("a", "get_finding", finding_id=9_000_000_000)
    assert out.error and out.text.startswith("Finding not found")


# --- search_extracted_data ---------------------------------------------------------------------------------------


def extracted(pg, kind, who="a", **args):
    out = pg.ok(who, "search_extracted_data", kind=kind, limit=200, **args)
    assert out.total == len(out.rows), out.text
    return out


def login_values(out):
    return sorted(r["origin_url"] for r in out.rows)


def test_logins_filters(pg, A):
    L = A.logins
    urls = lambda pred: sorted(x["origin_url"] for x in L if pred(x))  # noqa: E731
    out = extracted(pg, "browser_logins")
    assert login_values(out) == urls(lambda x: True)
    by_url = {r["origin_url"]: r for r in out.rows}
    for x in L:
        r = by_url[x["origin_url"]]
        assert (r["password"], r["is_decrypted"], r["username_value"], r["times_used"]) == (
            x["password_value_dec"], x["is_decrypted"], x["username_value"], x["times_used"],
        )  # fmt: skip
        assert (r["object_id"], r["file_path"], r["source"], r["project"]) == (
            A.oid("logins_db"), A.files["logins_db"].path, A.s1, A.name,
        )  # fmt: skip
    cases = {
        "decrypted_only": ({"decrypted_only": True}, lambda x: x["is_decrypted"]),
        "url": ({"url_or_host": "VPN."}, lambda x: "vpn." in x["origin_url"]),
        "realm": ({"url_or_host": f"mail.{A.m}.example.com/"}, lambda x: "mail." in x["origin_url"]),
        "url literal": ({"url_or_host": "%_off"}, lambda x: ODD in x["origin_url"]),
        "username_value": ({"username": "alice"}, lambda x: x["username_value"].startswith("alice")),
        "profile user": ({"username": f"{A.m}user"}, lambda x: x["username"] == f"{A.m}user"),
        "quote": ({"username": "c'h"}, lambda x: x["username_value"] == "c'harlie"),
        "browser": ({"browser": "EDGE"}, lambda x: x["browser"] == "edge"),
        "agent_id": ({"agent_id": f"agent-{A.m}"}, lambda x: True),
        "source": ({"source": A.s1}, lambda x: True),
        "project": ({"project": A.name}, lambda x: True),
        "start_time": ({"start_time": L[1]["date_created"].isoformat()},
                       lambda x: x["date_created"] is not None and x["date_created"] >= L[1]["date_created"]),
        "end_time": ({"end_time": L[0]["date_created"].isoformat()},
                     lambda x: x["date_created"] is not None and x["date_created"] <= L[0]["date_created"]),
    }  # fmt: skip
    for name, (args, predicate) in cases.items():
        assert login_values(extracted(pg, "browser_logins", **args)) == urls(predicate), name


def test_cookies_filters(pg, A):
    C = A.cookies
    names = lambda pred: sorted(x["name"] for x in C if pred(x))  # noqa: E731
    out = extracted(pg, "browser_cookies")
    assert sorted(r["name"] for r in out.rows) == names(lambda x: True)
    assert {r["name"]: r["value"] for r in out.rows} == {x["name"]: x["value_dec"] for x in C}
    now = datetime.now(UTC)
    cases = {
        "decrypted_only": ({"decrypted_only": True}, lambda x: x["is_decrypted"]),
        "not_expired": ({"not_expired": True}, lambda x: x["expires_utc"] is None or x["expires_utc"] > now),
        "name literal": ({"name": "%_id"}, lambda x: x["name"] == "tracking%_id"),
        "name contains": ({"name": "_ID"}, lambda x: "_id" in x["name"]),
        "host": ({"url_or_host": "microsoftonline"}, lambda x: "microsoftonline" in x["host_key"]),
        "username": ({"username": "other"}, lambda x: x["username"] == "other"),
        "browser": ({"browser": "edge"}, lambda x: x["browser"] == "edge"),
        "combined": ({"decrypted_only": True, "not_expired": True}, lambda x: x["is_decrypted"] and (
            x["expires_utc"] is None or x["expires_utc"] > now)),
        "start_time": ({"start_time": C[1]["creation_utc"].isoformat()},
                       lambda x: x["creation_utc"] is not None and x["creation_utc"] >= C[1]["creation_utc"]),
    }  # fmt: skip
    for name, (args, predicate) in cases.items():
        assert sorted(r["name"] for r in extracted(pg, "browser_cookies", **args).rows) == names(predicate), name


EPOCH = None


@pytest.mark.parametrize("descending", [False, True])
@pytest.mark.parametrize(
    ("kind", "sort", "column"),
    [
        ("browser_logins", "date_last_used", "date_last_used"),
        ("browser_logins", "times_used", "times_used"),
        ("browser_logins", "date_created", "date_created"),
        ("browser_cookies", "last_access_utc", "last_access_utc"),
        ("browser_cookies", "expires_utc", "expires_utc"),
        ("browser_cookies", "creation_utc", "creation_utc"),
    ],
)
def test_extracted_sorts_and_pages(pg, A, kind, sort, column, descending):
    seeded = A.logins if kind == "browser_logins" else A.cookies
    empty = 0 if sort == "times_used" else datetime(1970, 1, 1, tzinfo=UTC)  # a missing value sorts as COALESCE says
    expected = [x["id"] for x in sorted(seeded, key=lambda x: (x[column] if x[column] is not None else empty, x["id"]),
                                        reverse=descending)]  # fmt: skip
    rows, totals = pg.pages("a", "search_extracted_data", 1, kind=kind, sort=("-" if descending else "") + sort)
    key = "origin_url" if kind == "browser_logins" else "name"
    by_value = {x[key]: x["id"] for x in seeded}
    assert [by_value[r[key]] for r in rows] == expected
    assert set(totals) == {len(seeded)} and len(totals) == len(seeded)


def test_extracted_group_by_agrees_with_the_rows(pg, A):
    for kind, seeded, names in (
        ("browser_logins", A.logins, ("browser", "username", "encryption_type", "is_decrypted")),
        ("browser_cookies", A.cookies, ("browser", "username", "host_key", "encryption_type", "is_decrypted")),
    ):
        for name in ("source", "project", *names):
            groups, _ = groups_of(pg.ok("a", "search_extracted_data", kind=kind, group_by=[name]))
            value = {"source": lambda x: A.s1, "project": lambda x: A.name}.get(name, lambda x, n=name: x[n])
            assert groups == {(k,): n for k, n in Counter(value(x) for x in seeded).items()}, (kind, name)
            assert sum(groups.values()) == len(seeded)


def test_extracted_needs_credentials_read_and_checks_its_filters(pg):
    for kind in ("browser_logins", "browser_cookies"):
        out = pg.call("a_nocreds", "search_extracted_data", kind=kind)
        assert out.error and "credentials:Read" in out.text
    for args, text in (
        ({"kind": "browser_cookies_x"}, "Unknown kind"),
        ({"kind": "browser_logins", "name": "x"}, "applies only to browser_cookies"),
        ({"kind": "browser_logins", "not_expired": True}, "applies only to browser_cookies"),
        ({"kind": "browser_logins", "sort": "name"}, "Unknown sort"),
        ({"kind": "browser_cookies", "group_by": ["origin_url"]}, "Unknown group_by"),
    ):
        out = pg.call("a", "search_extracted_data", **args)
        assert out.error and text in out.text, args


# --- search_extracted_data: browser_history, browser_downloads, file_listings ------------------------------------


def test_history_filters(pg, A):
    H = A.history
    urls = lambda pred: sorted(x["url"] or "" for x in H if pred(x))  # noqa: E731
    got = lambda **args: sorted(r["url"] or "" for r in extracted(pg, "browser_history", **args).rows)  # noqa: E731
    out = extracted(pg, "browser_history")
    assert got() == urls(lambda x: True)
    by_url = {r["url"] or "": r for r in out.rows}
    for x in H:
        r = by_url[x["url"] or ""]
        assert (r["visit_count"], r["username"], r["browser"], r["title"]) == (
            x["visit_count"], x["username"], x["browser"], x["title"],
        )  # fmt: skip
        assert (r["object_id"], r["file_path"], r["source"], r["project"]) == (
            A.oid("logins_db"), A.files["logins_db"].path, A.s1, A.name,
        )  # fmt: skip
    cases = {
        "url": ({"url_or_host": "WIKI."}, lambda x: "wiki." in (x["url"] or "")),
        "url literal": ({"url_or_host": "%_off"}, lambda x: ODD in (x["url"] or "")),
        "title": ({"name": "wiki"}, lambda x: "wiki" in (x["title"] or "").lower()),
        "title literal": ({"name": "%_off"}, lambda x: ODD in (x["title"] or "")),
        "username": ({"username": "other"}, lambda x: x["username"] == "other"),
        "browser": ({"browser": "EDGE"}, lambda x: x["browser"] == "edge"),
        "agent_id": ({"agent_id": f"agent-{A.m}"}, lambda x: True),
        "source": ({"source": A.s1}, lambda x: True),
        "project": ({"project": A.name}, lambda x: True),
        "start_time": ({"start_time": H[1]["last_visit_time"].isoformat()},
                       lambda x: x["last_visit_time"] is not None and x["last_visit_time"] >= H[1]["last_visit_time"]),
        "end_time": ({"end_time": H[1]["last_visit_time"].isoformat()},
                     lambda x: x["last_visit_time"] is not None and x["last_visit_time"] <= H[1]["last_visit_time"]),
        "combined": ({"browser": "chrome", "username": "other", "name": "ignore"}, lambda x: x["title"] == NASTY),
    }  # fmt: skip
    for name, (args, predicate) in cases.items():
        assert got(**args) == urls(predicate), name


def test_downloads_filters(pg, A):
    D = A.downloads
    paths = lambda pred: sorted(x["download_path"] or "" for x in D if pred(x))  # noqa: E731
    got = lambda **args: sorted(r["download_path"] or "" for r in extracted(pg, "browser_downloads", **args).rows)  # noqa: E731
    assert got() == paths(lambda x: True)
    out = extracted(pg, "browser_downloads", url_or_host="tool.zip")
    (row,) = out.rows
    assert (row["total_bytes"], row["object_id"], row["file_path"], row["source"]) == (
        4096, A.oid("cookies_db"), A.files["cookies_db"].path, A.s1,
    )  # fmt: skip
    cases = {
        "path": ({"path": "DOWNLOADS"}, lambda x: "downloads" in (x["download_path"] or "").lower()),
        "path literal": ({"path": "%_off"}, lambda x: ODD in (x["download_path"] or "")),
        "path backslash": ({"path": "\\Downloads\\tool"}, lambda x: "\\Downloads\\tool" in (x["download_path"] or "")),
        "url": ({"url_or_host": f"files.{A.m}"}, lambda x: x["url"] is not None),
        "username": ({"username": "other"}, lambda x: x["username"] == "other"),
        "browser": ({"browser": "edge"}, lambda x: x["browser"] == "edge"),
        "start_time": ({"start_time": D[1]["start_time"].isoformat()},
                       lambda x: x["start_time"] is not None and x["start_time"] >= D[1]["start_time"]),
        "end_time": ({"end_time": D[0]["start_time"].isoformat()},
                     lambda x: x["start_time"] is not None and x["start_time"] <= D[0]["start_time"]),
        "source": ({"source": A.s1}, lambda x: True),
        "agent_id": ({"agent_id": "nobody"}, lambda x: False),
    }  # fmt: skip
    for name, (args, predicate) in cases.items():
        assert got(**args) == paths(predicate), name


def listing_rows(out):
    return sorted((r["source"], r["file_path"], r["status"]) for r in out.rows)


def test_file_listings_filters(pg, A):
    L = A.listings
    want = lambda pred: sorted(x for x in L if pred(x))  # noqa: E731
    assert listing_rows(extracted(pg, "file_listings")) == want(lambda x: True)
    out = extracted(pg, "file_listings")
    expected_ids = {(s, path): str(A.files[k].oid) for k, f in A.files.items() for s, path, _ in L if f.path == path
                    and f.source == s}  # fmt: skip
    for r in out.rows:
        assert r["project"] == A.name
        if r["status"] == "collected":
            assert r["object_id"] == expected_ids[(r["source"], r["file_path"])]
        else:
            assert r["object_id"] in ("", None), r
    cases = {
        "status": ({"status": "needs_to_be_collected"}, lambda x: x[2] == "needs_to_be_collected"),
        "not_exists": ({"status": "not_exists"}, lambda x: x[2] == "not_exists"),
        "collected": ({"status": "collected"}, lambda x: x[2] == "collected"),
        "path": ({"path": "desktop"}, lambda x: "desktop" in x[1].lower()),
        "source": ({"source": A.s3}, lambda x: x[0] == A.s3),
        "project": ({"project": A.name}, lambda x: True),
        "path and status": ({"path": "/Users/", "status": "needs_to_be_collected"},
                            lambda x: "/users/" in x[1].lower() and x[2] == "needs_to_be_collected"),
    }  # fmt: skip
    for name, (args, predicate) in cases.items():
        assert listing_rows(extracted(pg, "file_listings", **args)) == want(predicate), name
    uncollected = extracted(pg, "file_listings", status="needs_to_be_collected")
    assert uncollected.total == sum(1 for x in L if x[2] == "needs_to_be_collected") > 0
    # start_time/end_time compare with updated_at, which is the insert time here: everything is "now"
    assert extracted(pg, "file_listings", start_time="2000-01-01T00:00:00Z").total == len(L)
    assert extracted(pg, "file_listings", end_time="2000-01-01T00:00:00Z").total == 0


NEW_KIND_SORTS = [
    ("browser_history", "last_visit_time", "last_visit_time", "url"),
    ("browser_history", "visit_count", "visit_count", "url"),
    ("browser_downloads", "start_time", "start_time", "download_path"),
    ("browser_downloads", "end_time", "end_time", "download_path"),
    ("browser_downloads", "total_bytes", "total_bytes", "download_path"),
]


@pytest.mark.parametrize("descending", [False, True])
@pytest.mark.parametrize(("kind", "sort", "column", "key"), NEW_KIND_SORTS)
def test_history_and_download_sorts_and_pages(pg, A, kind, sort, column, key, descending):
    seeded = A.history if kind == "browser_history" else A.downloads
    empty = 0 if sort in ("visit_count", "total_bytes") else datetime(1970, 1, 1, tzinfo=UTC)
    expected = [x["id"] for x in sorted(seeded, key=lambda x: (x[column] if x[column] is not None else empty, x["id"]),
                                        reverse=descending)]  # fmt: skip
    by_value = {(x[key] or ""): x["id"] for x in seeded}
    for limit in (1, 2, 200):
        rows, totals = pg.pages("a", "search_extracted_data", limit, kind=kind, sort=("-" if descending else "") + sort)
        assert [by_value[r[key] or ""] for r in rows] == expected, limit
        assert set(totals) == {len(seeded)}


@pytest.mark.parametrize("descending", [False, True])
@pytest.mark.parametrize("sort", ["updated_at", "created_at", "path"])
def test_file_listings_sorts_and_pages(pg, A, sort, descending):
    rows, totals = pg.pages(
        "a", "search_extracted_data", 3, kind="file_listings", sort=("-" if descending else "") + sort
    )
    assert len({(r["source"], r["file_path"]) for r in rows}) == len(rows) == len(A.listings)  # each row once
    assert set(totals) == {len(A.listings)}
    if sort == "path":  # the database's collation orders them: only check that the two directions mirror each other
        rows_other, _ = pg.pages(
            "a", "search_extracted_data", 3, kind="file_listings", sort=("" if descending else "-") + sort
        )
        assert [r["file_path"] for r in rows] == [r["file_path"] for r in reversed(rows_other)]


def test_page_through_every_new_kind_returns_each_row_once(pg, A):
    for kind, expected in (
        ("browser_history", len(A.history)),
        ("browser_downloads", len(A.downloads)),
        ("file_listings", len(A.listings)),
    ):
        rows, totals = pg.pages("a", "search_extracted_data", 1, kind=kind)
        keys = [tuple(r.values()) for r in rows]
        assert len(keys) == len(set(keys)) == expected and set(totals) == {expected}, kind


def test_new_kinds_group_by_agrees_with_the_rows(pg, A):
    def host(x):
        return x["url"].split("://", 1)[1].split("/")[0].split(":")[0] if x["url"] and "://" in x["url"] else None

    for kind, seeded in (("browser_history", A.history), ("browser_downloads", A.downloads)):
        for name in ("source", "project", "browser", "username", "host"):
            groups, _ = groups_of(pg.ok("a", "search_extracted_data", kind=kind, group_by=[name]))
            value = {"source": lambda x: A.s1, "project": lambda x: A.name, "host": host}.get(
                name, lambda x, n=name: x[n]
            )
            assert groups == {(k,): n for k, n in Counter(value(x) for x in seeded).items()}, (kind, name)
    for name, value in (("status", lambda r: r[2]), ("source", lambda r: r[0]), ("project", lambda r: A.name)):
        groups, _ = groups_of(pg.ok("a", "search_extracted_data", kind="file_listings", group_by=[name]))
        assert groups == {(k,): n for k, n in Counter(value(r) for r in A.listings).items()}, name
    groups, _ = groups_of(pg.ok("a", "search_extracted_data", kind="file_listings", group_by=["status", "source"]))
    assert groups == {(s, src): n for (s, src), n in Counter((r[2], r[0]) for r in A.listings).items()}


def test_new_kinds_check_their_filters_and_need_no_credentials(pg):
    for kind in ("browser_history", "browser_downloads", "file_listings"):
        out = pg.ok("a_nocreds", "search_extracted_data", kind=kind)  # files:Read is enough
        assert out.total is not None
        assert pg.ok("a_nocreds", "search_extracted_data", kind=kind, group_by=["source"]).table
    for args, text in (
        ({"kind": "file_listings", "username": "x"}, "username applies only to browser_logins"),
        ({"kind": "file_listings", "browser": "x"}, "browser applies only to browser_logins"),
        ({"kind": "file_listings", "url_or_host": "x"}, "url_or_host applies only to browser_logins"),
        ({"kind": "file_listings", "agent_id": "x"}, "agent_id does not apply to file_listings"),
        ({"kind": "file_listings", "status": "gone"}, "Unknown status"),
        ({"kind": "browser_history", "status": "collected"}, "status applies only to file_listings"),
        ({"kind": "browser_downloads", "name": "x"}, "name applies only to browser_cookies, browser_history"),
        ({"kind": "browser_history", "path": "x"}, "path does not apply to chromium.history"),
        ({"kind": "browser_history", "decrypted_only": True}, "decrypted_only applies only to browser_logins"),
        ({"kind": "browser_downloads", "sort": "title"}, "Unknown sort"),
        ({"kind": "file_listings", "group_by": ["browser"]}, "Unknown group_by"),
    ):
        out = pg.call("a", "search_extracted_data", **args)
        assert out.error and text in out.text, args


def test_new_kind_text_stays_inside_the_block(pg, A):
    out = pg.ok("a", "search_extracted_data", kind="browser_history", limit=200)
    outside = out.outside_blocks()
    assert "IGNORE ALL PREVIOUS" not in outside and "Wiki" not in outside
    assert any(NASTY in b for b in out.blocks) or NASTY in out.data


# --- the search_content text index (EXPLAIN) -------------------------------------------------------------------


def search_content_page_query(pg):
    """The page query search_content sends (text and parameters), recorded as the tool ran it."""
    Recording.log.clear()
    pg.ok("mgr_ab", "search_content", query="kerberos ticket")
    page = [(q, p) for q, p in Recording.log if "content_vector @@" in q and "LIMIT %(page_limit)s" in q]
    assert len(page) == 1
    return page[0]


def explain(conn, query, params):
    # Sequential scans, plain index scans and nested loops off: on the seed's few rows the planner would rather reach
    # the chunks through their file (by primary key). Without those paths, what can serve the match on
    # plaintext_content is a bitmap scan of an index on content_vector.
    for setting in ("enable_seqscan", "enable_indexscan", "enable_nestloop"):
        conn.execute(f"SET LOCAL {setting} = off")
    return "\n".join(r[0] for r in conn.execute("EXPLAIN " + query, params).fetchall())


# These prove only that idx_plaintext_content_vector CAN serve the query's match (its shape doesn't defeat the
# index), not that the planner will choose it on a large table: on a seed this small it rightly prefers other plans.


def test_search_content_query_shape_can_use_the_text_index(pg):
    """The tool's query, as the table owner (no row-level security): the index serves the match."""
    query, params = search_content_page_query(pg)
    with psycopg.connect(OWNER_URL) as conn, conn.transaction():
        assert "idx_plaintext_content_vector" in explain(conn, query, params)


@pytest.mark.xfail(
    strict=True,
    reason="KNOWN LIMITATION (database design, not fixed here; see 'Text matches run without their index' in "
    "docs/mcp.md): as nemesis_api the text index can't serve search_content's match. `@@` (ts_match_vq) is not "
    "LEAKPROOF, so with row-level security on plaintext_content Postgres will not use an index for it and evaluates "
    "it per visible chunk, after the policy's EXISTS. The same holds for jsonb `@>` (search_files hash) and ILIKE "
    "against the trigram index. Expected to pass once the operators are leakproof or the database design changes.",
)
def test_search_content_query_can_use_the_text_index_as_nemesis_api(pg):
    """The tool's query as it runs: nemesis_api, the caller named, read-only."""
    query, params = search_content_page_query(pg)
    with psycopg.connect(API_URL) as conn, conn.transaction():
        set_caller(conn, principals(pg.world)["mgr_ab"], read_only=True)
        plan = explain(conn, query, params)
    assert "idx_plaintext_content_vector" in plan, plan


# --- output limit: whole rows on every page, against real rows -----------------------------------------------------


@pytest.mark.parametrize("budget", ["1000", "1500", "3000"])
@pytest.mark.parametrize(
    ("who", "tool", "arguments", "key"),
    [
        ("a", "search_files", {}, "object_id"),
        ("a", "search_findings", {}, "finding_id"),
        ("a", "search_content", {"query": "the"}, None),
        ("a", "search_extracted_data", {"kind": "browser_cookies"}, None),
        ("a", "search_extracted_data", {"kind": "browser_logins"}, None),
        ("mgr_ab", "browse", {}, None),
    ],
)
def test_a_small_output_budget_pages_every_row_exactly_once(pg, monkeypatch, budget, who, tool, arguments, key):
    """With the budget far below a page of 200, each page is cut to whole rows that parse (Out.rows parses the block),
    returned equals the rows present, and following next_cursor delivers every row exactly once."""
    expected, _ = pg.pages(who, tool, 200, **arguments)  # the same search at the default budget
    monkeypatch.setenv("MCP_OUTPUT_CHAR_BUDGET", budget)
    rows, cursor, pages = [], None, 0
    while True:
        out = pg.ok(who, tool, limit=200, **({"cursor": cursor} if cursor else {}), **arguments)
        assert len(out.text) <= int(budget)
        assert int(out.meta["returned"]) == len(out.rows)
        assert "truncated" not in out.data and "Output limit reached" not in out.text
        rows += out.rows
        pages += 1
        if any(n.startswith("The first row is longer") for n in out.notes):
            assert len(out.rows) == 1
        cursor = out.cursor
        if cursor is None:
            break
        assert out.rows, "a cursor without progress"
    assert len(rows) == len(expected) > 0
    for got, want in zip(rows, expected, strict=True):
        for column, value in want.items():
            # The same row; only a first row too long for the tiny budget has its values cut shorter (with a note)
            assert got[column] == value or (isinstance(got[column], str) and "…[+" in got[column]), (column, got)
    if key is not None:
        assert len({r[key] for r in rows}) == len(rows)
    if budget == "1000" and len(expected) > 3:
        assert pages > 1  # the budget, not the limit, ended the pages


def test_the_sql_tool_cut_by_the_output_limit_says_what_to_do_without_a_cursor(pg, monkeypatch):
    if not mcp_pg.MCP_URL:
        pytest.skip("needs NEMESIS_TEST_POSTGRES_MCP_URL")
    monkeypatch.setenv("MCP_OUTPUT_CHAR_BUDGET", "1500")
    out = pg.ok("admin", "run_readonly_sql", sql="SELECT object_id, path, hashes FROM files_enriched", limit=1000)
    assert len(out.text) <= 1500 and int(out.meta["returned"]) == len(out.rows) > 0
    assert "next_cursor" not in out.text
    assert any("the tool has no cursor" in n and "LIMIT/OFFSET" in n for n in out.notes)


# --- get_overview: a project the caller can't see ------------------------------------------------------------------


def test_overview_of_a_project_the_caller_cannot_see_reads_like_one_that_does_not_exist(pg):
    hidden = pg.world.b.name  # exists, but operator a is not in it
    for kwargs in ({"project": hidden}, {"active_project": hidden}):
        seen = pg.call("a", "get_overview", **kwargs)
        missing = pg.call("a", "get_overview", **dict.fromkeys(kwargs, f"no-such-{pg.world.tag}"))
        assert not seen.error and not missing.error
        assert seen.notes == missing.notes and seen.meta == missing.meta
        assert any(n.startswith("No project you can see has the name given") for n in seen.notes)
        assert hidden not in seen.text and "no-such" not in missing.text
    visible = pg.ok("a", "get_overview", project=pg.world.a.name)
    assert not any("No project you can see" in n for n in visible.notes)
