"""Project isolation through every curated MCP tool, on a real PostgreSQL: row-level security as nemesis_api.

Two projects hold the same kinds of data; an operator of one must never receive a row, count, group, snippet, ID or
path of the other, whatever the tool or arguments (including the other project's IDs, names and search terms). An
object of the other project asked for by ID is "not found", word for word as an ID that doesn't exist. A token
limited to one project and the active project (X-Nemesis-Project) each narrow what a caller sees, and never widen it.

Skipped unless NEMESIS_TEST_POSTGRES_URL and NEMESIS_TEST_POSTGRES_API_URL are set (mcp_pg.py says how).
"""

import uuid

import mcp_pg
import pytest
from mcp_helpers import headers, rpc, tool_names
from mcp_pg import UNKNOWN, needs_postgres

pytestmark = needs_postgres


@pytest.fixture(scope="module")
def pg():
    with mcp_pg.harness() as h:
        yield h


GROUPS = {
    "search_files": ["project", "source", "extension", "mime_type", "tag", "enrichment_module"],
    "search_findings": ["category", "severity", "triage_value", "origin_name", "source", "finding_name"],
    "search_content": ["source", "project", "extension"],
}


def sweep(world, mine, other):
    """(tool, arguments) calls a caller of project MINE makes, many of them aimed at project OTHER's data."""
    o, m = other, mine
    calls = [
        ("get_overview", {}),
        ("get_overview", {"project": o.name}),
        ("browse", {}),
        ("browse", {"project": o.name}),
        ("browse", {"source": o.s1}),
        ("browse", {"project": o.name, "source": o.s1}),
        ("browse", {"project": o.name, "source": o.s1, "folder": f"C:/Users/{o.mark}/Documents"}),
        ("browse", {"source": o.s2}),
        ("browse", {"source": o.s3}),
        ("browse", {"source": world.shared_source}),
        ("browse", {"source": world.shared_source, "folder": "C:"}),
        ("browse", {"source": UNKNOWN}),
        ("search_files", {"limit": 200}),
        ("search_files", {"project": o.name}),
        ("search_files", {"path": o.mark}),
        ("search_files", {"source": world.shared_source}),
        ("search_files", {"hash": o.files["notes"].hashes["sha256"]}),
        ("search_files", {"tag": f"tag-{o.m}"}),
        ("search_files", {"enrichment_module": "module_one", "enrichment_contains": o.mark}),
        ("search_content", {"query": o.mark.lower()}),
        ("search_content", {"query": "commonword", "limit": 200}),
        ("search_content", {"query": "zeppelin OR kerberos OR ticket", "limit": 200}),
        ("search_findings", {"limit": 200}),
        ("search_findings", {"data_contains": o.mark}),
        ("search_findings", {"object_id": o.oid("notes")}),
        ("search_findings", {"source": o.s1}),
        ("search_extracted_data", {"kind": "browser_logins", "limit": 200}),
        ("search_extracted_data", {"kind": "browser_cookies", "limit": 200}),
        ("search_extracted_data", {"kind": "browser_logins", "url_or_host": f"{o.m}.example.com"}),
        ("search_extracted_data", {"kind": "browser_cookies", "project": o.name}),
        *(
            ("search_extracted_data", {"kind": k, "limit": 200})
            for k in ("browser_history", "browser_downloads", "file_listings")
        ),
        ("search_extracted_data", {"kind": "browser_history", "name": o.mark}),
        ("search_extracted_data", {"kind": "file_listings", "status": "needs_to_be_collected", "source": o.s3}),
        ("search_extracted_data", {"kind": "file_listings", "path": o.mark, "project": o.name}),
        ("get_file", {"object_id": o.oid("notes"), "include": ["enrichments", "transforms", "findings", "related"]}),
        ("get_file", {"object_id": o.oid("zip"), "include": ["related"]}),
        ("get_file", {"object_id": o.oid("exe"), "include": ["related"]}),
        # The caller's own files whose relatives, links and source are shared with the other project
        ("get_file", {"object_id": m.oid("sam"), "include": ["related"]}),
        ("get_file", {"object_id": m.oid("shared"), "include": ["related", "findings"], "detail": "full"}),
        ("get_file", {"object_id": m.oid("notes"), "include": ["enrichments", "transforms", "findings", "related"]}),
        ("read_file", {"object_id": o.oid("notes")}),
        ("read_file", {"object_id": o.oid("report")}),
        ("read_file", {"object_id": o.oid("extracted")}),
        ("read_file", {"object_id": str(o.transforms["markdown"])}),
        ("get_enrichment", {"object_id": o.oid("notes"), "module_name": "module_one"}),
        ("get_enrichment", {"object_id": o.oid("exe"), "module_name": "module_one"}),
        *(("get_finding", {"finding_id": fid, "include": ["raw_data"]}) for fid in o.findings.values()),
        ("get_reference", {"topic": "enrichment_modules"}),
    ]
    for tool, names in GROUPS.items():
        extra = {"query": "commonword OR ticket OR zeppelin"} if tool == "search_content" else {}
        calls += [(tool, {"group_by": [name], **extra}) for name in names]
    for kind, names in (
        ("browser_logins", ["source", "project", "browser", "username", "encryption_type", "is_decrypted"]),
        ("browser_cookies", ["source", "project", "browser", "username", "host_key", "encryption_type"]),
        ("browser_history", ["source", "project", "browser", "username", "host"]),
        ("browser_downloads", ["source", "project", "browser", "username", "host"]),
        ("file_listings", ["source", "project", "status"]),
    ):
        calls += [("search_extracted_data", {"kind": kind, "group_by": [name]}) for name in names]
    return calls


def leaks(text, project):
    return [marker for marker in project.markers() if marker in text]


def run_sweep(pg, who, mine, other, *, active_project=None):
    """Every sweep call as WHO; returns the texts. Fails on the first text that names OTHER's data."""
    # The other project's transform objects are in storage: a lookup that let them through would read them
    for key in ("markdown", "summary_text"):
        pg.storage.objects[str(other.transforms[key])] = f"stored {other.mark}".encode()
    reads = len(pg.storage.reads)
    texts = []
    for tool, args in sweep(pg.world, mine, other):
        out = pg.call(who, tool, active_project=active_project, **args)
        found = leaks(out.text, other)
        assert not found, (who, tool, args, found, out.text[:2000])
        texts.append(out.text)
    other_ids = {str(t) for t in other.transforms.values()} | {str(f.oid) for f in other.files.values()}
    assert not other_ids & set(pg.storage.reads[reads:]), "storage was asked for another project's object"
    return texts


@pytest.mark.parametrize(("who", "mine", "other"), [("a", "a", "b"), ("b", "b", "a")])
def test_an_operator_never_receives_the_other_projects_data(pg, who, mine, other):
    w = pg.world
    texts = run_sweep(pg, who, getattr(w, mine), getattr(w, other))
    # ...and the sweep does reach their own project's data (it would show a leak if there were one)
    assert sum(getattr(w, mine).mark in t for t in texts) >= 10


def test_the_sweep_would_see_a_leak(pg):
    """The same calls as a manager limited to both projects return the other project's data: the sweep can tell."""
    w = pg.world
    hits = sum(bool(leaks(pg.call("mgr_ab", tool, **args).text, w.b)) for tool, args in sweep(w, w.a, w.b))
    assert hits > 30


def test_a_token_limited_to_one_project_narrows_an_all_projects_user(pg):
    w = pg.world
    run_sweep(pg, "mgr_b", w.b, w.a)
    assert pg.ok("mgr_b", "search_files", limit=1).total == len(w.b.files)
    assert pg.ok("mgr_b", "get_overview").meta["files"] == str(len(w.b.files))
    # Unlimited, the same user sees both (and every other project in the database)
    both = pg.ok("mgr", "search_files", path="MARK" + w.tag, limit=1)
    assert both.total == len(w.a.files) + len(w.b.files)


def test_the_active_project_narrows_a_manager(pg):
    w = pg.world
    run_sweep(pg, "mgr", w.b, w.a, active_project=w.b.name)
    run_sweep(pg, "mgr", w.a, w.b, active_project=w.a.name)
    out = pg.call("mgr", "search_files", active_project=w.b.name, path="MARK" + w.tag, limit=1)
    assert out.total == len(w.b.files)


def test_the_active_project_never_widens(pg):
    """An operator naming a project they are not in, and a token naming one its owner is not in: nothing at all."""
    w = pg.world
    for who, active in (("a", w.b.name), ("a_token_b", None), ("out", None), ("out", w.a.name)):
        assert pg.ok(who, "search_files", active_project=active).total == 0, who
        assert pg.ok(who, "search_findings", active_project=active).total == 0, who
        assert pg.ok(who, "get_overview", active_project=active).meta["files"] == "0", who
        assert pg.ok(who, "browse", active_project=active).total == 0, who
        for kind in ("browser_logins", "browser_cookies", "browser_history", "browser_downloads", "file_listings"):
            assert pg.ok(who, "search_extracted_data", kind=kind, active_project=active).total == 0, who
        assert pg.ok(who, "search_content", query="commonword", active_project=active).rows == [], who
        out = pg.call(who, "get_file", object_id=w.a.oid("notes"), active_project=active)
        assert out.error and out.text.startswith("File not found"), who
    # The operator's own project as the active project changes nothing for them
    assert pg.ok("a", "search_files", active_project=w.a.name).total == len(w.a.files)


def not_found_pairs(world, mine, other):
    """(call on the other project's object, the same call on an ID that doesn't exist)."""
    fresh = str(uuid.uuid4())
    return [
        (("get_file", {"object_id": other.oid("notes")}), ("get_file", {"object_id": fresh})),
        (("get_file", {"object_id": other.oid("zip"), "include": ["related"]}),
         ("get_file", {"object_id": fresh, "include": ["related"]})),
        (("read_file", {"object_id": other.oid("notes")}), ("read_file", {"object_id": fresh})),
        (("read_file", {"object_id": other.oid("report")}), ("read_file", {"object_id": fresh})),
        (("read_file", {"object_id": str(other.transforms["markdown"])}), ("read_file", {"object_id": fresh})),
        (("read_file", {"object_id": str(other.transforms["extracted_text"])}), ("read_file", {"object_id": fresh})),
        (("get_enrichment", {"object_id": other.oid("notes"), "module_name": "module_one"}),
         ("get_enrichment", {"object_id": fresh, "module_name": "module_one"})),
        (("get_enrichment", {"object_id": other.oid("notes"), "module_name": "module_one", "json_path": "parsed"}),
         ("get_enrichment", {"object_id": fresh, "module_name": "module_one", "json_path": "parsed"})),
        (("get_finding", {"finding_id": other.findings["pii"]}), ("get_finding", {"finding_id": 9_000_000_000})),
        (("browse", {"source": other.s1}), ("browse", {"source": "no-such-source"})),
        (("browse", {"project": other.name, "source": other.s1}), ("browse", {"project": mine.name, "source": "nope"})),
        (("browse", {"source": other.s3, "folder": f"E:/{other.mark}"}), ("browse", {"source": "nope", "folder": "E:"})),
    ]  # fmt: skip


@pytest.mark.parametrize(("who", "mine", "other"), [("a", "a", "b"), ("b", "b", "a")])
def test_another_projects_object_is_not_found_like_a_missing_one(pg, who, mine, other):
    w = pg.world
    for (tool, args), (same_tool, missing) in not_found_pairs(w, getattr(w, mine), getattr(w, other)):
        theirs, absent = pg.call(who, tool, **args), pg.call(who, same_tool, **missing)
        assert theirs.error and absent.error, (tool, args, theirs.text)
        assert theirs.text == absent.text, (tool, args)


def test_searches_by_another_projects_id_find_nothing(pg):
    w = pg.world
    theirs = pg.ok("a", "search_findings", object_id=w.b.oid("notes"))
    absent = pg.ok("a", "search_findings", object_id=str(uuid.uuid4()))
    assert theirs.rows == absent.rows == [] and theirs.total == absent.total == 0
    assert pg.ok("a", "search_files", hash=w.b.files["notes"].hashes["md5"]).total == 0


def test_shared_names_keep_to_each_project(pg):
    """The same source name in both projects, and links on the same path: each caller gets only its own."""
    w = pg.world
    for who, p in (("a", w.a), ("b", w.b)):
        out = pg.ok(who, "browse", source=w.shared_source, folder=f"C:/{p.mark}")
        assert [r["path"] for r in out.rows] == [p.files["shared"].path]
        rows = [r for r in pg.ok(who, "browse").rows if r["source"] == w.shared_source]
        assert [(r["project"], r["files"], r["listed"]) for r in rows] == [(p.name, 1, 1)]
        unknown = pg.ok(who, "browse", source=UNKNOWN)
        assert [r["path"] for r in unknown.rows] == [p.files["loose"].path]
        s = pg.ok(who, "get_file", object_id=p.oid("shared"), include=["related"]).sections["related"]
        assert s.count("/C:/common/app.exe") == 1 and f"needs {p.mark}" in s


def test_run_readonly_sql_is_not_offered_to_an_operator(pg):
    """The SQL tool reads every project, so an operator neither sees it nor can call it."""
    response = pg.client.post("/api/mcp", json=rpc("tools/list"), headers=headers(pg.tokens["a"]))
    assert "run_readonly_sql" not in tool_names(response)
    for who in ("a", "mgr_ab", "mgr_b"):  # the managers' tokens are limited to projects
        out = pg.call(who, "run_readonly_sql", sql="SELECT 1")
        assert out.error and "Unknown tool" in out.text, who
