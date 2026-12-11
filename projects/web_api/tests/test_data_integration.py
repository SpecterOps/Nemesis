"""The /data routes (web_api.data.routes) against a real PostgreSQL: each caller sees and changes only what the
database's row-level security and their permissions allow. Uses test_rls_integration's projects and accounts; skipped
unless NEMESIS_TEST_POSTGRES_URL and NEMESIS_TEST_POSTGRES_API_URL are set (see there)."""

import contextlib
import uuid

import pytest
import web_api.data.routes as data_routes
from auth_helpers import signed_in_as
from common.auth.scoped import ScopedPool
from fastapi.testclient import TestClient
from test_rls_integration import API_URL, OWNER_URL, OnePool, as_user, world  # noqa: F401 (world is a fixture)
from web_api.main import app

pytestmark = pytest.mark.skipif(
    not (OWNER_URL and API_URL), reason="set NEMESIS_TEST_POSTGRES_URL and NEMESIS_TEST_POSTGRES_API_URL to run"
)


@contextlib.contextmanager
def client_as(world, name, monkeypatch, **overrides):  # noqa: F811
    principal = as_user(world, name, **overrides)
    monkeypatch.setattr(data_routes, "user_db", lambda: ScopedPool(OnePool(world["api"]), principal))
    with signed_in_as(principal):
        yield TestClient(app)


def rows(client, table, where=None, **body):
    response = client.post(f"/data/tables/{table}/rows", json={"where": where, **body})
    assert response.status_code == 200, response.text
    return response.json()


def ours(world, found, key="project_id"):  # noqa: F811
    """The test projects among the rows (the database may hold others)."""
    return {r[key] for r in found} & {str(world["alpha"]), str(world["beta"])}


def test_each_caller_lists_the_rows_of_their_projects(world, monkeypatch):  # noqa: F811
    with client_as(world, "operator", monkeypatch) as c:
        assert ours(world, rows(c, "files_enriched", limit=1000)["rows"]) == {str(world["alpha"])}
        assert ours(world, rows(c, "findings", limit=1000)["rows"]) == {str(world["alpha"])}
    with client_as(world, "cross", monkeypatch) as c:  # Operator in alpha, Files Viewer in beta
        assert ours(world, rows(c, "files_enriched", limit=1000)["rows"]) == {str(world["alpha"]), str(world["beta"])}
        assert ours(world, rows(c, "findings", limit=1000)["rows"]) == {str(world["alpha"])}
    with client_as(world, "outsider", monkeypatch) as c:
        assert c.post("/data/tables/findings/rows", json={}).status_code == 403


def test_a_files_findings_count_shows_only_where_findings_do(world, monkeypatch):  # noqa: F811
    with client_as(world, "cross", monkeypatch) as c:
        found = rows(c, "files_enriched", {"originating_object_id": {"_is_null": True}}, limit=1000)["rows"]
        counts = {r["project_id"]: r["findings_count"] for r in found if r["project_id"] in ours(world, found)}
    assert counts == {str(world["alpha"]): 1, str(world["beta"]): None}
    assert "findings_total" not in found[0]


def test_filters_sorts_pages_and_counts(world, monkeypatch):  # noqa: F811
    alpha = str(world["alpha"])
    with client_as(world, "operator", monkeypatch) as c:
        result = rows(
            c,
            "files_enriched",
            {"_and": [{"project_id": {"_eq": alpha}}, {"path": {"_ilike": "/f%"}}]},
            order_by=[{"path": "desc"}],
            limit=1,
            count=True,
        )
        assert result["total"] == 2 and [r["path"] for r in result["rows"]] == ["/f/c"]
        assert c.post("/data/tables/files_enriched/count", json={"where": {"project_id": {"_eq": alpha}}}).json() == {
            "count": 2
        }
        # The relation: files nobody has viewed (alpha's file has a view by 'x', its child none)
        unviewed = rows(
            c, "files_enriched", {"_and": [{"project_id": {"_eq": alpha}}, {"_not": {"files_view_histories": {}}}]}
        )
        assert [r["path"] for r in unviewed["rows"]] == ["/f/c"]
        assert c.post("/data/tables/files_enriched/rows", json={"where": {"nope": {"_eq": 1}}}).status_code == 400
        assert (
            c.post("/data/tables/files_enriched/rows", json={"where": {"object_id": {"_eq": "x"}}}).status_code == 400
        )
        summary = c.post(
            "/data/tables/files_enriched/summary", json={"where": {"project_id": {"_eq": alpha}}, "column": "size"}
        ).json()
        assert summary["rows"] == 2 and summary["numeric"]["max"] == 1 and summary["top"] == [{"value": 1, "count": 2}]


def test_a_finding_lists_its_file_and_latest_triage(world, monkeypatch):  # noqa: F811
    with client_as(world, "operator", monkeypatch) as c:
        (finding,) = [r for r in rows(c, "findings", limit=1000)["rows"] if r["project_id"] == str(world["alpha"])]
        one = c.get(f"/data/findings/{finding['finding_id']}").json()
    assert one["files_enriched"]["path"] == "/f"
    assert [t["value"] for t in one["finding_triage_histories"]] == ["needs_review"]


def test_triage_is_recorded_as_the_caller_in_their_projects_only(world, monkeypatch):  # noqa: F811
    owner = world["owner"]
    alpha_finding, beta_finding = (
        owner.execute("SELECT finding_id FROM findings WHERE project_id = %s", (p,)).fetchone()[0]
        for p in (world["alpha"], world["beta"])
    )
    with client_as(world, "operator", monkeypatch) as c:
        entries = [{"finding_id": alpha_finding, "value": "true_positive"}]
        assert c.post("/data/findings/triage", json={"entries": entries}).status_code == 200
        beta = [{"finding_id": beta_finding, "value": "true_positive"}]
        assert c.post("/data/findings/triage", json={"entries": beta}).status_code == 404
    latest = owner.execute(
        "SELECT h.username, h.automated, f.triage_value FROM findings f"
        " JOIN findings_triage_history h ON h.id = f.triage_id WHERE f.finding_id = %s",
        (alpha_finding,),
    ).fetchone()
    assert latest == ("rls-operator", False, "true_positive")
    with client_as(world, "viewer", monkeypatch) as c:  # Files Viewer: no findings:Triage
        assert c.post("/data/findings/triage", json={"entries": entries}).status_code == 403


def test_tags_feedback_and_views_are_written_as_the_caller(world, monkeypatch):  # noqa: F811
    oid = world["objects"][world["alpha"]]
    tag = f"t-{uuid.uuid4().hex[:6]}"
    with client_as(world, "operator", monkeypatch) as c:
        assert c.post("/data/file-tags", json={"tag_name": tag}).status_code == 200
        assert tag in c.get("/data/file-tags").json()
        assert c.put(f"/data/files/{oid}/tags", json={"file_tags": [tag]}).json()["file_tags"] == [tag]
        feedback = {"missing_parser": True, "missing_file_viewer": False, "sensitive_info_not_detected": False}
        assert c.put(f"/data/files/{oid}/feedback", json=feedback).status_code == 200
        assert c.get(f"/data/files/{oid}/feedback").json()[0]["username"] == "rls-operator"
        other = world["objects"][world["beta"]]
        assert c.post("/data/files/views", json={"object_ids": [str(oid), str(other)]}).json() == {"affected_rows": 1}
        assert c.put(f"/data/files/{other}/tags", json={"file_tags": []}).status_code == 404
        details = c.get(f"/data/files/{oid}").json()["file"]
        assert details["project"]["name"] == world["alpha_name"] and details["findings_count"] == 1
        assert len(details["enrichments"]) == 1 and len(details["transforms"]) == 1
    world["owner"].execute("DELETE FROM file_tags WHERE tag_name = %s", (tag,))


def test_search_finds_text_in_the_callers_projects_only(world, monkeypatch):  # noqa: F811
    with client_as(world, "operator", monkeypatch) as c:
        found = c.post("/data/search", json={"search_query": f"needle{world['tag']}"}).json()
    assert [r["object_id"] for r in found] == [str(world["objects"][world["alpha"]])]


def test_changes_and_the_timeline(world, monkeypatch):  # noqa: F811
    with client_as(world, "operator", monkeypatch) as c:
        marks = c.get("/data/changes").json()
        assert set(marks) == {"files", "findings", "triage", "views", "active_containers"}
        timeline = c.get(
            "/data/timeline/files",
            params={"start": "2000-01-01T00:00:00Z", "end": "2999-01-01T00:00:00Z", "bucket": "1d"},
        ).json()
        assert sum(b["count"] for b in timeline) >= 1


def test_shared_settings_need_their_permission(world, monkeypatch):  # noqa: F811
    name = f"rule_{uuid.uuid4().hex[:6]}"
    with client_as(world, "operator", monkeypatch) as c:
        assert (
            c.post("/data/yara-rules", json={"name": name, "content": "rule x { condition: true }"}).status_code == 403
        )
        assert c.get("/data/alert-settings").status_code == 403
    with client_as(world, "admin", monkeypatch) as c:
        created = c.post("/data/yara-rules", json={"name": name, "content": "rule x { condition: true }"})
        assert created.status_code == 200, created.text
        assert c.patch(f"/data/yara-rules/{name}", json={"enabled": False}).json() == {"affected_rows": 1}
        assert c.get(f"/data/yara-rules/{name}").json()["content"].startswith("rule x")
        assert c.patch("/data/alert-settings", json={"minimum_severity": 5}).status_code == 200
        assert c.get("/data/alert-settings").json()["minimum_severity"] == 5
        assert c.put("/data/agent-prompts/zz-test", json={"prompt": "p"}).status_code == 200
        assert c.get("/data/agent-prompts/zz-test").json()["prompt"] == "p"
        store = {
            "name": f"s{uuid.uuid4().hex[:6]}",
            "url": "https://symbols.example/x",
            "auth_type": "bearer",
            "auth_secret": "s3",
        }
        made = c.post("/data/symbol-stores", json=store).json()
        assert made["has_secret"] is True and "auth_secret" not in made
        assert c.patch(f"/data/symbol-stores/{store['name']}", json={"auth_secret": ""}).json()["has_secret"] is False
        assert c.delete(f"/data/symbol-stores/{store['name']}").status_code == 204
    owner = world["owner"]
    owner.execute("DELETE FROM yara_rules WHERE name = %s", (name,))
    owner.execute("DELETE FROM agent_prompts WHERE name = 'zz-test'")
    owner.execute("UPDATE alert_settings SET minimum_severity = 4 WHERE id = 1")


def test_a_file_link_is_deleted_with_files_link_in_its_project(world, monkeypatch):  # noqa: F811
    owner = world["owner"]
    (linking,) = owner.execute(
        "SELECT linking_id FROM file_linkings WHERE project_id = %s", (world["alpha"],)
    ).fetchone()
    with client_as(world, "viewer", monkeypatch) as c:
        assert c.delete(f"/data/file-linkings/{linking}").status_code == 403
    with client_as(world, "operator", monkeypatch) as c:
        assert c.delete(f"/data/file-linkings/{linking}").status_code == 204
    assert owner.execute("SELECT count(*) FROM file_linkings WHERE linking_id = %s", (linking,)).fetchone()[0] == 0
