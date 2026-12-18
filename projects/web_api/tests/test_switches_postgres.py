"""Outbound feature switches and the expunge banner's query, against a real PostgreSQL loaded with
infra/postgres/01-schema.sql. Skipped unless NEMESIS_TEST_POSTGRES_URL (the database owner) is set. Every row it
creates carries a random suffix and is deleted afterwards."""

import asyncio
import os
import uuid

import asyncpg
import psycopg
import pytest
from common.auth.access import switched_on, tool_off_in
from common.workspaces import ALERTS, CONNECTORS, SECRET_VALIDATION, SWITCHES
from web_api.auth import projects

OWNER_URL = os.environ.get("NEMESIS_TEST_POSTGRES_URL")
# web-api's own role (nemesis_web) when NEMESIS_TEST_POSTGRES_SERVICE_DSN names it, else the owner
SERVICE_URL = os.environ.get("NEMESIS_TEST_POSTGRES_SERVICE_DSN") or OWNER_URL

pytestmark = pytest.mark.skipif(not OWNER_URL, reason="set NEMESIS_TEST_POSTGRES_URL to run")


@pytest.fixture
def owner():
    conn = psycopg.connect(OWNER_URL, autocommit=True)
    tag = uuid.uuid4().hex[:8]
    created: list[uuid.UUID] = []

    def project(suffix: str, *, ends: str = "30 days", raw: int = 90, state: str = "active", **switches) -> uuid.UUID:
        (project_id,) = conn.execute(
            "INSERT INTO projects (name, starts_at, ends_at, raw_retention_days, retained_retention_days) "
            "VALUES (%s, now() - interval '400 days', now() + %s::interval, %s, %s) RETURNING id",
            (f"sw-{suffix}-{tag}", ends, raw, raw),
        ).fetchone()
        created.append(project_id)
        for tool in SWITCHES:
            conn.execute(
                "INSERT INTO auth.project_tools (project_id, tool, enabled) VALUES (%s, %s, %s)",
                (project_id, tool, switches.get(tool, False)),
            )
        if state != "active":
            conn.execute("UPDATE projects SET state = %s WHERE id = %s", (state, project_id))
        return project_id

    for tool in SWITCHES:
        conn.execute(
            "INSERT INTO auth.tool_settings (tool, enabled) VALUES (%s, TRUE) ON CONFLICT (tool) DO NOTHING", (tool,)
        )
    yield conn, project
    for project_id in created:
        conn.execute("DELETE FROM project_expunge_runs WHERE project_id = %s", (project_id,))
        conn.execute("DELETE FROM auth.project_tools WHERE project_id = %s", (project_id,))
        conn.execute("DELETE FROM projects WHERE id = %s", (project_id,))
    conn.close()


def _switched_on(tool: str, project_id: uuid.UUID) -> bool:
    async def ask() -> bool:
        conn = await asyncpg.connect(SERVICE_URL)
        try:
            return await switched_on(conn, tool, project_id)
        finally:
            await conn.close()

    return asyncio.run(ask())


def test_an_outbound_feature_is_on_only_in_the_projects_that_switched_it_on(owner):
    conn, project = owner
    on = project("on", alerts=True, secret_validation=True)
    off = project("off")
    assert _switched_on(ALERTS.name, on) and _switched_on(SECRET_VALIDATION.name, on)
    assert not _switched_on(ALERTS.name, off) and not _switched_on(CONNECTORS.name, on)
    assert not _switched_on(ALERTS.name, uuid.uuid4())
    assert tool_off_in(conn, CONNECTORS.name, [on, off]) == sorted([on, off])
    assert tool_off_in(conn, ALERTS.name, [on, off]) == [off]


def test_off_for_the_deployment_is_off_everywhere(owner):
    conn, project = owner
    on = project("global", alerts=True)
    conn.execute("UPDATE auth.tool_settings SET enabled = FALSE WHERE tool = %s", (ALERTS.name,))
    try:
        assert not _switched_on(ALERTS.name, on)
        assert tool_off_in(conn, ALERTS.name, [on]) == [on]
    finally:
        conn.execute("UPDATE auth.tool_settings SET enabled = TRUE WHERE tool = %s", (ALERTS.name,))


def test_a_closed_project_sends_nothing_out(owner):
    _, project = owner
    closing = project("closing", state="expunging_raw", alerts=True)
    assert not _switched_on(ALERTS.name, closing)


def test_the_banner_lists_late_and_failing_expunges_only(owner):
    conn, project = owner
    late = project("late", ends="-10 days", raw=1)  # raw data due 9 days ago, housekeeping never ran it
    due_soon = project("soon", ends="-1 days", raw=1)  # due now: not late yet
    failing = project("failing", state="expunging_raw")  # expunge now, keeps failing
    done = project("done", ends="-10 days", raw=1, state="raw_expunged")  # raw gone; retained also due 9 days ago
    conn.execute(
        "INSERT INTO project_expunge_runs (project_id, stage, attempts, last_error_class) VALUES (%s, 'raw', 12, %s)",
        (failing, "StepIncomplete"),
    )
    conn.execute(
        "INSERT INTO project_expunge_runs (project_id, stage, attempts, verified_at, finished_at) "
        "VALUES (%s, 'raw', 1, now(), now())",
        (done,),
    )
    found = {(p["project_id"], p["stage"]): p for p in projects.expunge_problems(conn)}
    assert (late, "raw") in found and found[(late, "raw")]["overdue"] and not found[(late, "raw")]["failing"]
    assert (failing, "raw") in found and found[(failing, "raw")]["failing"]
    assert found[(failing, "raw")]["last_error_class"] == "StepIncomplete"
    assert (done, "retained") in found and (done, "raw") not in found
    assert not any(project_id == due_soon for project_id, _ in found)
