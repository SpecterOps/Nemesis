"""alerting reads and writes the database only through the alerting schema's functions (alerting.database)."""

from unittest.mock import AsyncMock
from uuid import UUID

import alerting.database as database
import pytest

ALPHA = UUID("3f2a9c4e-1b7d-4e8a-9c6f-2d5b8a1e7c30")


@pytest.fixture
def pool(monkeypatch):
    pool = AsyncMock()
    monkeypatch.setattr(database, "_get_pool", AsyncMock(return_value=pool))
    return pool


@pytest.mark.asyncio
@pytest.mark.parametrize("given", [ALPHA, str(ALPHA)], ids=["uuid", "string"])
async def test_on_when_the_database_says_so(pool, given):
    pool.fetchval.return_value = True
    assert await database.alerts_on(given) is True
    assert pool.fetchval.await_args.args == ("SELECT alerting.alerts_on($1)", ALPHA)


@pytest.mark.asyncio
async def test_off_when_the_switch_is_off(pool):
    pool.fetchval.return_value = False
    assert await database.alerts_on(ALPHA) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("project_id", [None, "", "alpha"])
async def test_no_project_sends_nothing(pool, project_id):
    assert await database.alerts_on(project_id) is False
    pool.fetchval.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_database_failure_sends_nothing(pool):
    pool.fetchval.side_effect = OSError("down")
    assert await database.alerts_on(ALPHA) is False


@pytest.mark.asyncio
async def test_the_name_is_read_by_id(pool):
    pool.fetchval.return_value = "op-blue"
    assert await database.read_project_name(str(ALPHA)) == "op-blue"
    assert pool.fetchval.await_args.args == ("SELECT alerting.project_name($1)", ALPHA)


@pytest.mark.asyncio
@pytest.mark.parametrize("project_id", [None, "alpha"])
async def test_no_name_without_a_project_id(pool, project_id):
    assert await database.read_project_name(project_id) is None
    pool.fetchval.assert_not_awaited()


@pytest.mark.asyncio
async def test_no_name_when_the_database_fails(pool):
    pool.fetchval.side_effect = OSError("down")
    assert await database.read_project_name(ALPHA) is None


@pytest.mark.asyncio
async def test_the_destination_is_read_by_id_and_a_failure_raises(pool):
    pool.fetchval.return_value = "discord://1/x"
    assert await database.read_alert_destination(ALPHA) == "discord://1/x"
    assert pool.fetchval.await_args.args == ("SELECT alerting.alert_destination($1)", ALPHA)
    pool.fetchval.side_effect = OSError("down")
    with pytest.raises(OSError):
        await database.read_alert_destination(ALPHA)


@pytest.mark.asyncio
async def test_every_query_calls_an_alerting_function(pool):
    pool.fetchrow.return_value = {"alerting_enabled": True}
    pool.fetch.return_value = []
    pool.fetchval.return_value = True
    await database.read_alert_settings()
    await database.pending_feedback(5)
    await database.claim_feedback(ALPHA, ALPHA)
    await database.finish_feedback(ALPHA, ALPHA, True)
    await database.pending_triaged_findings(5)
    sql = [
        call.args[0]
        for mock in (pool.fetchrow, pool.fetch, pool.fetchval, pool.execute)
        for call in mock.await_args_list
    ]
    assert len(sql) == 5 and all("alerting." in s for s in sql)


@pytest.mark.asyncio
async def test_no_password_no_pool(monkeypatch):
    monkeypatch.setattr(database, "_pool", None)
    monkeypatch.setenv("NEMESIS_ALERTING_DB_PASSWORD", "")
    with pytest.raises(RuntimeError, match="NEMESIS_ALERTING_DB_PASSWORD"):
        await database._get_pool()


@pytest.mark.asyncio
async def test_the_pool_logs_in_as_nemesis_alerting(monkeypatch):
    monkeypatch.setattr(database, "_pool", None)
    monkeypatch.setenv("NEMESIS_ALERTING_DB_PASSWORD", "pw")
    monkeypatch.setenv("POSTGRES_HOST", "pgbouncer")
    monkeypatch.setenv("POSTGRES_PORT", "6432")
    monkeypatch.setenv("POSTGRES_DB", "enrichment")
    create = AsyncMock(return_value=object())
    monkeypatch.setattr(database.asyncpg, "create_pool", create)
    await database._get_pool()
    kwargs = create.await_args.kwargs
    assert (kwargs["user"], kwargs["password"], kwargs["host"], kwargs["port"], kwargs["database"]) == (
        "nemesis_alerting",
        "pw",
        "pgbouncer",
        6432,
        "enrichment",
    )
    monkeypatch.setattr(database, "_pool", None)
