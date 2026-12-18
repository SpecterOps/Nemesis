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
    pool.fetchrow.return_value = {"minimum_severity": 4}
    pool.fetch.return_value = []
    pool.fetchval.return_value = True
    assert await database.read_alert_settings(ALPHA) == {"minimum_severity": 4}
    await database.pending_feedback(5)
    await database.mark_feedback_sent(ALPHA)
    await database.claim_triaged_findings(5)
    sql = [call.args[0] for mock in (pool.fetchrow, pool.fetch, pool.fetchval) for call in mock.await_args_list]
    assert len(sql) == 4 and all("alerting." in s for s in sql)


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


@pytest.fixture
def rds_iam(monkeypatch):
    from common.settings import cached_settings

    cached_settings.cache_clear()
    monkeypatch.setattr(database, "_pool", None)
    monkeypatch.setenv("POSTGRES_AUTH", "rds-iam")
    monkeypatch.setenv("POSTGRES_HOST", "nemesis.abc123.eu-west-1.rds.amazonaws.com")
    monkeypatch.setenv("POSTGRES_PORT", "5432")
    monkeypatch.setenv("POSTGRES_DB", "enrichment")
    monkeypatch.setenv("POSTGRES_PARAMETERS", "sslmode=verify-full&sslrootcert=/etc/nemesis/rds-ca/bundle.pem")
    monkeypatch.delenv("NEMESIS_ALERTING_DB_PASSWORD", raising=False)
    monkeypatch.delenv("POSTGRES_USER", raising=False)
    yield
    monkeypatch.setattr(database, "_pool", None)
    cached_settings.cache_clear()


@pytest.mark.asyncio
async def test_with_rds_iam_the_pool_logs_in_as_nemesis_alerting_with_tokens_over_tls(rds_iam, monkeypatch):
    import common.db as common_db
    import common.db_auth as db_auth

    db_auth.clear_token_cache()
    made = []
    monkeypatch.setattr(db_auth, "new_rds_auth_token", lambda h, p, u: made.append((h, p, u)) or "token")
    create = AsyncMock(return_value=object())
    monkeypatch.setattr(common_db.asyncpg, "create_pool", create)
    await database._get_pool()
    (dsn,), kwargs = create.await_args
    assert dsn == (
        "postgresql://nemesis_alerting@nemesis.abc123.eu-west-1.rds.amazonaws.com:5432/enrichment"
        "?sslmode=verify-full&sslrootcert=/etc/nemesis/rds-ca/bundle.pem"
    )
    assert await kwargs["password"]() == "token"
    assert made == [("nemesis.abc123.eu-west-1.rds.amazonaws.com", 5432, "nemesis_alerting")]
    db_auth.clear_token_cache()
