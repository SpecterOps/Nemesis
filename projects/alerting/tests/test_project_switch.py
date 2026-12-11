"""Alerts leave Nemesis only for projects whose alert notifications are switched on (alerting.project_switch)."""

from unittest.mock import AsyncMock
from uuid import UUID

import alerting.project_switch as project_switch
import pytest

ALPHA = UUID("3f2a9c4e-1b7d-4e8a-9c6f-2d5b8a1e7c30")


@pytest.fixture
def pool(monkeypatch):
    pool = AsyncMock()
    monkeypatch.setattr(project_switch, "_get_pool", AsyncMock(return_value=pool))
    return pool


@pytest.mark.asyncio
@pytest.mark.parametrize("given", [ALPHA, str(ALPHA)], ids=["uuid", "string"])
async def test_on_when_the_database_says_so(pool, given):
    pool.fetchval.return_value = True
    assert await project_switch.alerts_on(given) is True
    sql, tool, project_id = pool.fetchval.await_args.args
    assert (tool, project_id) == ("alerts", ALPHA)
    assert "auth.tool_settings" in sql and "auth.project_tools" in sql and "state = 'active'" in sql


@pytest.mark.asyncio
async def test_off_when_the_switch_is_off(pool):
    pool.fetchval.return_value = False
    assert await project_switch.alerts_on(ALPHA) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("project_id", [None, "", "alpha"])
async def test_no_project_sends_nothing(pool, project_id):
    assert await project_switch.alerts_on(project_id) is False
    pool.fetchval.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_database_failure_sends_nothing(pool):
    pool.fetchval.side_effect = OSError("down")
    assert await project_switch.alerts_on(ALPHA) is False


@pytest.mark.asyncio
async def test_the_name_is_read_by_id(pool):
    pool.fetchval.return_value = "op-blue"
    assert await project_switch.read_project_name(str(ALPHA)) == "op-blue"
    sql, project_id = pool.fetchval.await_args.args
    assert "FROM projects WHERE id = $1" in sql and project_id == ALPHA


@pytest.mark.asyncio
@pytest.mark.parametrize("project_id", [None, "alpha"])
async def test_no_name_without_a_project_id(pool, project_id):
    assert await project_switch.read_project_name(project_id) is None
    pool.fetchval.assert_not_awaited()


@pytest.mark.asyncio
async def test_no_name_when_the_database_fails(pool):
    pool.fetchval.side_effect = OSError("down")
    assert await project_switch.read_project_name(ALPHA) is None
