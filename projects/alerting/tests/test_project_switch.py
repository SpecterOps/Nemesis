"""Alerts leave Nemesis only for projects whose alert notifications are switched on (alerting.project_switch)."""

from unittest.mock import AsyncMock

import alerting.project_switch as project_switch
import pytest


@pytest.fixture
def pool(monkeypatch):
    pool = AsyncMock()
    monkeypatch.setattr(project_switch, "_get_pool", AsyncMock(return_value=pool))
    return pool


@pytest.mark.asyncio
async def test_on_when_the_database_says_so(pool):
    pool.fetchval.return_value = True
    assert await project_switch.alerts_on("alpha") is True
    sql, tool, project = pool.fetchval.await_args.args
    assert (tool, project) == ("alerts", "alpha")
    assert "auth.tool_settings" in sql and "auth.project_tools" in sql and "state = 'active'" in sql


@pytest.mark.asyncio
async def test_off_when_the_switch_is_off(pool):
    pool.fetchval.return_value = False
    assert await project_switch.alerts_on("alpha") is False


@pytest.mark.asyncio
@pytest.mark.parametrize("project", [None, ""])
async def test_no_project_sends_nothing(pool, project):
    assert await project_switch.alerts_on(project) is False
    pool.fetchval.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_database_failure_sends_nothing(pool):
    pool.fetchval.side_effect = OSError("down")
    assert await project_switch.alerts_on("alpha") is False
