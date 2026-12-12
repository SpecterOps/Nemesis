"""common.project_gate: recognising a closed project, before the work and from the database's refusal."""

import pytest
from common.project_gate import CLOSED_PROJECT_SQLSTATE, ProjectGate, is_closed_project_error


class DbError(Exception):
    def __init__(self, sqlstate):
        self.sqlstate = sqlstate


def test_the_refusal_is_recognised_by_its_sqlstate():
    assert is_closed_project_error(DbError(CLOSED_PROJECT_SQLSTATE))
    assert not is_closed_project_error(DbError("23503"))
    assert not is_closed_project_error(ValueError("the project is closed"))  # the text alone doesn't count
    assert not is_closed_project_error(None)


def test_the_refusal_is_found_under_wrapping_errors():
    wrapped = RuntimeError("activity failed")
    wrapped.__cause__ = DbError(CLOSED_PROJECT_SQLSTATE)
    assert is_closed_project_error(wrapped)
    during = RuntimeError("cleanup failed")
    during.__context__ = wrapped
    assert is_closed_project_error(during)
    cyclic = RuntimeError("a")
    cyclic.__context__ = cyclic
    assert not is_closed_project_error(cyclic)  # and a cycle ends


class Pool:
    def __init__(self, states):
        self.states, self.queries = states, 0

    def acquire(self):
        pool = self

        class Ctx:
            async def __aenter__(self):
                return pool

            async def __aexit__(self, *exc):
                return False

        return Ctx()

    async def fetchval(self, sql, project):
        self.queries += 1
        return self.states.get(project)


@pytest.mark.asyncio
async def test_an_open_answer_is_reused_for_a_while_then_asked_again():
    pool = Pool({"alpha": "active"})
    gate = ProjectGate(pool, open_ttl=60)
    assert await gate.is_open("alpha") and await gate.is_open("alpha")
    assert pool.queries == 1
    expired = ProjectGate(pool, open_ttl=0)
    assert await expired.is_open("alpha") and await expired.is_open("alpha")
    assert pool.queries == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["expunging_raw", "raw_expunged", "expunging_retained", "expunged"])
async def test_a_closed_project_stays_closed_without_asking_again(state):
    pool = Pool({"alpha": state})
    gate = ProjectGate(pool)
    assert not await gate.is_open("alpha") and not await gate.is_open("alpha")
    assert pool.queries == 1


@pytest.mark.asyncio
async def test_a_project_closing_is_noticed_when_the_open_answer_runs_out():
    pool = Pool({"alpha": "active"})
    gate = ProjectGate(pool, open_ttl=0)
    assert await gate.is_open("alpha")
    pool.states["alpha"] = "expunging_raw"
    assert not await gate.is_open("alpha")


@pytest.mark.asyncio
async def test_an_unknown_project_is_left_to_fail_on_its_own():
    assert await ProjectGate(Pool({})).is_open("nope")
