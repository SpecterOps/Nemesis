"""The metadata Phoenix's agent spans are labelled with is per run (a context variable), not one global: two runs at
the same time can't label each other's spans."""

import asyncio

from agents.logger import agent_metadata, set_agent_metadata


def test_concurrent_runs_keep_their_own_metadata():
    seen: dict[str, dict] = {}

    async def run(name: str, delay: float) -> None:
        set_agent_metadata(agent_name=name, run_id=f"run-{name}")
        await asyncio.sleep(delay)  # the other run sets its own meanwhile
        seen[name] = agent_metadata()

    async def both() -> None:
        await asyncio.gather(run("a", 0.02), run("b", 0.0))

    asyncio.run(both())
    assert seen == {"a": {"agent_name": "a", "run_id": "run-a"}, "b": {"agent_name": "b", "run_id": "run-b"}}


def test_no_metadata_outside_a_run():
    async def fresh() -> dict:
        return agent_metadata()

    assert asyncio.run(fresh()) == {}


def test_the_returned_metadata_is_a_copy():
    async def check() -> None:
        set_agent_metadata(agent_name="a")
        agent_metadata()["agent_name"] = "changed"
        assert agent_metadata() == {"agent_name": "a"}

    asyncio.run(check())
