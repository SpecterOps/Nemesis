"""Fire-and-forget agent tasks stay referenced until done, and their failures are logged rather than lost."""

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

# agents.main fetches a secret through DaprClient at import time
with patch("dapr.clients.DaprClient") as _client:
    _client.return_value.__enter__.return_value.get_secret.return_value = SimpleNamespace(
        secret={"HASURA_ADMIN_SECRET": "x"}
    )
    import agents.main as agents_main


def test_background_task_is_held_until_it_finishes():
    async def scenario():
        release = asyncio.Event()

        async def work():
            await release.wait()
            return "done"

        task = agents_main._spawn_background(work(), name="held")
        assert task in agents_main._background_tasks
        release.set()
        assert await task == "done"
        await asyncio.sleep(0)  # let the done callback run
        assert task not in agents_main._background_tasks

    asyncio.run(scenario())


def test_background_task_failure_is_logged_and_released():
    async def boom():
        raise RuntimeError("kaput")

    async def scenario():
        with patch.object(agents_main, "logger") as logger:
            task = agents_main._spawn_background(boom(), name="boom:1")
            await asyncio.gather(task, return_exceptions=True)
            await asyncio.sleep(0)
        assert task not in agents_main._background_tasks
        logger.error.assert_called_once()
        kwargs = logger.error.call_args.kwargs
        assert kwargs["task"] == "boom:1"
        assert isinstance(kwargs["exc_info"], RuntimeError)

    asyncio.run(scenario())


def test_cancelled_background_task_is_released_without_logging():
    async def scenario():
        with patch.object(agents_main, "logger") as logger:
            task = agents_main._spawn_background(asyncio.sleep(60), name="cancelled")
            await asyncio.sleep(0)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            await asyncio.sleep(0)
        assert task not in agents_main._background_tasks
        logger.error.assert_not_called()

    asyncio.run(scenario())
