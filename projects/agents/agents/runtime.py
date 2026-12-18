"""The agent runtime as one object the service's lifespan starts and stops (plan §6.1, §7): the built-in definitions
seeded, the run-queue worker (claims, lease renewal, recovery, its 30 s timer) running every run through the runner, and
the dispatcher (triggers -> queued runs, its 30 s timer). Pub/sub events only wake them (main.py).

`build_runtime` wires the pieces; tests build one against a throwaway Postgres with a test model.
"""

import asyncio
from dataclasses import dataclass, field
from typing import Any

import structlog
from agents import definitions
from agents.chat_turn import Chat
from agents.dispatcher import Dispatcher
from agents.hooks import HookContext
from agents.runner import ModelFactory, ModelKeys, Runner, default_model_factory
from agents.settings import RuntimeSettings
from agents.worker import TICK_SECONDS, Connect, Worker, connect_with
from common.db import aconnect as pg_aconnect

logger = structlog.get_logger(module=__name__)

HEALTH_TIMEOUT_SECONDS = 3.0


@dataclass
class Runtime:
    settings: RuntimeSettings
    conninfo: str
    connect: Connect
    runner: Runner
    worker: Worker
    dispatcher: Dispatcher
    seeds: list[definitions.AgentDefinition] = field(default_factory=list)
    keys: ModelKeys | None = None  # the agents' LiteLLM keys (keys.AgentKeys), for each agent's spend
    chat: Chat | None = None  # the chats: sessions and their turns (chat_turn.py)
    started: bool = False

    async def start(self) -> None:
        """Seed the built-in definitions, revoke the API tokens of the agents' service accounts (plan D17), then start
        the worker and the dispatcher."""
        async with self.connect() as conn:
            seeded = await definitions.seed_builtins(conn, self.seeds)
            logger.info("Built-in agent definitions seeded", definitions=sum(len(names) for names in seeded.values()))
            for _username, token_id in await definitions.revoke_agent_account_tokens(conn):
                logger.warning(
                    "Revoked an API token of an agent's service account: it can't have any", token_id=str(token_id)
                )
        await self.worker.start()
        await self.dispatcher.start()
        self.started = True

    async def stop(self, grace_seconds: float | None = None) -> None:
        """Stop dispatching, then stop the worker: its runs get the grace period (AGENT_SHUTDOWN_GRACE_SECONDS), and
        what is left is recovered through its lease by the next worker to start."""
        if not self.started:
            return
        self.started = False
        await self.dispatcher.stop()
        if self.chat is not None:
            await self.chat.stop()  # turns in flight end; their leases lapse and recovery fails them
        await self.worker.stop(grace_seconds)

    async def health(self) -> tuple[bool, str | None]:
        """Whether triage (and every other run) will happen: the worker loop runs and Postgres answers."""
        if not self.worker.running:
            return False, "The agent run worker is not running"
        try:
            async with asyncio.timeout(HEALTH_TIMEOUT_SECONDS):
                async with await pg_aconnect(
                    self.conninfo, autocommit=True, connect_timeout=int(HEALTH_TIMEOUT_SECONDS)
                ) as conn:
                    await conn.execute("SELECT 1")
        except Exception as e:
            return False, f"Postgres is not reachable: {type(e).__name__}"
        return True, None


def build_runtime(
    settings: RuntimeSettings,
    conninfo: str,
    storage: Any,
    keys: ModelKeys,
    *,
    enforce_budget: bool,
    model_factory: ModelFactory = default_model_factory,
    seeds: list[definitions.AgentDefinition] | None = None,
    tick_seconds: float | None = None,
) -> Runtime:
    """The runtime for the database CONNINFO. ENFORCE_BUDGET: single-key mode (keys.AgentKeys.enforces_budget_locally).
    SEEDS: the built-in definitions (default: builtin/*.yaml). TICK_SECONDS: the worker's and dispatcher's timer
    (tests shorten it)."""
    connect = connect_with(conninfo)
    ctx = HookContext(connect=connect, conninfo=conninfo, storage=storage, settings=settings)
    runner = Runner(connect, settings, keys, ctx, model_factory=model_factory)
    tick = TICK_SECONDS if tick_seconds is None else tick_seconds
    worker = Worker(
        connect, runner.execute, settings, enforce_budget=enforce_budget, on_final=runner.on_final, tick_seconds=tick
    )
    dispatcher = Dispatcher(connect, settings, tick_seconds=tick)
    return Runtime(
        settings=settings,
        conninfo=conninfo,
        connect=connect,
        runner=runner,
        worker=worker,
        dispatcher=dispatcher,
        seeds=definitions.load_seed_files() if seeds is None else seeds,
        keys=keys,
        chat=Chat(connect, settings, keys, model_factory=model_factory, enforce_budget=enforce_budget),
    )
