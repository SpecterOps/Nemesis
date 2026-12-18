"""The LiteLLM key each agent's model calls use (plan §6 layer 5, §15 Q7). Two modes:

- **per_agent:** with a key that may manage keys (LITELLM_ADMIN_KEY, the local LiteLLM's master key), each agent has
  its own LiteLLM key carrying the agent's budget (`max_budget` per `budget_duration`), so LiteLLM refuses an agent
  that spent its budget. The key is kept in the table agent_litellm_keys (PostgresKeyStore), one row per agent, like
  the single token (litellm_startup.py); it is created when missing or no longer known to LiteLLM, and updated when
  the budget changes. Spend is read per key from LiteLLM.
- **single:** one key for every agent (LITELLM_API_KEY, or the token the runtime provisions as today). LiteLLM can't
  tell the agents apart, so the runtime enforces each agent's budget from its spend ledger (`agent_spend`): the
  worker pauses a spent agent and its claim skips it (worker.Worker(enforce_budget=True)).

AGENT_LITELLM_KEY_MODE picks one; `auto` (the default) is per_agent when LITELLM_ADMIN_KEY is set, else single.
"""

import asyncio
import json
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol

import httpx
import structlog
from agents.definitions import AgentDefinition, duration_seconds, effective_budget
from agents.errors import TransientError
from agents.litellm_startup import litellm_auth_headers
from agents.settings import LlmSettings, RuntimeSettings
from common.db import aconnect as pg_aconnect
from psycopg import AsyncConnection

logger = structlog.get_logger(module=__name__)

STATE_KEY_PREFIX = "litellm_agent_key:"  # + the agent's name: its row in agent_litellm_keys
KEY_ALIAS_PREFIX = "nemesis-agent-"  # + the agent's name: the key's alias in LiteLLM
HTTP_TIMEOUT = 10.0


class KeyMode(StrEnum):
    PER_AGENT = "per_agent"
    SINGLE = "single"


def key_mode(runtime: RuntimeSettings, llm: LlmSettings) -> KeyMode:
    """AGENT_LITELLM_KEY_MODE, with `auto` resolved: per_agent when an admin key is configured, else single."""
    if runtime.agent_litellm_key_mode == "per_agent":
        return KeyMode.PER_AGENT
    if runtime.agent_litellm_key_mode == "single":
        return KeyMode.SINGLE
    return KeyMode.PER_AGENT if llm.litellm_admin_key else KeyMode.SINGLE


class KeyStore(Protocol):
    """Where the LiteLLM keys are kept between starts (the table agent_litellm_keys in the service)."""

    async def get(self, key: str) -> str | None: ...

    async def save(self, key: str, value: str) -> None: ...


class PostgresKeyStore:
    """The table agent_litellm_keys, as nemesis_agents (infra/postgres/01-schema.sql): its own table, which no other
    role but the owner reads. CONNINFO gives the connection string when first needed (database.agents_connection_str,
    read from the Dapr secret store)."""

    def __init__(self, conninfo: Callable[[], str]):
        self.conninfo = conninfo

    @asynccontextmanager
    async def _connect(self) -> AsyncGenerator[AsyncConnection]:
        conninfo = await asyncio.to_thread(self.conninfo)  # the first call reads the Dapr secret store (blocking)
        async with await pg_aconnect(conninfo, autocommit=True) as conn:
            yield conn

    async def get(self, key: str) -> str | None:
        async with self._connect() as conn:
            cur = await conn.execute("SELECT value FROM agent_litellm_keys WHERE name = %s", (key,))
            row = await cur.fetchone()
        return row[0] if row else None

    async def save(self, key: str, value: str) -> None:
        async with self._connect() as conn:
            await conn.execute(
                "INSERT INTO agent_litellm_keys (name, value) VALUES (%s, %s) "
                "ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, updated_at = CURRENT_TIMESTAMP",
                (key, value),
            )


class LiteLLMKeyError(RuntimeError):
    """LiteLLM refused or failed a key-management call."""


class LiteLLMNotReady(LiteLLMKeyError, TransientError):
    """Single mode's key couldn't be provisioned yet (LiteLLM isn't reachable): the run is retried (`transient`)."""


@dataclass(frozen=True)
class StoredKey:
    key: str
    max_budget: float
    budget_duration: str

    def dumps(self) -> str:
        return json.dumps({"key": self.key, "max_budget": self.max_budget, "budget_duration": self.budget_duration})

    @classmethod
    def loads(cls, text: str) -> "StoredKey | None":
        try:
            data = json.loads(text)
            return cls(str(data["key"]), float(data["max_budget"]), str(data["budget_duration"]))
        except (ValueError, KeyError, TypeError):
            return None


class AgentKeys:
    """The key for each agent's model calls, in either mode, and each agent's spend as LiteLLM reports it."""

    def __init__(
        self,
        mode: KeyMode,
        runtime: RuntimeSettings,
        llm: LlmSettings,
        *,
        store: KeyStore | None = None,
        single_key: str | None = None,
        provision: Callable[[], Awaitable[str | None]] | None = None,
        http: Callable[[], httpx.AsyncClient] | None = None,
    ):
        """SINGLE_KEY: the key of single mode when LITELLM_API_KEY isn't set (the token litellm_startup provisions).
        PROVISION: called for that token when there is none yet (LiteLLM wasn't ready at startup), until it gives one.
        HTTP: makes the client for LiteLLM's API (tests pass one with a mock transport)."""
        self.mode = mode
        self.runtime = runtime
        self.llm = llm
        self.store = store
        self.single_key = runtime.litellm_api_key or single_key
        self._provision = provision
        self._provision_lock = asyncio.Lock()
        self._agent_locks: dict[str, asyncio.Lock] = {}  # per-agent mode: one provisioning at a time per agent
        self._http = http or (lambda: httpx.AsyncClient(timeout=HTTP_TIMEOUT))
        if mode is KeyMode.PER_AGENT and (not llm.litellm_admin_key or store is None):
            raise ValueError("Per-agent LiteLLM keys need LITELLM_ADMIN_KEY and a key store")

    @property
    def enforces_budget_locally(self) -> bool:
        """Single mode: the runtime, not LiteLLM, holds each agent to its budget (from the ledger)."""
        return self.mode is KeyMode.SINGLE

    def _url(self, path: str) -> str:
        return self.llm.litellm_api_url.rstrip("/") + path

    def _admin_headers(self) -> dict[str, str]:
        return litellm_auth_headers(self.llm.litellm_admin_key)

    async def _call(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        async with self._http() as client:
            response = await client.request(method, self._url(path), headers=self._admin_headers(), **kwargs)
        return response

    async def key_for(self, defn: AgentDefinition) -> str:
        """The key DEFN's model calls use. Per-agent mode: its own key, created or updated to its current budget."""
        if self.mode is KeyMode.SINGLE:
            if not self.single_key and self._provision is not None:
                async with self._provision_lock:
                    if not self.single_key:
                        self.single_key = await self._provision()
                if not self.single_key:
                    raise LiteLLMNotReady("No LiteLLM key yet: LiteLLM could not be reached to provision one")
            if not self.single_key:
                raise LiteLLMKeyError("No LiteLLM key: set LITELLM_API_KEY, or LITELLM_ADMIN_KEY to provision one")
            return self.single_key
        assert self.store is not None
        budget = effective_budget(defn, self.runtime)
        # Fast path, lock-free: a stored key LiteLLM knows, at the current budget
        stored = await self._stored(defn.name)
        if stored is not None and (stored.max_budget, stored.budget_duration) == (
            budget.max_budget,
            budget.budget_duration,
        ):
            if await self._known(stored.key):
                return stored.key
        # Creating or updating: one at a time per agent, or two runs starting together both generate, and LiteLLM
        # refuses the second (a duplicate alias)
        async with self._agent_locks.setdefault(defn.name, asyncio.Lock()):
            stored = await self._stored(defn.name)  # a run ahead of us may have saved it
            key = await self._reuse(defn, stored)
            if key is not None:
                return key
            try:
                key = await self._generate(defn.name, budget.max_budget, budget.budget_duration)
            except LiteLLMKeyError:
                # Another agents process may have generated the key first (LiteLLM refuses a duplicate alias): use
                # the one it saved, if LiteLLM knows it
                key = await self._reuse(defn, await self._stored(defn.name))
                if key is None:
                    raise
                return key
            await self.store.save(
                STATE_KEY_PREFIX + defn.name, StoredKey(key, budget.max_budget, budget.budget_duration).dumps()
            )
            logger.info("Created a LiteLLM key for an agent", agent=defn.name, max_budget=budget.max_budget)
            return key

    async def _stored(self, agent: str) -> StoredKey | None:
        assert self.store is not None
        return StoredKey.loads(await self.store.get(STATE_KEY_PREFIX + agent) or "")

    async def _reuse(self, defn: AgentDefinition, stored: StoredKey | None) -> str | None:
        """STORED's key when LiteLLM knows it, brought to DEFN's current budget; None when there is none to use."""
        assert self.store is not None
        if stored is None or not await self._known(stored.key):
            return None
        budget = effective_budget(defn, self.runtime)
        if (stored.max_budget, stored.budget_duration) != (budget.max_budget, budget.budget_duration):
            await self._update(stored.key, budget.max_budget, budget.budget_duration)
            stored = StoredKey(stored.key, budget.max_budget, budget.budget_duration)
            await self.store.save(STATE_KEY_PREFIX + defn.name, stored.dumps())
        return stored.key

    async def _known(self, key: str) -> bool:
        response = await self._call("GET", "/key/info", params={"key": key})
        if response.status_code == 200:
            return True
        if response.status_code in (400, 401, 404):  # LiteLLM answers an unknown key with one of these
            return False
        raise LiteLLMKeyError(f"LiteLLM /key/info answered {response.status_code}")

    async def _generate(self, agent: str, max_budget: float, budget_duration: str) -> str:
        payload = {
            "key_alias": KEY_ALIAS_PREFIX + agent,
            "max_budget": max_budget,
            "budget_duration": budget_duration,
            # The agents' LiteLLM user: its own budget (MAX_BUDGET) stays the cap over every agent together
            "user_id": self.llm.llm_email,
            "metadata": {"nemesis_agent": agent},
        }
        response = await self._call("POST", "/key/generate", json=payload)
        if response.status_code != 200:
            raise LiteLLMKeyError(f"LiteLLM /key/generate answered {response.status_code}")
        key = response.json().get("key")
        if not isinstance(key, str) or not key:
            raise LiteLLMKeyError("LiteLLM /key/generate returned no key")
        return key

    async def _update(self, key: str, max_budget: float, budget_duration: str) -> None:
        payload = {"key": key, "max_budget": max_budget, "budget_duration": budget_duration}
        response = await self._call("POST", "/key/update", json=payload)
        if response.status_code != 200:
            raise LiteLLMKeyError(f"LiteLLM /key/update answered {response.status_code}")

    async def sync_budget(self, defn: AgentDefinition) -> None:
        """After DEFN's budget changed: bring its key in line (per-agent mode; nothing to do in single mode)."""
        if self.mode is KeyMode.PER_AGENT:
            await self.key_for(defn)

    async def spend(self, defn: AgentDefinition, conn: AsyncConnection | None = None) -> float | None:
        """What DEFN spent: its key's spend in LiteLLM (per-agent mode; None when it has no key yet), or its ledger
        spend over its budget period (single mode, which needs CONN)."""
        if self.mode is KeyMode.SINGLE:
            if conn is None:
                raise ValueError("Single-key spend is read from the ledger: pass a connection")
            return await ledger_spend(conn, defn, self.runtime)
        assert self.store is not None
        stored = StoredKey.loads(await self.store.get(STATE_KEY_PREFIX + defn.name) or "")
        if stored is None:
            return None
        response = await self._call("GET", "/key/info", params={"key": stored.key})
        if response.status_code != 200:
            raise LiteLLMKeyError(f"LiteLLM /key/info answered {response.status_code}")
        spend = (response.json().get("info") or {}).get("spend")
        return float(spend) if isinstance(spend, int | float) else 0.0


async def ledger_spend(conn: AsyncConnection, defn: AgentDefinition, runtime: RuntimeSettings) -> float:
    """DEFN's spend from the ledger over its budget period."""
    budget = effective_budget(defn, runtime)
    cur = await conn.execute(
        "SELECT COALESCE(sum(cost), 0) FROM agent_spend WHERE agent_name = %s "
        "AND created_at > CURRENT_TIMESTAMP - make_interval(secs => %s)",
        (defn.name, duration_seconds(budget.budget_duration)),
    )
    row = await cur.fetchone()
    return float(row[0]) if row else 0.0
