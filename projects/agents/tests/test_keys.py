"""LiteLLM keys per agent and in single-key mode (agents/keys.py), with LiteLLM's API mocked (httpx.MockTransport)
and an in-memory key store in place of the table (PostgresKeyStore: test_owner_free_databases_postgres.py). Single-key
budgets from the ledger are tested against Postgres in test_worker_postgres.py and below."""

import asyncio
import json

import httpx
import pytest
from agents import keys, limits
from agents.definitions import AgentDefinition
from agents.keys import AgentKeys, KeyMode, LiteLLMKeyError, StoredKey
from agents.settings import LlmSettings, RuntimeSettings
from pg_support import connect, needs_postgres, reset, store_definition

ADMIN = "sk-admin"


class MemoryStore:
    def __init__(self):
        self.data: dict[str, str] = {}

    async def get(self, key):
        return self.data.get(key)

    async def save(self, key, value):
        self.data[key] = value


class FakeLiteLLM:
    """The key-management routes of LiteLLM's API: /key/generate, /key/update, /key/info."""

    def __init__(self):
        self.keys: dict[str, dict] = {}
        self.calls: list[tuple[str, str, dict]] = []
        self.fail_with: int | None = None
        self.generate_status: int | None = None  # /key/generate alone refuses

    def handler(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["x-litellm-api-key"] == f"Bearer {ADMIN}"
        body = json.loads(request.content) if request.content else {}
        self.calls.append((request.method, request.url.path, body or dict(request.url.params)))
        if self.fail_with:
            return httpx.Response(self.fail_with, json={"error": "no"})
        if request.url.path == "/key/generate":
            if self.generate_status:
                return httpx.Response(self.generate_status, json={"error": "alias exists"})
            key = f"sk-agent-{len(self.keys) + 1}"
            self.keys[key] = {**body, "spend": 0.0}
            return httpx.Response(200, json={"key": key, "key_alias": body["key_alias"]})
        if request.url.path == "/key/update":
            if body["key"] not in self.keys:
                return httpx.Response(404, json={"error": "unknown key"})
            self.keys[body["key"]].update(body)
            return httpx.Response(200, json={"key": body["key"]})
        if request.url.path == "/key/info":
            info = self.keys.get(request.url.params["key"])
            if info is None:
                return httpx.Response(404, json={"error": "unknown key"})
            return httpx.Response(200, json={"key": request.url.params["key"], "info": info})
        return httpx.Response(404)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))


def defn(name="alpha", **budget) -> AgentDefinition:
    return AgentDefinition(name=name, display_name=name, input_kind="text", budget=budget)


def llm(admin: str | None = ADMIN) -> LlmSettings:
    return LlmSettings(litellm_admin_key=admin, litellm_api_url="http://litellm:4000")


def runtime(**values) -> RuntimeSettings:
    return RuntimeSettings(
        **{"agent_max_budget": 10, "agent_budget_duration": "30d", "litellm_api_key": None, **values}
    )


@pytest.fixture
def litellm():
    return FakeLiteLLM()


def per_agent(litellm, store=None) -> AgentKeys:
    return AgentKeys(KeyMode.PER_AGENT, runtime(), llm(), store=store or MemoryStore(), http=litellm.client)


# --- mode selection ---


@pytest.mark.parametrize(
    ("setting", "admin", "expected"),
    [
        ("auto", ADMIN, KeyMode.PER_AGENT),
        ("auto", None, KeyMode.SINGLE),
        ("single", ADMIN, KeyMode.SINGLE),
        ("per_agent", None, KeyMode.PER_AGENT),
    ],
)
def test_key_mode(setting, admin, expected):
    assert keys.key_mode(runtime(agent_litellm_key_mode=setting), llm(admin)) is expected


def test_per_agent_mode_needs_the_admin_key_and_a_store():
    with pytest.raises(ValueError, match="LITELLM_ADMIN_KEY"):
        AgentKeys(KeyMode.PER_AGENT, runtime(), llm(None), store=MemoryStore())
    with pytest.raises(ValueError, match="key store"):
        AgentKeys(KeyMode.PER_AGENT, runtime(), llm())


# --- per-agent keys ---


@pytest.mark.asyncio
async def test_creates_one_key_per_agent_with_its_budget_and_reuses_it(litellm):
    store = MemoryStore()
    agent_keys = per_agent(litellm, store)
    key = await agent_keys.key_for(defn("alpha", max_budget=2.5, budget_duration="7d"))
    assert key == "sk-agent-1"
    method, path, body = litellm.calls[0]
    assert (method, path) == ("POST", "/key/generate")
    assert body == {
        "key_alias": "nemesis-agent-alpha",
        "max_budget": 2.5,
        "budget_duration": "7d",
        "user_id": "nemesis@local",
        "metadata": {"nemesis_agent": "alpha"},
    }
    assert StoredKey.loads(store.data["litellm_agent_key:alpha"]) == StoredKey("sk-agent-1", 2.5, "7d")

    # Again: looked up (and checked with LiteLLM), not created
    assert await agent_keys.key_for(defn("alpha", max_budget=2.5, budget_duration="7d")) == "sk-agent-1"
    assert [p for _, p, _ in litellm.calls] == ["/key/generate", "/key/info"]

    # Another agent gets its own key, with the default budget
    assert await agent_keys.key_for(defn("beta")) == "sk-agent-2"
    assert litellm.keys["sk-agent-2"]["max_budget"] == 10 and litellm.keys["sk-agent-2"]["budget_duration"] == "30d"


@pytest.mark.asyncio
async def test_a_budget_change_updates_the_key(litellm):
    store = MemoryStore()
    agent_keys = per_agent(litellm, store)
    await agent_keys.key_for(defn("alpha"))
    await agent_keys.sync_budget(defn("alpha", max_budget=3, budget_duration="1d"))
    assert litellm.calls[-1] == (
        "POST",
        "/key/update",
        {"key": "sk-agent-1", "max_budget": 3.0, "budget_duration": "1d"},
    )
    assert litellm.keys["sk-agent-1"]["max_budget"] == 3
    assert StoredKey.loads(store.data["litellm_agent_key:alpha"]) == StoredKey("sk-agent-1", 3.0, "1d")


@pytest.mark.asyncio
async def test_a_key_litellm_no_longer_knows_is_replaced(litellm):
    store = MemoryStore()
    store.data["litellm_agent_key:alpha"] = StoredKey("sk-gone", 10, "30d").dumps()
    assert await per_agent(litellm, store).key_for(defn("alpha")) == "sk-agent-1"
    store.data["litellm_agent_key:alpha"] = "not json"
    assert await per_agent(litellm, store).key_for(defn("alpha")) == "sk-agent-2"


class SlowStore(MemoryStore):
    """A store whose reads yield to the event loop, as the database's do, so concurrent callers interleave."""

    async def get(self, key):
        await asyncio.sleep(0)
        return await super().get(key)


@pytest.mark.asyncio
async def test_concurrent_runs_of_one_agent_generate_one_key(litellm):
    store = SlowStore()
    agent_keys = per_agent(litellm, store)
    got = await asyncio.gather(*(agent_keys.key_for(defn("alpha")) for _ in range(5)))
    assert got == ["sk-agent-1"] * 5
    assert len([c for c in litellm.calls if c[1] == "/key/generate"]) == 1


@pytest.mark.asyncio
async def test_concurrent_runs_of_different_agents_each_get_their_own_key(litellm):
    agent_keys = per_agent(litellm, SlowStore())
    got = await asyncio.gather(agent_keys.key_for(defn("alpha")), agent_keys.key_for(defn("beta")))
    assert sorted(got) == ["sk-agent-1", "sk-agent-2"]
    assert agent_keys._agent_locks["alpha"] is not agent_keys._agent_locks["beta"]


class OtherProcessStore(MemoryStore):
    """Empty for the first EMPTY_READS reads, then holding a key another process saved meanwhile."""

    def __init__(self, other: str | None, empty_reads: int = 2):
        super().__init__()
        self.other, self.empty_reads = other, empty_reads

    async def get(self, key):
        if self.empty_reads > 0:
            self.empty_reads -= 1
            return None
        return self.data.get(key) or (StoredKey(self.other, 10, "30d").dumps() if self.other else None)


@pytest.mark.asyncio
async def test_a_refused_generate_uses_the_key_another_process_saved(litellm):
    litellm.keys["sk-other"] = {"spend": 0.0}
    litellm.generate_status = 400  # the alias exists: another process generated it first
    assert await per_agent(litellm, OtherProcessStore("sk-other")).key_for(defn()) == "sk-other"


@pytest.mark.asyncio
async def test_a_refused_generate_with_no_key_saved_is_an_error(litellm):
    litellm.generate_status = 400
    with pytest.raises(LiteLLMKeyError, match="400"):
        await per_agent(litellm, OtherProcessStore(None)).key_for(defn())
    litellm.keys.clear()  # a saved key LiteLLM does not know is no way out either
    with pytest.raises(LiteLLMKeyError, match="400"):
        await per_agent(litellm, OtherProcessStore("sk-other")).key_for(defn())


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [403, 500])
async def test_litellm_refusing_key_management_is_an_error(litellm, status):
    litellm.fail_with = status
    with pytest.raises(LiteLLMKeyError, match=str(status)):
        await per_agent(litellm).key_for(defn())


@pytest.mark.asyncio
async def test_generate_without_a_key_is_an_error():
    def handler(request):
        return httpx.Response(200, json={"key_alias": "x"})

    agent_keys = AgentKeys(
        KeyMode.PER_AGENT,
        runtime(),
        llm(),
        store=MemoryStore(),
        http=lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    with pytest.raises(LiteLLMKeyError, match="no key"):
        await agent_keys.key_for(defn())


@pytest.mark.asyncio
async def test_spend_per_key(litellm):
    agent_keys = per_agent(litellm)
    assert await agent_keys.spend(defn("alpha")) is None  # no key yet
    key = await agent_keys.key_for(defn("alpha"))
    litellm.keys[key]["spend"] = 1.75
    assert await agent_keys.spend(defn("alpha")) == 1.75
    assert not agent_keys.enforces_budget_locally


# --- single-key mode ---


@pytest.mark.asyncio
async def test_single_mode_uses_one_key_for_every_agent():
    supplied = AgentKeys(KeyMode.SINGLE, runtime(litellm_api_key="sk-remote"), llm(None), single_key="sk-provisioned")
    assert await supplied.key_for(defn("alpha")) == await supplied.key_for(defn("beta")) == "sk-remote"
    assert supplied.enforces_budget_locally
    provisioned = AgentKeys(KeyMode.SINGLE, runtime(), llm(), single_key="sk-provisioned")
    assert await provisioned.key_for(defn("alpha")) == "sk-provisioned"
    await provisioned.sync_budget(defn("alpha", max_budget=1))  # nothing to do: no LiteLLM call
    with pytest.raises(LiteLLMKeyError, match="No LiteLLM key"):
        await AgentKeys(KeyMode.SINGLE, runtime(), llm(None)).key_for(defn())
    with pytest.raises(ValueError, match="ledger"):
        await provisioned.spend(defn())


@pytest.mark.asyncio
async def test_single_mode_provisions_its_key_at_the_first_call_when_litellm_was_not_ready_at_start():
    answers = [None, "sk-late"]
    calls = []

    async def provision():
        calls.append(1)
        return answers.pop(0)

    late = AgentKeys(KeyMode.SINGLE, runtime(), llm(), provision=provision)
    with pytest.raises(keys.LiteLLMNotReady) as not_ready:  # still not ready: the run is retried
        await late.key_for(defn())
    assert limits.classify(not_ready.value).kind == limits.TRANSIENT
    assert await late.key_for(defn()) == "sk-late"
    assert await late.key_for(defn("beta")) == "sk-late"
    assert len(calls) == 2  # not asked again once it has one


@pytest.mark.asyncio
async def test_a_supplied_key_is_never_provisioned_over():
    async def provision():
        raise AssertionError("not called")

    keys_ = AgentKeys(KeyMode.SINGLE, runtime(litellm_api_key="sk-remote"), llm(None), provision=provision)
    assert await keys_.key_for(defn()) == "sk-remote"


@needs_postgres
@pytest.mark.asyncio
async def test_single_mode_spend_comes_from_the_ledger_over_the_budget_period():
    async with connect() as conn:
        await reset(conn)
        alpha = await store_definition(conn, defn("alpha", budget_duration="1d"))
        await conn.execute(
            "INSERT INTO agent_spend (agent_name, cost, created_at) VALUES ('alpha', 0.4, CURRENT_TIMESTAMP), "
            "('alpha', 0.35, CURRENT_TIMESTAMP - interval '23 hours'), ('alpha', 9, CURRENT_TIMESTAMP - interval '2 days'), "
            "('beta', 5, CURRENT_TIMESTAMP)"
        )
        agent_keys = AgentKeys(KeyMode.SINGLE, runtime(), llm(), single_key="sk-one")
        assert await agent_keys.spend(alpha, conn) == pytest.approx(0.75)
