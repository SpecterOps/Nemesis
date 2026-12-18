"""The agents service needs no owner's login (docs/database_roles.md; infra/postgres/01-schema.sql and
infra/postgres/phoenix-database.sql.in, litellm-database.sql.in), against a real Postgres set up the bundled way, with
03-bundled.sh's litellm and phoenix databases (pg_support.py says how to run it):

- its LiteLLM keys are in its own table (agent_litellm_keys, keys.PostgresKeyStore), which no other limited role reads;
- the Phoenix pricing sync and the spend page reach Phoenix's and LiteLLM's databases as nemesis_agents, which may only
  call one function in each: no table of theirs is readable or writable by it.

Phoenix and LiteLLM make their tables at their first start, as their own roles (nemesis_phoenix, nemesis_litellm), so
the tests make the columns those functions use as those roles, and drop them afterwards (only those they made). The functions were also run against the tables Phoenix 22.1.0
and LiteLLM 1.111.0 create."""

from contextlib import asynccontextmanager
from unittest.mock import patch
from urllib.parse import urlsplit, urlunsplit

import psycopg
import pytest
import pytest_asyncio
from agents import main as agents_main
from agents.keys import PostgresKeyStore
from agents.phoenix_cost_sync import insert_phoenix_model_pricing
from pg_support import DSN, OWNER_DSN, needs_postgres

pytestmark = [needs_postgres, pytest.mark.asyncio]


def in_database(dsn: str, database: str) -> str:
    """DSN at DATABASE on the same server (its login and parameters kept)."""
    return urlunsplit(urlsplit(dsn)._replace(path=f"/{database}"))


@asynccontextmanager
async def connect(dsn: str):
    async with await psycopg.AsyncConnection.connect(dsn, autocommit=True) as conn:
        yield conn


# --- the LiteLLM keys: the agents' own table ---


@pytest_asyncio.fixture
async def keys_table():
    async with connect(OWNER_DSN) as conn:
        await conn.execute("DELETE FROM agent_litellm_keys")
        yield conn
        await conn.execute("DELETE FROM agent_litellm_keys")


async def test_the_key_store_keeps_and_replaces_a_key_as_nemesis_agents(keys_table):
    store = PostgresKeyStore(lambda: DSN)
    assert await store.get("litellm_agent_key:alpha") is None
    await store.save("litellm_agent_key:alpha", '{"key": "sk-1"}')
    await store.save("litellm_token", "sk-single")
    await store.save("litellm_agent_key:alpha", '{"key": "sk-2"}')
    assert await store.get("litellm_agent_key:alpha") == '{"key": "sk-2"}'
    assert await store.get("litellm_token") == "sk-single"
    cur = await keys_table.execute("SELECT name FROM agent_litellm_keys ORDER BY name")
    assert [r[0] for r in await cur.fetchall()] == ["litellm_agent_key:alpha", "litellm_token"]


async def test_no_other_limited_role_reads_the_keys(keys_table):
    for role in ("nemesis_api", "nemesis_alerting"):
        cur = await keys_table.execute(
            "SELECT has_table_privilege(%s, 'agent_litellm_keys', 'SELECT, INSERT, UPDATE, DELETE')", (role,)
        )
        assert (await cur.fetchone())[0] is False, role
    cur = await keys_table.execute(
        "SELECT DISTINCT grantee FROM information_schema.role_table_grants "
        "WHERE table_name = 'agent_litellm_keys' AND grantee <> current_user"
    )
    assert [r[0] for r in await cur.fetchall()] == ["nemesis_agents"]
    cur = await keys_table.execute("SELECT relrowsecurity FROM pg_class WHERE relname = 'agent_litellm_keys'")
    assert (await cur.fetchone())[0] is True


async def test_an_empty_key_name_is_refused(keys_table):
    with pytest.raises(psycopg.errors.CheckViolation):
        await PostgresKeyStore(lambda: DSN).save(" ", "sk-x")


# --- Phoenix's database: nemesis.set_model_pricing only ---

PHOENIX_TABLES = """
CREATE TABLE IF NOT EXISTS generative_models (
    id BIGSERIAL PRIMARY KEY,
    name VARCHAR NOT NULL,
    provider VARCHAR NOT NULL,
    name_pattern VARCHAR NOT NULL,
    is_built_in BOOLEAN NOT NULL,
    start_time TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ,
    type VARCHAR NOT NULL DEFAULT 'LLM'
);
CREATE TABLE IF NOT EXISTS token_prices (
    id BIGSERIAL PRIMARY KEY,
    model_id BIGINT NOT NULL REFERENCES generative_models (id) ON DELETE CASCADE,
    token_type VARCHAR NOT NULL,
    is_prompt BOOLEAN NOT NULL,
    base_rate DOUBLE PRECISION NOT NULL,
    customization JSON,
    UNIQUE (model_id, token_type, is_prompt)
)
"""


@pytest_asyncio.fixture
async def phoenix():
    """The owner's connection to Phoenix's database, with the two tables the function writes (as Phoenix makes them)."""
    async with connect(in_database(OWNER_DSN, "phoenix")) as conn:
        await conn.execute("SET ROLE nemesis_phoenix")  # Phoenix's tables are its role's
        cur = await conn.execute("SELECT to_regclass('public.generative_models') IS NULL")
        made = (await cur.fetchone())[0]
        await conn.execute(PHOENIX_TABLES)
        await conn.execute("DELETE FROM generative_models WHERE name LIKE 'agents-test-%'")
        yield conn
        await conn.execute("DELETE FROM generative_models WHERE name LIKE 'agents-test-%'")
        if made:
            await conn.execute("DROP TABLE token_prices, generative_models")


async def prices(conn, name: str) -> list[tuple]:
    cur = await conn.execute(
        "SELECT g.provider, g.is_built_in, t.token_type, t.is_prompt, t.base_rate FROM generative_models g "
        "JOIN token_prices t ON t.model_id = g.id WHERE g.name = %s AND g.deleted_at IS NULL ORDER BY g.id, t.token_type",
        (name,),
    )
    return await cur.fetchall()


async def test_the_pricing_sync_sets_the_models_prices_as_nemesis_agents(phoenix):
    url = in_database(DSN, "phoenix")
    assert await insert_phoenix_model_pricing(
        url, "agents-test-default", {"input_cost_per_token": 3e-6, "output_cost_per_token": 1.5e-5}
    )
    # Again, with new prices: replaced, on the same model entry
    assert await insert_phoenix_model_pricing(
        url, "agents-test-default", {"input_cost_per_token": 1e-6, "output_cost_per_token": None}
    )
    assert await prices(phoenix, "agents-test-default") == [
        ("litellm", False, "input", True, 1e-6),
        ("litellm", False, "output", False, 0.0),
    ]


async def test_the_pricing_function_never_touches_a_built_in_model(phoenix):
    await phoenix.execute(
        "INSERT INTO generative_models (name, name_pattern, provider, is_built_in) VALUES "
        "('agents-test-builtin', 'x', 'openai', TRUE)"
    )
    async with connect(in_database(DSN, "phoenix")) as conn:
        await conn.execute("SELECT nemesis.set_model_pricing('agents-test-builtin', 1e-6, 2e-6)")
    cur = await phoenix.execute(
        "SELECT provider, is_built_in FROM generative_models WHERE name = 'agents-test-builtin'"
    )
    assert sorted(await cur.fetchall()) == [("litellm", False), ("openai", True)]


@pytest.mark.parametrize(
    ("name", "input_cost", "output_cost"),
    [
        ("agents-test-x", -1.0, 0.0),
        ("agents-test-x", 0.0, float("nan")),
        ("agents-test-x", float("inf"), 0.0),
        ("agents-test-x", None, 0.0),
        ("", 0.0, 0.0),
        (".*", 0.0, 0.0),
        ("a" * 201, 0.0, 0.0),
        (None, 0.0, 0.0),
    ],
)
async def test_the_pricing_function_refuses_bad_input(phoenix, name, input_cost, output_cost):
    async with connect(in_database(DSN, "phoenix")) as conn:
        with pytest.raises(psycopg.errors.InvalidParameterValue):
            await conn.execute("SELECT nemesis.set_model_pricing(%s, %s, %s)", (name, input_cost, output_cost))


async def test_nemesis_agents_reads_and_writes_no_table_of_phoenixs(phoenix):
    async with connect(in_database(DSN, "phoenix")) as conn:
        for statement in (
            # Named with their schema: public is closed to it, so a bare name isn't even found
            "SELECT count(*) FROM public.generative_models",
            "SELECT count(*) FROM public.token_prices",
            "DELETE FROM public.token_prices",
            "UPDATE public.generative_models SET name = 'x'",
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                await conn.execute(statement)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            await conn.execute("CREATE TABLE public.agents_test_planted (id int)")


# --- LiteLLM's database: nemesis.spend_totals only ---


@pytest_asyncio.fixture
async def litellm():
    """The owner's connection to LiteLLM's database, with no spend log table (as before LiteLLM's first start)."""
    async with connect(in_database(OWNER_DSN, "litellm")) as conn:
        await conn.execute("SET ROLE nemesis_litellm")  # LiteLLM's tables are its role's
        cur = await conn.execute("""SELECT to_regclass('public."LiteLLM_SpendLogs"') IS NULL""")
        if not (await cur.fetchone())[0]:
            pytest.skip("LiteLLM's tables exist in this database: the test would change its spend log")
        yield conn
        await conn.execute('DROP TABLE IF EXISTS "LiteLLM_SpendLogs"')


async def spend_data(dsn: str) -> dict:
    with patch.object(agents_main, "litellm_connection_str", lambda: dsn):
        return await agents_main.get_llm_spend_data()


async def test_spend_totals_as_nemesis_agents(litellm):
    url = in_database(DSN, "litellm")
    before = await spend_data(url)
    assert "error" not in before and before["total_requests"] == 0 and before["total_spend"] == 0.0
    await litellm.execute(
        'CREATE TABLE "LiteLLM_SpendLogs" (request_id TEXT PRIMARY KEY, spend DOUBLE PRECISION NOT NULL DEFAULT 0, '
        "total_tokens INT NOT NULL DEFAULT 0, prompt_tokens INT NOT NULL DEFAULT 0, "
        "completion_tokens INT NOT NULL DEFAULT 0, api_key TEXT)"
    )
    await litellm.execute(
        """INSERT INTO "LiteLLM_SpendLogs" VALUES ('r1', 0.25, 30, 10, 20, 'sk-hashed'), ('r2', 0.5, 7, 3, 4, 'sk-x')"""
    )
    after = await spend_data(url)
    assert {k: v for k, v in after.items() if k != "timestamp"} == {
        "total_spend": 0.75,
        "total_tokens": 37,
        "total_prompt_tokens": 13,
        "total_completion_tokens": 24,
        "total_requests": 2,
    }
    async with connect(url) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            await conn.execute('SELECT api_key FROM public."LiteLLM_SpendLogs"')


async def test_spend_data_reports_an_error_when_the_database_refuses(litellm):
    parts = urlsplit(in_database(DSN, "litellm"))
    wrong = urlunsplit(parts._replace(netloc=f"{parts.username}:wrong-password@{parts.hostname}:{parts.port or 5432}"))
    refused = await spend_data(wrong)
    assert refused["total_requests"] == 0 and refused["error"]


# --- who may connect to those two databases ---


@pytest.mark.parametrize("database", ["phoenix", "litellm"])
async def test_only_nemesis_agents_of_the_limited_roles_connects(database):
    async with connect(OWNER_DSN) as conn:
        for role, expected in (("nemesis_agents", True), ("nemesis_api", False), ("nemesis_alerting", False)):
            cur = await conn.execute("SELECT has_database_privilege(%s, %s, 'CONNECT')", (role, database))
            assert (await cur.fetchone())[0] is expected, role
    async with connect(in_database(OWNER_DSN, database)) as conn:
        # regprocedure leaves out a schema on the search path, and the owner's "$user" schema is nemesis
        await conn.execute("SET search_path = pg_catalog")
        cur = await conn.execute(
            "SELECT p.oid::regprocedure::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE has_function_privilege('nemesis_agents', p.oid, 'EXECUTE') AND n.nspname = 'nemesis'"
        )
        expected = {
            "phoenix": ["nemesis.set_model_pricing(text,double precision,double precision)"],
            "litellm": ["nemesis.spend_totals()"],
        }
        assert [r[0] for r in await cur.fetchall()] == expected[database]
