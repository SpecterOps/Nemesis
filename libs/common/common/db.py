"""Connections to Nemesis's database for its own services.

How they log in is POSTGRES_AUTH (common.db_auth): with a password from Dapr's secret store (the default), or with
RDS IAM tokens. Open connections through the helpers here, never with the driver directly, so both work:

    psycopg:      connect(conninfo), await aconnect(conninfo), ConnectionPool(conninfo, kwargs=pool_kwargs(conninfo))
    asyncpg:      await create_pool(dsn, ...), await asyncpg_connect(dsn), await create_connection_pool(dapr_client)

In `rds-iam` mode a connection string names no password and each new connection gets a token for its user.
"""

import asyncio
import time
from collections.abc import Callable
from contextlib import asynccontextmanager
from functools import lru_cache
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit, urlunsplit

import asyncpg
from common.db_auth import async_password, password_kwargs, rds_iam_enabled, rds_iam_url
from common.settings import DbPoolSettings, load_settings
from dapr.aio.clients import DaprClient as AsyncDaprClient
from dapr.clients import DaprClient
from prometheus_client import Gauge, Histogram

# psycopg needs libpq, which only the images of the services that use it carry: imported where it is used
if TYPE_CHECKING:
    import psycopg

_DAPR__DAPR_SECRET_STORE_NAME = "nemesis-secret-store"

# Prometheus metrics for connection pool monitoring
DB_POOL_SIZE = Gauge("nemesis_db_pool_size", "Current number of connections in the pool")
DB_POOL_IDLE = Gauge("nemesis_db_pool_idle", "Number of idle (available) connections in the pool")
DB_POOL_IN_USE = Gauge("nemesis_db_pool_in_use", "Number of connections currently in use")
DB_POOL_MAX = Gauge("nemesis_db_pool_max", "Maximum pool size")
DB_POOL_EXHAUSTED = Gauge("nemesis_db_pool_exhausted", "1 if pool is exhausted (no idle, at max), 0 otherwise")
DB_POOL_ACQUIRE_SECONDS = Histogram(
    "nemesis_db_pool_acquire_seconds",
    "Time spent waiting to acquire a connection from the pool",
    buckets=(0.001, 0.005, 0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
)


def _fetch_secrets(keys: tuple[str, ...], dapr_client: DaprClient | None) -> dict[str, str]:
    """KEYS from the Dapr secret store (through DAPR_CLIENT, or a client of its own). ValueError naming the first that
    can't be read."""

    def fetch(client: DaprClient) -> dict[str, str]:
        secrets = {}
        for key in keys:
            try:
                secret = client.get_secret(store_name=_DAPR__DAPR_SECRET_STORE_NAME, key=key)
                secrets[key] = secret.secret[key]
            except Exception as e:
                raise ValueError(f"Failed to fetch {key} from Dapr secret store: {e}") from e
        return secrets

    if dapr_client:
        return fetch(dapr_client)
    with DaprClient() as client:
        return fetch(client)


def _connection_str(user: str, password: str, secrets: dict[str, str], database: str | None = None) -> str:
    # Percent-encode user and password (@ : / ? # % and spaces); quote_plus would turn a space into "+",
    # which libpq reads as a literal plus
    output = (
        f"postgresql://{quote(user, safe='')}:{quote(password, safe='')}@{secrets['POSTGRES_HOST']}:"
        f"{secrets['POSTGRES_PORT']}/{quote(database or secrets['POSTGRES_DB'], safe='')}"
        f"?{secrets['POSTGRES_PARAMETERS']}"
    )
    if not output.startswith("postgresql://"):
        raise ValueError("Constructed POSTGRES connection string must start with 'postgresql://'")
    return output


@lru_cache(maxsize=1)
def get_postgres_connection_str(dapr_client: DaprClient | None = None) -> str:
    """The connection string of the service's own login role (POSTGRES_USER): built from Dapr's secret store (each
    service's names its own role and password), or in `rds-iam` mode from the environment, without a password (connect
    with the helpers below). with_database() names another database on the same server with the same login."""
    if rds_iam_enabled():
        return rds_iam_url()
    secrets = _fetch_secrets(
        ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB", "POSTGRES_PARAMETERS"),
        dapr_client,
    )
    if not secrets["POSTGRES_PASSWORD"]:
        raise ValueError(f"POSTGRES_PASSWORD is empty: {secrets['POSTGRES_USER']} can't log in to the database")
    return _connection_str(secrets["POSTGRES_USER"], secrets["POSTGRES_PASSWORD"], secrets)


def with_database(url: str, database: str) -> str:
    """URL (postgresql://user[:password]@host:port/db?parameters) naming DATABASE instead of its own: the same login,
    server and parameters, e.g. a service's own role in the litellm database."""
    parts = urlsplit(url)
    if parts.scheme not in ("postgresql", "postgres") or not parts.netloc:
        raise ValueError("Expected a postgresql://user[:password]@host connection string")
    if not database or "/" in database:
        raise ValueError("Expected a database name")
    return urlunsplit(parts._replace(path="/" + quote(database, safe="")))


async def skip_session_reset(conn: asyncpg.Connection) -> None:
    """asyncpg pool `reset` hook: hand released connections back without the default reset query.

    By default every release runs `SELECT pg_advisory_unlock_all(); CLOSE ALL; UNLISTEN *; RESET ALL`: one more round
    trip per acquire, about 40% of file enrichment's queries. With this hook the pool still rolls back a transaction
    left open and drops the connection's Python-side listeners; only that query is skipped.

    So pooled connections must not keep session state: no `SET` (use `SET LOCAL` inside a transaction), no session
    advisory locks, no cursors outside a transaction, and no `LISTEN` (it does not pass a transaction-pooling proxy
    either: poll a table instead, as file enrichment does for the YARA rule set's version).
    """


# --- connecting ---


def connect(conninfo: str, **kwargs: Any) -> "psycopg.Connection[Any]":
    """psycopg.connect, logged in as CONNINFO's user (in `rds-iam` mode with a token)."""
    kwargs.update(password_kwargs(conninfo))
    import psycopg

    return psycopg.connect(conninfo, **kwargs)


async def aconnect(conninfo: str, **kwargs: Any) -> "psycopg.AsyncConnection[Any]":
    """psycopg.AsyncConnection.connect, logged in as CONNINFO's user (in `rds-iam` mode with a token)."""
    if rds_iam_enabled():
        kwargs.update(await asyncio.to_thread(password_kwargs, conninfo))
    import psycopg

    return await psycopg.AsyncConnection.connect(conninfo, **kwargs)


def pool_kwargs(conninfo: str, **kwargs: Any) -> Callable[[], dict[str, Any]]:
    """`kwargs=` for a psycopg_pool pool of CONNINFO: called for every new connection, so in `rds-iam` mode each
    gets a current token. KWARGS are passed on to every connection."""
    return lambda: {**kwargs, **password_kwargs(conninfo)}


async def create_pool(dsn: str, **kwargs: Any) -> asyncpg.Pool:
    """asyncpg.create_pool for DSN (a postgresql:// URL); in `rds-iam` mode every new connection gets a token."""
    password = async_password(dsn)
    if password is not None:
        kwargs["password"] = password
    return await asyncpg.create_pool(dsn, **kwargs)


async def asyncpg_connect(dsn: str, **kwargs: Any) -> asyncpg.Connection:
    """asyncpg.connect for DSN (a postgresql:// URL), with a token in `rds-iam` mode."""
    password = async_password(dsn)
    if password is not None:
        kwargs["password"] = password
    return await asyncpg.connect(dsn, **kwargs)


async def create_connection_pool(dapr_client: AsyncDaprClient):
    """An asyncpg pool of the service's own login role (DB_POOL_MIN_SIZE / DB_POOL_MAX_SIZE connections)."""
    pool_settings = load_settings(DbPoolSettings)  # DB_POOL_MIN_SIZE, DB_POOL_MAX_SIZE
    max_size, min_size = pool_settings.db_pool_max_size, pool_settings.db_pool_min_size
    if rds_iam_enabled():
        # The URL carries POSTGRES_PARAMETERS (sslmode, sslrootcert), which asyncpg applies
        return await create_pool(rds_iam_url(), min_size=min_size, max_size=max_size, reset=skip_session_reset)

    _DAPR_SECRET_STORE_NAME = "nemesis-secret-store"
    postgres_user = (await dapr_client.get_secret(store_name=_DAPR_SECRET_STORE_NAME, key="POSTGRES_USER")).secret[
        "POSTGRES_USER"
    ]
    postgres_password = (
        await dapr_client.get_secret(store_name=_DAPR_SECRET_STORE_NAME, key="POSTGRES_PASSWORD")
    ).secret["POSTGRES_PASSWORD"]
    postgres_host = (await dapr_client.get_secret(store_name=_DAPR_SECRET_STORE_NAME, key="POSTGRES_HOST")).secret[
        "POSTGRES_HOST"
    ]
    postgres_port = (await dapr_client.get_secret(store_name=_DAPR_SECRET_STORE_NAME, key="POSTGRES_PORT")).secret[
        "POSTGRES_PORT"
    ]
    postgres_db = (await dapr_client.get_secret(store_name=_DAPR_SECRET_STORE_NAME, key="POSTGRES_DB")).secret[
        "POSTGRES_DB"
    ]

    return await asyncpg.create_pool(
        host=postgres_host,
        port=int(postgres_port),
        user=postgres_user,
        password=postgres_password,
        database=postgres_db,
        min_size=min_size,
        max_size=max_size,
        reset=skip_session_reset,
    )


def get_pool_stats(pool: asyncpg.Pool) -> dict:
    """Return connection pool utilization stats."""
    size = pool.get_size()
    idle = pool.get_idle_size()
    max_size = pool.get_max_size()
    in_use = size - idle
    return {
        "pool_size": size,
        "pool_idle": idle,
        "pool_in_use": in_use,
        "pool_max": max_size,
        "pool_exhausted": idle == 0 and size >= max_size,
    }


@asynccontextmanager
async def acquire_with_timing(pool: asyncpg.Pool, logger=None):
    """Acquire a connection from the pool, logging a warning if wait exceeds 1s."""
    start = time.monotonic()
    async with pool.acquire() as conn:
        elapsed = time.monotonic() - start
        DB_POOL_ACQUIRE_SECONDS.observe(elapsed)
        if elapsed > 1.0 and logger:
            stats = get_pool_stats(pool)
            logger.warning(f"Slow pool acquire: {elapsed:.2f}s — in_use={stats['pool_in_use']}/{stats['pool_max']}")
        yield conn


def update_pool_gauges(pool: asyncpg.Pool):
    """Update Prometheus gauges from the current pool state."""
    stats = get_pool_stats(pool)
    DB_POOL_SIZE.set(stats["pool_size"])
    DB_POOL_IDLE.set(stats["pool_idle"])
    DB_POOL_IN_USE.set(stats["pool_in_use"])
    DB_POOL_MAX.set(stats["pool_max"])
    DB_POOL_EXHAUSTED.set(1 if stats["pool_exhausted"] else 0)


async def pool_stats_logger(pool: asyncpg.Pool, logger, interval: int = 30):
    """Background task that periodically logs pool stats when utilization is high and updates Prometheus gauges."""
    while True:
        await asyncio.sleep(interval)
        stats = get_pool_stats(pool)
        update_pool_gauges(pool)
        if stats["pool_exhausted"]:
            logger.warning(f"DB pool exhausted — all {stats['pool_max']} connections in use, requests will wait")
        elif stats["pool_idle"] <= 2 and stats["pool_size"] >= stats["pool_max"]:
            logger.warning(
                f"DB pool near capacity — in_use={stats['pool_in_use']}/{stats['pool_max']}, idle={stats['pool_idle']}"
            )
