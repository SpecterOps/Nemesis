"""Wake-ups from PostgreSQL when something the web interface or the triage agent watches is written.

The database's `notify_changes` triggers (infra/postgres/01-schema.sql) send an empty notification on CHANNEL: it says
that something was written, never what, where or for which project. Whoever hears it then asks for what it may see
with its own queries, so a wake-up gives nobody access to anything.

    task = asyncio.create_task(listen_for_changes(get_postgres_connection_str, on_change))

Not every write is announced. Only one transaction at a time notifies (see the trigger: otherwise writers would
queue behind each other at commit), so one that commits just after the notifier says nothing: ON_CHANGE is called
again TRAILING_SECONDS after each wake-up. And a wake-up can be lost (the connection dropped, a transaction that ran
longer than that), so a listener also looks on a timer of its own: often while `Listening.hears` is false, rarely
while it is true.

LISTEN needs a connection of its own to the database server: a pooling proxy in transaction mode (PgBouncer, RDS
Proxy) accepts the command and never delivers a notification. Where the services reach Postgres through one,
POSTGRES_LISTEN_HOST names the server itself (the Helm chart sets it; a read replica won't do, LISTEN is refused
there).
"""

import asyncio
from collections.abc import Callable

import psycopg
from common.logger import get_logger
from common.settings import ServiceSettings, load_settings
from psycopg.conninfo import make_conninfo

logger = get_logger(__name__)

CHANNEL = "nemesis_changes"
# How long the listener's own first notification may take to come back before it counts as not arriving
PROBE_SECONDS = 5.0
RETRY_SECONDS = 5.0
# After a wake-up, look again this much later: for the writes that committed after the one that notified
TRAILING_SECONDS = 2.0


class ChangeSignalSettings(ServiceSettings):
    # The PostgreSQL server itself, for LISTEN; empty: POSTGRES_HOST is the server
    postgres_listen_host: str = ""


class Listening:
    """Whether wake-ups arrive right now: a listener looks on its own more often while they don't."""

    hears: bool = False


def listen_connection_str(conninfo: str) -> str:
    """CONNINFO for the listening connection: at POSTGRES_LISTEN_HOST when it is set, and with TCP keepalives, so a
    connection that died silently is noticed (nothing is ever sent on it otherwise)."""
    host = load_settings(ChangeSignalSettings).postgres_listen_host.strip()
    return make_conninfo(
        conninfo,
        **({"host": host} if host else {}),
        keepalives=1,
        keepalives_idle=30,
        keepalives_interval=10,
        keepalives_count=3,
    )


async def listen_for_changes(
    conninfo: Callable[[], str],
    on_change: Callable[[], None],
    state: Listening | None = None,
    *,
    retry_seconds: float = RETRY_SECONDS,
    probe_seconds: float = PROBE_SECONDS,
    trailing_seconds: float = TRAILING_SECONDS,
) -> None:
    """Call ON_CHANGE() at every wake-up and once more TRAILING_SECONDS after the last one, and once whenever the
    connection is (re)made: what was written meanwhile went unheard. Runs until cancelled, reconnecting as needed.
    CONNINFO (blocking; called in a worker thread before each connection) gives the database's connection string,
    STATE says whether wake-ups arrive."""
    state = state or Listening()
    loop = asyncio.get_running_loop()
    trailing: asyncio.TimerHandle | None = None
    while True:
        try:
            connection_str = listen_connection_str(await asyncio.to_thread(conninfo))
            async with await psycopg.AsyncConnection.connect(connection_str, autocommit=True) as conn:
                await conn.execute(f"LISTEN {CHANNEL}")
                # The listener's own notification comes back unless something between it and the server drops them
                await conn.execute(f"NOTIFY {CHANNEL}")
                async for _ in conn.notifies(timeout=probe_seconds, stop_after=1):
                    state.hears = True
                if not state.hears:
                    logger.error(
                        "Change notifications don't arrive on this connection (a pooling proxy in front of "
                        "PostgreSQL?): updates fall back to a timer. Set POSTGRES_LISTEN_HOST to the server itself",
                    )
                on_change()
                async for _ in conn.notifies():
                    state.hears = True
                    on_change()
                    if trailing is not None:
                        trailing.cancel()
                    trailing = loop.call_later(trailing_seconds, on_change)
        except asyncio.CancelledError:
            if trailing is not None:
                trailing.cancel()
            raise
        except Exception as e:
            logger.warning("Lost the connection that listens for changes; reconnecting", error_type=type(e).__name__)
        finally:
            state.hears = False
        await asyncio.sleep(retry_seconds)
