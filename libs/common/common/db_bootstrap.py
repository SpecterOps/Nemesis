"""Create Nemesis's database on Amazon RDS: roles, databases, extensions, schema and seed.

    python -m common.db_bootstrap

The bundled PostgreSQL image runs infra/postgres/01-schema.sql and 02-seed.sql as a superuser when its volume is first
created. RDS has no such hook and its master user is only `rds_superuser`, so this does the same as that master user,
leaving every object owned by `nemesis` (a plain role, not a superuser):

- login roles nemesis (the owner), nemesis_api, nemesis_alerting and nemesis_dapr, each granted rds_iam (they log in
  with IAM tokens only; none has a password);
- database POSTGRES_DB (enrichment), and phoenix and litellm when BOOTSTRAP_LLM_DATABASES=true, owned by nemesis;
- extensions pg_trgm and pg_stat_statements (created by the master user: the owner may not create the latter);
- schema `dapr`, owned by nemesis_dapr and its only schema (search_path), with the Dapr state tables. nemesis may
  read and delete the state rows there (housekeeping's project expunge), nothing else; the unused copies 01-schema.sql
  makes in `public` are dropped, so a query that names the wrong table fails instead of finding nothing;
- 01-schema.sql and 02-seed.sql from BOOTSTRAP_SQL_DIR, run as nemesis. Their CREATE DATABASE statements (phoenix,
  litellm) are taken out: the step above makes those databases, and only when asked.

Runs may overlap or be interrupted: a session advisory lock (in the `postgres` database) makes them take turns, each
step checks what exists before acting, and the schema and seed each run in one transaction together with their record
in the step table (nemesis_bootstrap.steps, the master user's, in the application database). A rerun after any failure finishes the job. Exit 0 only when a final query
finds the schema in place.

The master user logs in with an IAM token, like every other role: the bootstrap makes it a member of nemesis, which
has rds_iam, and RDS then refuses that user's password.

Settings: BOOTSTRAP_SQL_DIR, BOOTSTRAP_USER (the master user), BOOTSTRAP_LLM_DATABASES, POSTGRES_HOST, POSTGRES_PORT,
POSTGRES_DB, POSTGRES_PARAMETERS and AWS_REGION. No token is logged.
"""

import re
import sys
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any

import psycopg
from common.db_auth import new_rds_auth_token, safe_error_text
from common.logger import get_logger
from common.settings import ServiceSettings, load_settings
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict
from pydantic import Field

logger = get_logger(__name__)

OWNER = "nemesis"
ROLES = ("nemesis", "nemesis_api", "nemesis_alerting", "nemesis_dapr")
DAPR_ROLE = "nemesis_dapr"
DAPR_SCHEMA = "dapr"
LLM_DATABASES = ("phoenix", "litellm")
EXTENSIONS = ("pg_trgm", "pg_stat_statements")
MAINTENANCE_DB = "postgres"
EXPECTED_DB = "enrichment"  # 01-schema.sql names it (GRANT CONNECT ON DATABASE enrichment)
LOCK_KEY = 0x4E454D45  # "NEME": the advisory lock every run takes in MAINTENANCE_DB
STEPS_SCHEMA = "nemesis_bootstrap"  # the step table's, in the application database (the master user's)
# 01-schema.sql's CREATE DATABASE statements: not allowed in a transaction, and the databases are made here
_CREATE_DATABASE = re.compile(r"^[ \t]*CREATE DATABASE[^;]*;[ \t]*$", re.IGNORECASE | re.MULTILINE)
# The state tables Dapr's PostgreSQL state store (v2, tablePrefix dapr_) uses, as 01-schema.sql makes them in the
# bundled database, in nemesis_dapr's own schema
_DAPR_TABLES = """
CREATE TABLE IF NOT EXISTS dapr_state (
    key TEXT PRIMARY KEY,
    value BYTEA NOT NULL,
    etag UUID NOT NULL DEFAULT gen_random_uuid(),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
    updated_at TIMESTAMP WITH TIME ZONE,
    expires_at TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS dapr_state_expires_at_idx ON dapr_state(expires_at);
CREATE TABLE IF NOT EXISTS dapr_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
ALTER TABLE dapr_state SET (
    autovacuum_vacuum_scale_factor = 0.02,
    autovacuum_vacuum_cost_delay = 2,
    autovacuum_vacuum_cost_limit = 2000,
    autovacuum_analyze_scale_factor = 0.05
);
"""
# Objects whose presence (owned by nemesis) says the schema is in place
_CHECK = """
SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relname IN ('files_enriched', 'projects', 'transforms', 'findings')
  AND pg_catalog.pg_get_userbyid(c.relowner) = %s
"""
_CHECK_COUNT = 4


class BootstrapSettings(ServiceSettings):
    bootstrap_sql_dir: str
    bootstrap_user: str = ""
    bootstrap_llm_databases: bool = False
    postgres_host: str
    postgres_port: Annotated[int, Field(gt=0, lt=65536)] = 5432
    postgres_db: str = EXPECTED_DB
    postgres_parameters: str = ""


class BootstrapError(RuntimeError):
    """The bootstrap can't go on (the message says why; it names no secret or value)."""

    safe_to_log = True


# --- logging in as the master user ---


def master_login(settings: BootstrapSettings) -> tuple[str, Callable[[], str]]:
    """(user, a function giving an IAM token for a new connection)."""
    user = settings.bootstrap_user.strip()
    if not user:
        raise BootstrapError("BOOTSTRAP_USER (the RDS master user) must be set")
    return user, lambda: new_rds_auth_token(settings.postgres_host, settings.postgres_port, user)


Connect = Callable[..., Any]  # (dbname, autocommit) -> a psycopg connection


def connector(settings: BootstrapSettings, user: str, password: Callable[[], str]) -> Connect:
    params: dict[str, Any] = conninfo_to_dict(
        "postgresql://" + (f"?{settings.postgres_parameters.lstrip('?')}" if settings.postgres_parameters else "")
    )

    def connect(dbname: str, *, autocommit: bool = False) -> psycopg.Connection:
        return psycopg.connect(
            host=settings.postgres_host,
            port=settings.postgres_port,
            user=user,
            password=password(),
            dbname=dbname,
            autocommit=autocommit,
            application_name="nemesis-db-bootstrap",
            **params,
        )

    return connect


# --- the steps ---


def read_schema(sql_dir: Path) -> tuple[str, str]:
    """01-schema.sql without its CREATE DATABASE statements, and 02-seed.sql."""
    schema_file, seed_file = sql_dir / "01-schema.sql", sql_dir / "02-seed.sql"
    for f in (schema_file, seed_file):
        if not f.is_file():
            raise BootstrapError(f"BOOTSTRAP_SQL_DIR has no {f.name}")
    schema = _CREATE_DATABASE.sub("", schema_file.read_text(encoding="utf-8"))
    if re.search(r"\bCREATE\s+DATABASE\b", _strip_comments(schema), re.IGNORECASE):
        raise BootstrapError("01-schema.sql has a CREATE DATABASE statement the bootstrap can't take out")
    return schema, seed_file.read_text(encoding="utf-8")


def _strip_comments(text: str) -> str:
    return re.sub(r"--[^\n]*", "", text)


def ensure_roles(conn: psycopg.Connection, master: str) -> None:
    """The login roles (no password), rds_iam for each, and the master user a member of nemesis (to create what
    nemesis owns). Idempotent."""
    rds_iam = _exists(conn, "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'rds_iam'")
    if not rds_iam:
        logger.warning("No rds_iam role: not Amazon RDS, the roles can't log in with IAM tokens")
    for role in ROLES:
        if not _exists(conn, "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (role,)):
            conn.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(role)))
            logger.info("Created role", role=role)
        else:
            conn.execute(sql.SQL("ALTER ROLE {} LOGIN").format(sql.Identifier(role)))
        if rds_iam:
            conn.execute(sql.SQL("GRANT rds_iam TO {}").format(sql.Identifier(role)))
    if master != OWNER:
        conn.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(OWNER), sql.Identifier(master)))


def ensure_databases(conn: psycopg.Connection, databases: list[str]) -> None:
    """DATABASES, owned by nemesis (an autocommit connection: CREATE DATABASE can't run in a transaction)."""
    for db in databases:
        if not _exists(conn, "SELECT 1 FROM pg_catalog.pg_database WHERE datname = %s", (db,)):
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(sql.Identifier(db), sql.Identifier(OWNER)))
            logger.info("Created database", database=db)
        else:
            conn.execute(sql.SQL("ALTER DATABASE {} OWNER TO {}").format(sql.Identifier(db), sql.Identifier(OWNER)))


def ensure_extensions(conn: psycopg.Connection) -> None:
    for ext in EXTENSIONS:
        conn.execute(sql.SQL("CREATE EXTENSION IF NOT EXISTS {}").format(sql.Identifier(ext)))
    conn.commit()


def ensure_dapr_schema(conn: psycopg.Connection, db: str) -> None:
    """nemesis_dapr's own schema with the state tables, the only one on its search_path; nemesis may read and delete
    the state rows (project expunge). Idempotent."""
    role, schema = sql.Identifier(DAPR_ROLE), sql.Identifier(DAPR_SCHEMA)
    conn.execute(sql.SQL("GRANT {} TO CURRENT_USER").format(role))
    conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {} AUTHORIZATION {}").format(schema, role))
    conn.execute(sql.SQL("ALTER SCHEMA {} OWNER TO {}").format(schema, role))
    conn.execute(sql.SQL("REVOKE ALL ON SCHEMA {} FROM PUBLIC").format(schema))
    conn.execute(sql.SQL("SET LOCAL ROLE {}").format(role))
    conn.execute(sql.SQL("SET LOCAL search_path = {}").format(schema))
    conn.execute(_DAPR_TABLES)
    owner = sql.Identifier(OWNER)
    conn.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO {}").format(schema, owner))
    conn.execute(sql.SQL("GRANT SELECT, DELETE ON {} TO {}").format(sql.Identifier(DAPR_SCHEMA, "dapr_state"), owner))
    conn.execute("RESET ROLE")
    conn.execute(sql.SQL("ALTER ROLE {} IN DATABASE {} SET search_path = {}").format(role, sql.Identifier(db), schema))
    conn.execute(sql.SQL("REVOKE {} FROM CURRENT_USER").format(role))
    conn.commit()


def drop_public_dapr_tables(conn: psycopg.Connection) -> None:
    """01-schema.sql makes the state tables in `public` for the bundled database. Here Dapr uses the ones in its own
    schema, so the empty copies go: an unqualified query then fails rather than passing over the real rows."""
    with conn.transaction():
        conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(OWNER)))
        conn.execute("DROP TABLE IF EXISTS public.dapr_state, public.dapr_metadata")
        conn.execute("RESET ROLE")
    conn.commit()


def run_as_owner_once(conn: psycopg.Connection, step: str, script: str) -> bool:
    """SCRIPT as nemesis, in one transaction together with its record in the step table; skipped when recorded.
    True when it ran."""
    if step_done(conn, step):
        logger.info("Already done", step=step)
        return False
    with conn.transaction():
        conn.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(OWNER)))
        if script.strip():
            conn.execute(script.encode())  # several statements: without parameters psycopg sends one simple query
        conn.execute("RESET ROLE")
        record_step(conn, step)
    conn.commit()
    logger.info("Done", step=step)
    return True


def ensure_step_table(conn: psycopg.Connection) -> None:
    """The completed steps, in the database they were run in: schema nemesis_bootstrap, the master user's, readable
    by no other role."""
    conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(STEPS_SCHEMA)))
    conn.execute(sql.SQL("REVOKE ALL ON SCHEMA {} FROM PUBLIC").format(sql.Identifier(STEPS_SCHEMA)))
    conn.execute(
        sql.SQL(
            "CREATE TABLE IF NOT EXISTS {}.steps (step text PRIMARY KEY, done_at timestamptz NOT NULL DEFAULT now())"
        ).format(sql.Identifier(STEPS_SCHEMA))
    )
    conn.commit()


def step_done(conn: psycopg.Connection, step: str) -> bool:
    found = _exists(
        conn, sql.SQL("SELECT 1 FROM {}.steps WHERE step = %s").format(sql.Identifier(STEPS_SCHEMA)), (step,)
    )
    conn.commit()
    return found


def record_step(conn: psycopg.Connection, step: str) -> None:
    conn.execute(
        sql.SQL("INSERT INTO {}.steps (step) VALUES (%s) ON CONFLICT DO NOTHING").format(sql.Identifier(STEPS_SCHEMA)),
        (step,),
    )


def _exists(conn: psycopg.Connection, query: Any, params: tuple = ()) -> bool:
    return conn.execute(query, params).fetchone() is not None


def verify(conn: psycopg.Connection) -> bool:
    row = conn.execute(_CHECK, (OWNER,)).fetchone()
    conn.rollback()
    return row is not None and row[0] == _CHECK_COUNT


@contextmanager
def advisory_lock(conn: psycopg.Connection) -> Generator[None]:
    """Every run takes turns (a session lock: released when the connection closes, also on a crash)."""
    conn.execute("SELECT pg_advisory_lock(%s)", (LOCK_KEY,))
    conn.commit()
    try:
        yield
    finally:
        conn.execute("SELECT pg_advisory_unlock(%s)", (LOCK_KEY,))
        conn.commit()


def bootstrap(settings: BootstrapSettings, connect: Connect, master: str) -> bool:
    """Every step (each one skipped when done); True when the final check finds the schema."""
    if settings.postgres_db != EXPECTED_DB:
        raise BootstrapError(f"POSTGRES_DB must be {EXPECTED_DB} (01-schema.sql grants on that database by name)")
    schema, seed = read_schema(Path(settings.bootstrap_sql_dir))
    databases = [settings.postgres_db, *(LLM_DATABASES if settings.bootstrap_llm_databases else ())]

    with connect(MAINTENANCE_DB, autocommit=False) as maintenance:
        with advisory_lock(maintenance):
            with connect(MAINTENANCE_DB, autocommit=True) as admin:
                ensure_roles(admin, master)
                ensure_databases(admin, databases)
            for db in databases[1:]:
                with connect(db) as conn:
                    ensure_extensions(conn)
            with connect(settings.postgres_db) as conn:
                ensure_extensions(conn)
                ensure_dapr_schema(conn, settings.postgres_db)
                ensure_step_table(conn)
                run_as_owner_once(conn, "01-schema", schema)
                run_as_owner_once(conn, "02-seed", seed)
                drop_public_dapr_tables(conn)
                ok = verify(conn)
    if ok:
        logger.info("The database is ready", database=settings.postgres_db)
    else:
        logger.error("The schema is not in place after the bootstrap", database=settings.postgres_db)
    return ok


def main() -> int:
    try:
        settings = load_settings(BootstrapSettings)
        master, password = master_login(settings)
        return 0 if bootstrap(settings, connector(settings, master, password), master) else 1
    except Exception as e:
        # The message only of our own errors (they name settings, never values), the SQLSTATE of a database error
        logger.error("Database bootstrap failed", error=safe_error_text(e))  # noqa: TRY400 (no traceback: logged above)
    return 1


if __name__ == "__main__":
    sys.exit(main())
