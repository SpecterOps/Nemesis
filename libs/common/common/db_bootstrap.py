"""Create Nemesis's database on Amazon RDS: roles, databases, extensions, schema and seed.

    python -m common.db_bootstrap

The bundled PostgreSQL image runs infra/postgres/01-schema.sql and 02-seed.sql as a superuser when its volume is first
created (03-bundled.sh then makes what only the bundled server has). RDS has no such hook and its master user is only
`rds_superuser`, so this does the same as that master user, leaving every object owned by `nemesis` (a plain role, not
a superuser) and the roles with the same grants as the bundled server (docs/database_roles.md):

- the login roles of the services (RUNTIME_ROLES), each granted rds_iam (they log in with IAM tokens only; none has a
  password). nemesis owns the objects and logs in nowhere: it can't log in, and the master user acts as it. It is a
  member of nemesis_dapr and nemesis_hasura, whose schemas 01-schema.sql makes;
- database POSTGRES_DB (enrichment), owned by nemesis, and when BOOTSTRAP_LLM_DATABASES=true phoenix and litellm, each
  owned by its product's role: only that role and nemesis_agents may connect, and in each <db>-database.sql.in from
  BOOTSTRAP_SQL_DIR makes the one function nemesis_agents may call there;
- extensions pg_trgm and pg_stat_statements (created by the master user: the owner may not create the latter);
- 01-schema.sql and 02-seed.sql from BOOTSTRAP_SQL_DIR, run as nemesis. 01-schema.sql makes no database (on the bundled
  server 03-bundled.sh does).

Runs may overlap or be interrupted: a session advisory lock (in the `postgres` database) makes them take turns, each
step checks what exists before acting, and the schema and seed each run in one transaction together with their record
in the step table (nemesis_bootstrap.steps, the master user's, in the application database). A rerun after any failure
finishes the job. Exit 0 only when a final query finds the schema in place.

The master user logs in with an IAM token, like every other role: the bootstrap makes it a member of nemesis and of the
LLM databases' owners, and grants it rds_iam, so RDS then refuses that user's password.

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
# The services' login roles (docs/database_roles.md). postgres-exporter's and PgBouncer's exist only with the bundled
# server (infra/postgres/03-bundled.sh)
RUNTIME_ROLES = (
    "nemesis_web",
    "nemesis_api",
    "nemesis_enrichment",
    "nemesis_conversion",
    "nemesis_decompiler",
    "nemesis_housekeeping",
    "nemesis_agents",
    "nemesis_alerting",
    "nemesis_hasura",
    "nemesis_litellm",
    "nemesis_phoenix",
    "nemesis_dapr",
)
# Roles owning a schema 01-schema.sql makes (dapr, hdb_catalog): nemesis is a member, to make it theirs
SCHEMA_OWNERS = ("nemesis_dapr", "nemesis_hasura")
# The LLM databases and their owners; nemesis_agents may connect and call one function in each
LLM_DATABASES = {"phoenix": "nemesis_phoenix", "litellm": "nemesis_litellm"}
LLM_CLIENT = "nemesis_agents"
EXTENSIONS = ("pg_trgm", "pg_stat_statements")
MAINTENANCE_DB = "postgres"
EXPECTED_DB = "enrichment"  # 01-schema.sql names it (GRANT CONNECT ON DATABASE enrichment)
LOCK_KEY = 0x4E454D45  # "NEME": the advisory lock every run takes in MAINTENANCE_DB
STEPS_SCHEMA = "nemesis_bootstrap"  # the step table's, in the application database (the master user's)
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
    """01-schema.sql and 02-seed.sql."""
    schema_file, seed_file = sql_dir / "01-schema.sql", sql_dir / "02-seed.sql"
    for f in (schema_file, seed_file):
        if not f.is_file():
            raise BootstrapError(f"BOOTSTRAP_SQL_DIR has no {f.name}")
    schema = schema_file.read_text(encoding="utf-8")
    if re.search(r"\bCREATE\s+DATABASE\b", _strip_comments(schema), re.IGNORECASE):
        raise BootstrapError("01-schema.sql makes a database: CREATE DATABASE can't run in its transaction")
    return schema, seed_file.read_text(encoding="utf-8")


def _strip_comments(text: str) -> str:
    return re.sub(r"--[^\n]*", "", text)


def ensure_roles(conn: psycopg.Connection, master: str) -> None:
    """The login roles (no password) with rds_iam; nemesis, which can't log in, a member of the schema owners; the
    master user a member of nemesis (to create what nemesis owns) and of the LLM databases' owners. Idempotent."""
    rds_iam = _exists(conn, "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'rds_iam'")
    if not rds_iam:
        logger.warning("No rds_iam role: not Amazon RDS, the roles can't log in with IAM tokens")
    for role in (OWNER, *RUNTIME_ROLES):
        login = sql.SQL("NOLOGIN" if role == OWNER else "LOGIN")
        if not _exists(conn, "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = %s", (role,)):
            conn.execute(sql.SQL("CREATE ROLE {} {}").format(sql.Identifier(role), login))
            logger.info("Created role", role=role)
        else:
            conn.execute(sql.SQL("ALTER ROLE {} {}").format(sql.Identifier(role), login))
        if rds_iam:
            grant = "REVOKE rds_iam FROM {}" if role == OWNER else "GRANT rds_iam TO {}"
            conn.execute(sql.SQL(grant).format(sql.Identifier(role)))
    for role in SCHEMA_OWNERS:
        conn.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(role), sql.Identifier(OWNER)))
    if master != OWNER:
        for role in (OWNER, *LLM_DATABASES.values()):
            conn.execute(sql.SQL("GRANT {} TO {}").format(sql.Identifier(role), sql.Identifier(master)))


def ensure_databases(conn: psycopg.Connection, databases: dict[str, str]) -> None:
    """DATABASES ({name: owner}; an autocommit connection: CREATE DATABASE can't run in a transaction). Only the
    application database is open to the roles 01-schema.sql names; an LLM database only to its owner and
    nemesis_agents."""
    for db, owner in databases.items():
        name, role = sql.Identifier(db), sql.Identifier(owner)
        if not _exists(conn, "SELECT 1 FROM pg_catalog.pg_database WHERE datname = %s", (db,)):
            conn.execute(sql.SQL("CREATE DATABASE {} OWNER {}").format(name, role))
            logger.info("Created database", database=db)
        else:
            conn.execute(sql.SQL("ALTER DATABASE {} OWNER TO {}").format(name, role))
        if db in LLM_DATABASES:
            conn.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(name))
            conn.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(name, sql.Identifier(LLM_CLIENT)))


def ensure_extensions(conn: psycopg.Connection) -> None:
    for ext in EXTENSIONS:
        conn.execute(sql.SQL("CREATE EXTENSION IF NOT EXISTS {}").format(sql.Identifier(ext)))
    conn.commit()


def read_llm_database_sql(sql_dir: Path, db: str) -> str:
    """What is run inside LLM database DB: <db>-database.sql.in (as 03-bundled.sh runs it with the bundled server)."""
    f = sql_dir / f"{db}-database.sql.in"
    if not f.is_file():
        raise BootstrapError(f"BOOTSTRAP_SQL_DIR has no {f.name}")
    return f.read_text(encoding="utf-8")


def ensure_llm_database(conn: psycopg.Connection, script: str) -> None:
    """SCRIPT inside an LLM database (CONN), in one transaction: its public schema closed to others, and the one
    function nemesis_agents may call there. Idempotent."""
    with conn.transaction():
        conn.execute(script.encode())  # several statements: without parameters psycopg sends one simple query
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
    sql_dir = Path(settings.bootstrap_sql_dir)
    schema, seed = read_schema(sql_dir)
    databases = {settings.postgres_db: OWNER, **(LLM_DATABASES if settings.bootstrap_llm_databases else {})}
    llm_scripts = {db: read_llm_database_sql(sql_dir, db) for db in databases if db in LLM_DATABASES}

    with connect(MAINTENANCE_DB, autocommit=False) as maintenance:
        with advisory_lock(maintenance):
            with connect(MAINTENANCE_DB, autocommit=True) as admin:
                ensure_roles(admin, master)
                ensure_databases(admin, databases)
            for db, script in llm_scripts.items():
                with connect(db) as conn:
                    ensure_extensions(conn)
                    ensure_llm_database(conn, script)
            with connect(settings.postgres_db) as conn:
                ensure_extensions(conn)
                ensure_step_table(conn)
                run_as_owner_once(conn, "01-schema", schema)
                run_as_owner_once(conn, "02-seed", seed)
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
