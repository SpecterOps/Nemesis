"""python -m common.db_bootstrap: the schema on Amazon RDS, as its master user (AWS and PostgreSQL mocked).

The last test runs the real thing twice against a throwaway PostgreSQL when NEMESIS_TEST_POSTGRES_BOOTSTRAP_DSN is
set: postgresql://master:pw@host:port/postgres of a non-superuser that stands in for RDS's master user, e.g.

    docker run -d --name pg-bootstrap -e POSTGRES_PASSWORD=x -p 127.0.0.1:55439:5432 postgres:18
    docker exec pg-bootstrap psql -U postgres -c "CREATE ROLE rds_iam" \\
      -c "CREATE ROLE master LOGIN PASSWORD 'pw' CREATEROLE CREATEDB" -c "GRANT rds_iam TO master WITH ADMIN OPTION"
    docker exec pg-bootstrap psql -U postgres -d template1 -c "CREATE EXTENSION pg_stat_statements"

(rds_superuser may create pg_stat_statements; a plain role can't, so the template has it already.)
"""

import os
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from common import db_bootstrap as boot
from common.settings import SettingsError, load_settings
from test_database_roles_postgres import database_role_problems

REPO = Path(__file__).resolve().parents[3]
SQL_DIR = REPO / "infra/postgres"


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("BOOTSTRAP_SQL_DIR", str(SQL_DIR))
    monkeypatch.setenv("BOOTSTRAP_USER", "nemesis_master")
    monkeypatch.setenv("POSTGRES_HOST", "nemesis.abc123.eu-west-1.rds.amazonaws.com")
    monkeypatch.setenv("POSTGRES_PORT", "5432")
    monkeypatch.setenv("POSTGRES_DB", "enrichment")
    monkeypatch.setenv("POSTGRES_PARAMETERS", "sslmode=verify-full&sslrootcert=/etc/nemesis/rds-ca/bundle.pem")
    monkeypatch.delenv("BOOTSTRAP_LLM_DATABASES", raising=False)


def settings() -> boot.BootstrapSettings:
    return load_settings(boot.BootstrapSettings)


# --- the SQL ---


@pytest.mark.skipif(not SQL_DIR.is_dir(), reason="not in a Nemesis checkout")
def test_the_schema_and_seed_are_run_as_they_are():
    schema, seed = boot.read_schema(SQL_DIR)
    assert schema == (SQL_DIR / "01-schema.sql").read_text() and "CREATE TABLE IF NOT EXISTS files_enriched" in schema
    assert seed == (SQL_DIR / "02-seed.sql").read_text()


@pytest.mark.skipif(not SQL_DIR.is_dir(), reason="not in a Nemesis checkout")
def test_the_llm_databases_have_their_scripts():
    for db, owner in boot.LLM_DATABASES.items():
        script = boot.read_llm_database_sql(SQL_DIR, db)
        assert script.startswith("--") and f"SET ROLE {owner};" in script and script.rstrip().endswith("RESET ROLE;")
        assert "TO nemesis_agents;" in script


@pytest.mark.skipif(not SQL_DIR.is_dir(), reason="not in a Nemesis checkout")
def test_the_helm_copies_are_the_same_files():
    helm = REPO / "k8s/helm/nemesis/files"
    names = sorted(f.name for f in SQL_DIR.iterdir() if f.is_file())
    assert {"01-schema.sql", "02-seed.sql", "03-bundled.sh", "04-api-password.sh"} <= set(names)
    for name in names:
        assert (helm / name).read_bytes() == (SQL_DIR / name).read_bytes(), name
    configmap = (REPO / "k8s/helm/nemesis/templates/configmap-postgres-init.yaml").read_text()
    # 05-keda-role.sh is the chart's own (KEDA's login for archive-worker's scaler; Compose has no KEDA)
    assert sorted(re.findall(r'\.Files\.Get "files/([^"]+)"', configmap)) == sorted([*names, "05-keda-role.sh"])


def test_a_create_database_is_refused(tmp_path):
    (tmp_path / "01-schema.sql").write_text("CREATE TABLE t (id int); CREATE DATABASE other;\n")
    (tmp_path / "02-seed.sql").write_text("")
    with pytest.raises(boot.BootstrapError, match="CREATE DATABASE"):
        boot.read_schema(tmp_path)


def test_a_missing_llm_database_script_is_named(tmp_path):
    with pytest.raises(boot.BootstrapError, match=r"BOOTSTRAP_SQL_DIR has no litellm-database\.sql\.in"):
        boot.read_llm_database_sql(tmp_path, "litellm")


def test_missing_sql_files_are_named(tmp_path):
    with pytest.raises(boot.BootstrapError, match=r"BOOTSTRAP_SQL_DIR has no 01-schema\.sql"):
        boot.read_schema(tmp_path)


# --- settings and the master login ---


def test_settings(env, monkeypatch):
    s = settings()
    assert (s.bootstrap_user, s.bootstrap_llm_databases, s.postgres_port) == ("nemesis_master", False, 5432)
    monkeypatch.setenv("POSTGRES_PORT", "0")
    with pytest.raises(SettingsError, match="POSTGRES_PORT"):
        settings()


def test_iam_login_makes_a_token_per_connection(env, monkeypatch):
    made = []
    monkeypatch.setattr(boot, "new_rds_auth_token", lambda h, p, u: made.append((h, p, u)) or f"tok{len(made)}")
    user, password = boot.master_login(settings())
    assert user == "nemesis_master" and (password(), password()) == ("tok1", "tok2")
    assert made[0] == ("nemesis.abc123.eu-west-1.rds.amazonaws.com", 5432, "nemesis_master")


def test_iam_login_needs_the_user(env, monkeypatch):
    monkeypatch.delenv("BOOTSTRAP_USER")
    with pytest.raises(boot.BootstrapError, match="BOOTSTRAP_USER"):
        boot.master_login(settings())


def test_another_database_name_is_refused(env, monkeypatch):
    monkeypatch.setenv("POSTGRES_DB", "nemesis")
    with pytest.raises(boot.BootstrapError, match="POSTGRES_DB must be enrichment"):
        boot.bootstrap(settings(), MagicMock(), "master")


def test_main_exits_non_zero_on_a_failure_without_logging_values(env, monkeypatch, capsys):
    monkeypatch.setattr(boot, "master_login", lambda s: ("master", lambda: "secret-token"))

    def refuse(*a, **k):
        raise RuntimeError("password=secret-token")

    monkeypatch.setattr(boot, "bootstrap", refuse)
    assert boot.main() == 1
    out = capsys.readouterr()
    assert "secret-token" not in out.out + out.err


# --- the steps (a fake connection) ---


class FakeConn:
    """Records statements; answers the step table from `done`."""

    def __init__(self, done=()):
        self.done = set(done)
        self.statements: list[str] = []

    def execute(self, query, params=()):
        text = query.decode() if isinstance(query, bytes) else str(query)
        self.statements.append(text)
        result = MagicMock()
        result.fetchone.return_value = (1,) if "FROM" in text and params and params[0] in self.done else None
        if "INSERT INTO" in text and "steps" in text:
            self.done.add(params[0])
        return result

    def transaction(self):
        return MagicMock(__enter__=lambda s: None, __exit__=lambda s, *a: None)

    def commit(self):
        pass


def test_a_recorded_step_is_skipped():
    conn = FakeConn(done={"01-schema"})
    assert boot.run_as_owner_once(conn, "01-schema", "CREATE TABLE x (id int);") is False
    assert not any("CREATE TABLE x" in s for s in conn.statements)


def test_a_step_runs_as_the_owner_and_is_recorded_with_it():
    conn = FakeConn()
    assert boot.run_as_owner_once(conn, "01-schema", "CREATE TABLE x (id int);") is True
    joined = "\n".join(conn.statements)
    assert joined.index("SET LOCAL ROLE") < joined.index("CREATE TABLE x") < joined.index("INSERT INTO")
    assert "Identifier('nemesis')" in joined and "01-schema" in conn.done


def test_the_roles_log_in_with_iam_and_the_owner_not_at_all():
    conn = FakeConn()
    conn.execute = _answering(conn, rds_iam=True)
    boot.ensure_roles(conn, "master")
    joined = "\n".join(conn.statements)
    for role in boot.RUNTIME_ROLES:
        assert f"SQL('CREATE ROLE '), Identifier('{role}'), SQL(' '), SQL('LOGIN')" in joined
    assert "SQL('CREATE ROLE '), Identifier('nemesis'), SQL(' '), SQL('NOLOGIN')" in joined
    assert "SQL('REVOKE rds_iam FROM '), Identifier('nemesis')" in joined
    assert "nemesis_exporter" not in joined and "nemesis_pgbouncer" not in joined  # the bundled server's only
    grants = [s for s in conn.statements if s.startswith("Composed([SQL('GRANT '), Identifier('nemesis")]
    assert any("Identifier('nemesis_dapr'), SQL(' TO '), Identifier('nemesis')" in g for g in grants)
    assert any("Identifier('nemesis_hasura'), SQL(' TO '), Identifier('nemesis')" in g for g in grants)
    assert any("Identifier('nemesis_litellm'), SQL(' TO '), Identifier('master')" in g for g in grants)


def test_without_rds_iam_nothing_is_granted_it():
    conn = FakeConn()
    conn.execute = _answering(conn, rds_iam=False)
    boot.ensure_roles(conn, "nemesis")
    assert not any("rds_iam TO" in s or "rds_iam FROM" in s for s in conn.statements)
    assert not any("Identifier('master')" in s for s in conn.statements)


def test_each_llm_database_is_its_products_and_open_to_the_agents_only():
    conn = FakeConn()
    boot.ensure_databases(conn, {"enrichment": "nemesis", **boot.LLM_DATABASES})
    joined = "\n".join(conn.statements)
    assert "Identifier('litellm'), SQL(' OWNER '), Identifier('nemesis_litellm')" in joined
    assert "Identifier('phoenix'), SQL(' OWNER '), Identifier('nemesis_phoenix')" in joined
    revoked = [s for s in conn.statements if "REVOKE ALL ON DATABASE" in s]
    assert len(revoked) == 2 and not any("enrichment" in s for s in revoked)  # 01-schema.sql closes enrichment


def _answering(conn, *, rds_iam):
    """conn.execute, answering whether rds_iam exists (and that no other role does)."""
    record = FakeConn.execute.__get__(conn)

    def execute(query, params=()):
        result = record(query, params)
        text = query.decode() if isinstance(query, bytes) else str(query)
        if "rolname = 'rds_iam'" in text:
            result.fetchone.return_value = (1,) if rds_iam else None
        return result

    return execute


# --- against a real PostgreSQL ---

BOOTSTRAP_DSN = os.getenv("NEMESIS_TEST_POSTGRES_BOOTSTRAP_DSN")


@pytest.mark.skipif(not BOOTSTRAP_DSN, reason="NEMESIS_TEST_POSTGRES_BOOTSTRAP_DSN not set")
def test_the_bootstrap_converges_on_a_real_server(env, monkeypatch):
    import psycopg
    from psycopg.conninfo import conninfo_to_dict

    assert BOOTSTRAP_DSN is not None
    dsn = conninfo_to_dict(BOOTSTRAP_DSN)
    monkeypatch.setenv("POSTGRES_HOST", str(dsn["host"]))
    monkeypatch.setenv("POSTGRES_PORT", str(dsn.get("port") or 5432))
    monkeypatch.setenv("POSTGRES_PARAMETERS", "sslmode=disable")
    monkeypatch.setenv("BOOTSTRAP_LLM_DATABASES", "true")
    s = settings()
    connect = boot.connector(s, str(dsn["user"]), lambda: str(dsn["password"]))
    assert boot.bootstrap(s, connect, str(dsn["user"])) is True
    assert boot.bootstrap(s, connect, str(dsn["user"])) is True  # a rerun changes nothing and still succeeds
    with psycopg.connect(BOOTSTRAP_DSN, dbname="enrichment") as conn:
        assert conn.execute("SELECT step FROM nemesis_bootstrap.steps ORDER BY step").fetchall() == [
            ("01-schema",),
            ("02-seed",),
        ]
        assert conn.execute(
            "SELECT to_regclass('public.dapr_state'), to_regclass('dapr.dapr_state') IS NOT NULL, "
            "pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'dapr.dapr_metadata'::regclass"
        ).fetchone() == (None, True, "nemesis_dapr")
    # Every role holds what docs/database_roles.md says, as on the bundled server (but for its own roles)
    problems = database_role_problems(
        lambda database: psycopg.connect(BOOTSTRAP_DSN, dbname=database, autocommit=True), bundled=False
    )
    assert problems == []
