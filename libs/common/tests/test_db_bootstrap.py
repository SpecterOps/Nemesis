"""python -m common.db_bootstrap: the schema on Amazon RDS, as its master user (AWS and PostgreSQL mocked).

The last test runs the real thing twice against a throwaway PostgreSQL when NEMESIS_TEST_POSTGRES_BOOTSTRAP_DSN is
set: postgresql://master:pw@host:port/postgres of a non-superuser that stands in for RDS's master user, e.g.

    docker run -d --name pg-bootstrap -e POSTGRES_PASSWORD=x -p 127.0.0.1:55439:5432 postgres:18
    docker exec pg-bootstrap psql -U postgres -c "CREATE ROLE rds_iam" \\
      -c "CREATE ROLE master LOGIN PASSWORD 'pw' CREATEROLE CREATEDB" -c "GRANT rds_iam TO master WITH ADMIN OPTION"
    docker exec pg-bootstrap psql -U postgres -d template1 -c "CREATE EXTENSION pg_stat_statements"

(rds_superuser may create pg_stat_statements; a plain role can't, so the template has it already.)
"""

import json
import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from common import db_bootstrap as boot
from common.settings import SettingsError, load_settings

REPO = Path(__file__).resolve().parents[3]
SQL_DIR = REPO / "infra/postgres"


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("BOOTSTRAP_SQL_DIR", str(SQL_DIR))
    monkeypatch.setenv("BOOTSTRAP_AUTH", "iam")
    monkeypatch.setenv("BOOTSTRAP_USER", "nemesis_master")
    monkeypatch.setenv("POSTGRES_HOST", "nemesis.abc123.eu-west-1.rds.amazonaws.com")
    monkeypatch.setenv("POSTGRES_PORT", "5432")
    monkeypatch.setenv("POSTGRES_DB", "enrichment")
    monkeypatch.setenv("POSTGRES_PARAMETERS", "sslmode=verify-full&sslrootcert=/etc/nemesis/rds-ca/bundle.pem")
    monkeypatch.delenv("BOOTSTRAP_LLM_DATABASES", raising=False)
    monkeypatch.delenv("BOOTSTRAP_SECRET_ARN", raising=False)


def settings() -> boot.BootstrapSettings:
    return load_settings(boot.BootstrapSettings)


# --- the SQL ---


@pytest.mark.skipif(not SQL_DIR.is_dir(), reason="not in a Nemesis checkout")
def test_the_schema_loses_only_its_create_database_statements():
    schema, seed = boot.read_schema(SQL_DIR)
    original = (SQL_DIR / "01-schema.sql").read_text()
    assert "CREATE DATABASE phoenix;" in original and "CREATE DATABASE litellm;" in original
    assert "CREATE DATABASE" not in schema
    assert len(original.splitlines()) == len(schema.splitlines())  # each statement became an empty line
    assert "CREATE TABLE IF NOT EXISTS files_enriched" in schema and seed == (SQL_DIR / "02-seed.sql").read_text()


@pytest.mark.skipif(not SQL_DIR.is_dir(), reason="not in a Nemesis checkout")
def test_the_helm_copies_are_the_same_files():
    helm = REPO / "k8s/helm/nemesis/files"
    for name in ("01-schema.sql", "02-seed.sql"):
        assert (helm / name).read_bytes() == (SQL_DIR / name).read_bytes()


def test_a_create_database_it_cannot_take_out_is_refused(tmp_path):
    (tmp_path / "01-schema.sql").write_text("CREATE TABLE t (id int); CREATE DATABASE other;\n")
    (tmp_path / "02-seed.sql").write_text("")
    with pytest.raises(boot.BootstrapError, match="CREATE DATABASE"):
        boot.read_schema(tmp_path)


def test_missing_sql_files_are_named(tmp_path):
    with pytest.raises(boot.BootstrapError, match=r"BOOTSTRAP_SQL_DIR has no 01-schema\.sql"):
        boot.read_schema(tmp_path)


# --- settings and the master login ---


def test_settings(env, monkeypatch):
    s = settings()
    assert (s.bootstrap_auth, s.bootstrap_llm_databases, s.postgres_port) == ("iam", False, 5432)
    monkeypatch.setenv("BOOTSTRAP_AUTH", "password")
    with pytest.raises(SettingsError, match="BOOTSTRAP_AUTH"):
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


def test_secretsmanager_login_reads_the_managed_secret(env, monkeypatch):
    monkeypatch.setenv("BOOTSTRAP_AUTH", "secretsmanager")
    monkeypatch.setenv("BOOTSTRAP_SECRET_ARN", "arn:aws:secretsmanager:eu-west-1:123456789012:secret:rds!db-1")
    client = MagicMock()
    client.get_secret_value.return_value = {"SecretString": json.dumps({"username": "postgres", "password": "p@ss"})}
    monkeypatch.setattr(boot, "aws_client", lambda service, purpose: client if service == "secretsmanager" else None)
    user, password = boot.master_login(settings())
    assert (user, password()) == ("postgres", "p@ss")
    client.get_secret_value.assert_called_once_with(
        SecretId="arn:aws:secretsmanager:eu-west-1:123456789012:secret:rds!db-1"
    )


@pytest.mark.parametrize("secret", ["not json", json.dumps({"username": "postgres"}), json.dumps(["x"])])
def test_a_bad_secret_is_refused_without_quoting_it(env, monkeypatch, secret):
    monkeypatch.setenv("BOOTSTRAP_AUTH", "secretsmanager")
    monkeypatch.setenv("BOOTSTRAP_SECRET_ARN", "arn:aws:secretsmanager:eu-west-1:1:secret:x")
    client = MagicMock()
    client.get_secret_value.return_value = {"SecretString": secret}
    monkeypatch.setattr(boot, "aws_client", lambda *_: client)
    with pytest.raises(boot.BootstrapError, match="no username and password") as caught:
        boot.master_login(settings())
    assert secret not in str(caught.value)


def test_secretsmanager_login_needs_the_arn(env, monkeypatch):
    monkeypatch.setenv("BOOTSTRAP_AUTH", "secretsmanager")
    with pytest.raises(boot.BootstrapError, match="BOOTSTRAP_SECRET_ARN"):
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
        owners = conn.execute(
            "SELECT DISTINCT pg_get_userbyid(c.relowner) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname IN ('public', 'auth', 'alerting', 'chromium', 'dpapi') AND c.relkind IN ('r', 'v', 'S') "
            "AND c.relname NOT LIKE 'pg_stat_statements%'"
        ).fetchall()
        assert owners == [("nemesis",)]
        assert conn.execute("SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'dapr'").fetchone() == (
            "nemesis_dapr",
        )
        assert conn.execute("SELECT step FROM nemesis_bootstrap.steps ORDER BY step").fetchall() == [
            ("01-schema",),
            ("02-seed",),
        ]
        dbs = dict(conn.execute("SELECT datname, pg_get_userbyid(datdba) FROM pg_database").fetchall())
        assert {dbs[d] for d in ("enrichment", "phoenix", "litellm")} == {"nemesis"}
