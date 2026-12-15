"""POSTGRES_AUTH=rds-iam (common.db_auth, common.db): passwordless connection strings and a fresh-enough RDS IAM token
for every new connection. AWS and PostgreSQL are mocked."""

import asyncio
import subprocess
import sys
from unittest.mock import AsyncMock, MagicMock

import botocore.session
import psycopg
import pytest
from common import db, db_auth
from common.auth.scoped import scoped_connection_str
from common.settings import SettingsError, cached_settings
from psycopg.conninfo import conninfo_to_dict

PARAMS = "sslmode=verify-full&sslrootcert=/etc/nemesis/rds-ca/bundle.pem"
HOST = "nemesis.abc123.eu-west-1.rds.amazonaws.com"


@pytest.fixture(autouse=True)
def _clean():
    cached_settings.cache_clear()
    db.get_postgres_connection_str.cache_clear()
    db_auth.clear_token_cache()
    yield
    cached_settings.cache_clear()
    db.get_postgres_connection_str.cache_clear()
    db_auth.clear_token_cache()


@pytest.fixture
def rds(monkeypatch):
    monkeypatch.setenv("POSTGRES_AUTH", "rds-iam")
    monkeypatch.setenv("POSTGRES_HOST", HOST)
    monkeypatch.setenv("POSTGRES_PORT", "5432")
    monkeypatch.setenv("POSTGRES_DB", "enrichment")
    monkeypatch.setenv("POSTGRES_USER", "nemesis")
    monkeypatch.setenv("POSTGRES_PARAMETERS", PARAMS)
    monkeypatch.delenv("POSTGRES_PASSWORD", raising=False)


@pytest.fixture
def tokens(monkeypatch):
    """Tokens made: (host, port, user) per call; each token is unique."""
    made: list[tuple[str, int, str]] = []

    def make(host, port, user):
        made.append((host, port, user))
        return f"token-{len(made)}-for-{user}&X-Amz-Signature=ab%2F"

    monkeypatch.setattr(db_auth, "new_rds_auth_token", make)
    return made


@pytest.fixture
def clock(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(db_auth.time, "monotonic", lambda: now[0])
    return now


# --- settings and URLs ---


def test_password_is_the_default(monkeypatch):
    monkeypatch.delenv("POSTGRES_AUTH", raising=False)
    assert not db_auth.rds_iam_enabled()
    assert db_auth.password_kwargs("postgresql://nemesis:pw@postgres/enrichment") == {}
    assert db_auth.async_password("postgresql://nemesis:pw@postgres/enrichment") is None


def test_the_dapr_state_table_is_in_daprs_schema(monkeypatch):
    assert db_auth.dapr_state_table() == "dapr.dapr_state"


def test_on_rds_the_dapr_state_table_is_the_same(rds):
    assert db_auth.dapr_state_table() == "dapr.dapr_state"


def test_an_unknown_mode_is_refused(monkeypatch):
    monkeypatch.setenv("POSTGRES_AUTH", "kerberos")
    with pytest.raises(SettingsError, match="POSTGRES_AUTH"):
        db_auth.rds_iam_enabled()


def test_the_owner_url_names_no_password_and_reads_no_dapr_secret(rds, monkeypatch):
    monkeypatch.setattr(db, "DaprClient", MagicMock(side_effect=AssertionError("no Dapr secret in rds-iam mode")))
    url = db.get_postgres_connection_str()
    assert url == f"postgresql://nemesis@{HOST}:5432/enrichment?{PARAMS}"
    parsed = conninfo_to_dict(url)
    assert "password" not in parsed and parsed["sslmode"] == "verify-full"


def test_missing_coordinates_are_named(rds, monkeypatch):
    monkeypatch.delenv("POSTGRES_HOST")
    with pytest.raises(SettingsError, match="POSTGRES_HOST"):
        db_auth.rds_iam_url()
    monkeypatch.setenv("POSTGRES_HOST", HOST)
    monkeypatch.delenv("POSTGRES_USER")
    with pytest.raises(SettingsError, match="POSTGRES_USER"):
        db_auth.rds_iam_url()
    assert db_auth.rds_iam_url(user="nemesis_alerting").startswith(f"postgresql://nemesis_alerting@{HOST}:5432/")


def test_without_parameters_the_url_has_no_query(rds, monkeypatch):
    monkeypatch.setenv("POSTGRES_PARAMETERS", "")
    assert db_auth.rds_iam_url() == f"postgresql://nemesis@{HOST}:5432/enrichment"


def test_a_token_in_the_url_is_percent_encoded(rds):
    url = db_auth.rds_iam_url(password="host:5432/?Action=connect&DBUser=nemesis&X-Amz-Signature=a%2Fb")
    assert conninfo_to_dict(url)["password"] == "host:5432/?Action=connect&DBUser=nemesis&X-Amz-Signature=a%2Fb"


# --- scoped (nemesis_api) connection strings ---


def test_scoped_connection_str_with_a_password():
    url = scoped_connection_str("postgresql://nemesis:own%40pw@pgbouncer:5432/enrichment?sslmode=disable", "api pw")
    parsed = conninfo_to_dict(url)
    assert (parsed["user"], parsed["password"], parsed["host"]) == ("nemesis_api", "api pw", "pgbouncer")


def test_scoped_connection_str_in_rds_iam_mode_swaps_only_the_user(rds):
    url = scoped_connection_str(db.get_postgres_connection_str(), None)
    assert url == f"postgresql://nemesis_api@{HOST}:5432/enrichment?{PARAMS}"


def test_scoped_connection_str_needs_a_user():
    with pytest.raises(ValueError, match="connection string"):
        scoped_connection_str("postgres-host:5432", None)


# --- tokens ---


def test_a_token_is_reused_for_ten_minutes_per_server_and_user(rds, tokens, clock):
    first = db_auth.rds_auth_token(HOST, 5432, "nemesis")
    assert db_auth.rds_auth_token(HOST, 5432, "nemesis") == first
    other = db_auth.rds_auth_token(HOST, 5432, "nemesis_api")
    assert other != first and tokens == [(HOST, 5432, "nemesis"), (HOST, 5432, "nemesis_api")]
    clock[0] += db_auth.TOKEN_REUSE_SECONDS - 1
    assert db_auth.rds_auth_token(HOST, 5432, "nemesis") == first
    clock[0] += 2
    assert db_auth.rds_auth_token(HOST, 5432, "nemesis") != first
    assert len(tokens) == 3


def test_a_failed_token_is_not_cached(rds, monkeypatch):
    calls = []

    def make(host, port, user):
        calls.append(user)
        if len(calls) == 1:
            raise RuntimeError("STS unreachable")
        return "token"

    monkeypatch.setattr(db_auth, "new_rds_auth_token", make)
    with pytest.raises(RuntimeError):
        db_auth.rds_auth_token(HOST, 5432, "nemesis")
    assert db_auth.rds_auth_token(HOST, 5432, "nemesis") == "token"


def test_the_token_is_for_the_user_and_server_the_connection_string_names(rds, tokens):
    db_auth.token_for("postgresql://phoenix_user@phoenix-db.example:6543/phoenix?sslmode=require")
    db_auth.token_for(f"host={HOST} user=nemesis_api dbname=enrichment")
    assert tokens == [("phoenix-db.example", 6543, "phoenix_user"), (HOST, 5432, "nemesis_api")]


@pytest.mark.parametrize("conninfo", ["postgresql:///enrichment", f"postgresql://{HOST}/x", "host=a,b user=u"])
def test_a_connection_string_without_one_host_and_user_is_refused(rds, conninfo):
    with pytest.raises(ValueError, match="one host and the user"):
        db_auth.token_for(conninfo)


def test_new_rds_auth_token_is_signed_locally_with_the_web_identity(rds, monkeypatch):
    """botocore's generate_db_auth_token, with the session's credentials (static here: no STS call) and region."""
    session = botocore.session.Session()
    session.set_credentials("ASIAEXAMPLEKEY", "secret", "session-token")
    monkeypatch.setattr("common.aws_auth.aws_session", lambda purpose: session)
    monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/token")
    monkeypatch.setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/web-api")
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    token = db_auth.new_rds_auth_token(HOST, 5432, "nemesis_api")
    assert token.startswith(f"{HOST}:5432/?Action=connect&DBUser=nemesis_api&")
    assert "X-Amz-Expires=900" in token and "eu-west-1%2Frds-db%2Faws4_request" in token
    assert "X-Amz-Security-Token=session-token" in token


def test_without_a_web_identity_no_token_is_made(rds, monkeypatch):
    from common.aws_auth import AwsAuthError

    monkeypatch.delenv("AWS_WEB_IDENTITY_TOKEN_FILE", raising=False)
    monkeypatch.setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/web-api")
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    with pytest.raises(AwsAuthError, match=r"POSTGRES_AUTH=rds-iam needs .* AWS_WEB_IDENTITY_TOKEN_FILE is not set"):
        db_auth.new_rds_auth_token(HOST, 5432, "nemesis")


# --- the connect helpers ---


def test_psycopg_connect_adds_a_token_per_connection(rds, tokens, monkeypatch, clock):
    connect = MagicMock()
    monkeypatch.setattr(psycopg, "connect", connect)
    url = db.get_postgres_connection_str()
    db.connect(url, autocommit=True)
    connect.assert_called_once_with(url, autocommit=True, password="token-1-for-nemesis&X-Amz-Signature=ab%2F")


def test_psycopg_connect_in_password_mode_passes_nothing_extra(monkeypatch):
    monkeypatch.delenv("POSTGRES_AUTH", raising=False)
    connect = MagicMock()
    monkeypatch.setattr(psycopg, "connect", connect)
    db.connect("postgresql://nemesis:pw@postgres/enrichment")
    connect.assert_called_once_with("postgresql://nemesis:pw@postgres/enrichment")


@pytest.mark.asyncio
async def test_async_psycopg_connect_adds_a_token(rds, tokens, monkeypatch):
    connect = AsyncMock()
    monkeypatch.setattr(psycopg.AsyncConnection, "connect", connect)
    url = scoped_connection_str(db.get_postgres_connection_str(), None)
    await db.aconnect(url, autocommit=True)
    connect.assert_awaited_once_with(url, autocommit=True, password="token-1-for-nemesis_api&X-Amz-Signature=ab%2F")


def test_pool_kwargs_give_every_new_connection_a_current_token(rds, tokens, clock):
    kwargs = db.pool_kwargs(db.get_postgres_connection_str(), application_name="web-api")
    assert kwargs()["password"].startswith("token-1-") and kwargs()["application_name"] == "web-api"
    clock[0] += db_auth.TOKEN_REUSE_SECONDS + 1
    assert kwargs()["password"].startswith("token-2-")


def test_pool_kwargs_in_password_mode_are_empty(monkeypatch):
    monkeypatch.delenv("POSTGRES_AUTH", raising=False)
    assert db.pool_kwargs("postgresql://nemesis:pw@postgres/enrichment")() == {}


def test_psycopg_pool_calls_the_kwargs_for_each_connection(rds, tokens, monkeypatch):
    """psycopg_pool (pinned) resolves a callable `kwargs` at every new connection."""
    from psycopg_pool import ConnectionPool

    seen = []

    def connect(conninfo, **kwargs):
        seen.append(kwargs.get("password"))
        conn = MagicMock()
        conn.info.transaction_status = 0  # IDLE
        conn.pgconn.transaction_status = 0
        conn.closed = False
        return conn

    monkeypatch.setattr("psycopg.Connection.connect", staticmethod(connect))
    url = db.get_postgres_connection_str()
    pool = ConnectionPool(url, kwargs=db.pool_kwargs(url), min_size=2, max_size=2, open=False)
    pool.open(wait=True, timeout=5)
    pool.close()
    assert len(seen) == 2 and all(p and p.startswith("token-") for p in seen)


@pytest.mark.asyncio
async def test_asyncpg_pool_gets_a_callable_password(rds, tokens, monkeypatch, clock):
    create = AsyncMock()
    monkeypatch.setattr(db.asyncpg, "create_pool", create)
    url = db.get_postgres_connection_str()
    await db.create_pool(url, min_size=1, max_size=3)
    (dsn,), kwargs = create.await_args
    assert dsn == url and kwargs["min_size"] == 1
    password = kwargs["password"]
    assert (await password()).startswith("token-1-") and (await password()).startswith("token-1-")
    clock[0] += db_auth.TOKEN_REUSE_SECONDS + 1
    assert (await password()).startswith("token-2-")


@pytest.mark.asyncio
async def test_asyncpg_in_password_mode_keeps_the_dsn_password(monkeypatch):
    monkeypatch.delenv("POSTGRES_AUTH", raising=False)
    connect = AsyncMock()
    monkeypatch.setattr(db.asyncpg, "connect", connect)
    await db.asyncpg_connect("postgresql://nemesis:pw@postgres/litellm")
    connect.assert_awaited_once_with("postgresql://nemesis:pw@postgres/litellm")


@pytest.mark.asyncio
async def test_create_connection_pool_in_rds_iam_mode_uses_tls_parameters_and_no_secret(rds, tokens, monkeypatch):
    create = AsyncMock()
    monkeypatch.setattr(db.asyncpg, "create_pool", create)
    dapr = MagicMock()
    dapr.get_secret = AsyncMock(side_effect=AssertionError("no Dapr secret in rds-iam mode"))
    await db.create_connection_pool(dapr)
    (dsn,), kwargs = create.await_args
    assert dsn == f"postgresql://nemesis@{HOST}:5432/enrichment?{PARAMS}"
    assert callable(kwargs["password"]) and kwargs["reset"] is db.skip_session_reset


@pytest.mark.asyncio
async def test_asyncpg_calls_the_password_for_every_connection(rds, tokens):
    """asyncpg (pinned) resolves a callable password when it opens each connection (a refused login here)."""
    import asyncpg

    calls = []
    password = db_auth.async_password("postgresql://nemesis@127.0.0.1:1/enrichment")
    assert password is not None

    async def counting():
        calls.append(1)
        return await password()

    for _ in range(2):
        with pytest.raises((OSError, asyncpg.PostgresError, asyncio.TimeoutError)):
            await asyncpg.connect("postgresql://nemesis@127.0.0.1:1/enrichment", password=counting, timeout=2)
    assert len(calls) == 2


def test_the_error_text_never_carries_values():
    from botocore.exceptions import ClientError
    from common.aws_auth import AwsAuthError

    assert db_auth.safe_error_text(RuntimeError("password=hunter2")) == "RuntimeError"
    assert db_auth.safe_error_text(OSError("/secret/path")) == "OSError"
    assert "AWS_ROLE_ARN" in db_auth.safe_error_text(AwsAuthError("AWS_ROLE_ARN is not set"))
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "user arn:..."}}, "AssumeRoleWithWebIdentity")
    assert db_auth.safe_error_text(error) == "ClientError (AccessDenied)"


def test_common_db_imports_without_psycopg():
    """Images of services that only use asyncpg carry no libpq: importing common.db must not load psycopg."""
    code = "import sys; sys.modules['psycopg'] = None; import common.db"
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr
