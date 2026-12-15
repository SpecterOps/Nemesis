"""How Nemesis's own services log in to PostgreSQL: POSTGRES_AUTH.

- `password` (the default): the owner's coordinates and password come from Dapr's secret store (common.db), the
  other roles' passwords from their own settings (NEMESIS_API_DB_PASSWORD, NEMESIS_ALERTING_DB_PASSWORD).
- `rds-iam` (Kubernetes on EKS with Amazon RDS): no password exists. The coordinates are plain environment variables
  (POSTGRES_HOST, POSTGRES_PORT, POSTGRES_DB, POSTGRES_USER, POSTGRES_PARAMETERS) and every new connection logs in
  with an RDS IAM authentication token for its user, signed with the pod's web identity (common.aws_auth, region
  AWS_REGION). A token is accepted for 15 minutes after it is made, and only checked when a connection opens: one
  is reused for up to TOKEN_REUSE_SECONDS, so each connection gets one with at least 5 minutes left.

Connection strings stay passwordless in `rds-iam` mode; common.db's connect helpers add the token for the user named
in the connection string. Tokens are never logged.
"""

import asyncio
import threading
import time
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, Literal
from urllib.parse import quote

from common.aws_auth import aws_client
from common.settings import ServiceSettings, SettingsError, cached_settings, load_settings
from pydantic import Field, field_validator

TOKEN_REUSE_SECONDS = 600
RDS_IAM = "rds-iam"
_PURPOSE = "POSTGRES_AUTH=rds-iam"


class PostgresAuthSettings(ServiceSettings):
    postgres_auth: Literal["password", "rds-iam"] = "password"

    @field_validator("postgres_auth", mode="before")
    @classmethod
    def _lower(cls, value: Any) -> Any:
        return value.strip().lower() if isinstance(value, str) else value


class RdsIamSettings(ServiceSettings):
    """The database's coordinates in `rds-iam` mode (plain environment variables; nothing is secret)."""

    postgres_host: str
    postgres_port: Annotated[int, Field(gt=0, lt=65536)] = 5432
    postgres_db: str
    postgres_user: str = ""  # the owner (services that log in as another role name it themselves)
    # libpq URL parameters, e.g. sslmode=verify-full&sslrootcert=/etc/nemesis/rds-ca/bundle.pem
    postgres_parameters: str = ""

    @field_validator("postgres_host", "postgres_db")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value.strip()

    @field_validator("postgres_parameters")
    @classmethod
    def _parameters(cls, value: str) -> str:
        return value.strip().lstrip("?")


def rds_iam_enabled() -> bool:
    """True when POSTGRES_AUTH=rds-iam (read once per process)."""
    return cached_settings(PostgresAuthSettings).postgres_auth == RDS_IAM


def dapr_state_table() -> str:
    """The table Dapr's state store keeps workflow state in, as the owner role must name it. In `rds-iam` mode Dapr
    logs in as nemesis_dapr and its tables are in that role's schema (the Helm chart's statestore component and
    common.db_bootstrap); otherwise they are in `public`."""
    return "dapr.dapr_state" if rds_iam_enabled() else "dapr_state"


def rds_iam_settings() -> RdsIamSettings:
    return load_settings(RdsIamSettings)


def rds_iam_url(user: str | None = None, database: str | None = None, password: str | None = None) -> str:
    """postgresql://user@host:port/db?parameters from the `rds-iam` settings, as USER / DATABASE when given. Without
    PASSWORD (the usual case) it holds no secret; with one (a token) it is percent-encoded into the URL."""
    s = rds_iam_settings()
    user = user or s.postgres_user.strip()
    if not user:
        raise SettingsError("Invalid setting(s): POSTGRES_USER: must be set with POSTGRES_AUTH=rds-iam")
    auth = quote(user, safe="")
    if password is not None:
        auth += ":" + quote(password, safe="")
    url = f"postgresql://{auth}@{_url_host(s.postgres_host)}:{s.postgres_port}/{quote(database or s.postgres_db, safe='')}"
    return f"{url}?{s.postgres_parameters}" if s.postgres_parameters else url


def _url_host(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


# --- tokens ---

_tokens: dict[tuple[str, int, str], tuple[float, str]] = {}
_tokens_lock = threading.Lock()


def _cached_token(key: tuple[str, int, str]) -> str | None:
    entry = _tokens.get(key)
    if entry is not None and time.monotonic() - entry[0] < TOKEN_REUSE_SECONDS:
        return entry[1]
    return None


def new_rds_auth_token(host: str, port: int, user: str) -> str:
    """A newly made token (not cached)."""
    return aws_client("rds", _PURPOSE).generate_db_auth_token(DBHostname=host, Port=port, DBUsername=user)


def rds_auth_token(host: str, port: int, user: str) -> str:
    """An RDS IAM authentication token for USER at HOST:PORT, reused for up to TOKEN_REUSE_SECONDS. Raises
    common.aws_auth.AwsAuthError when the pod has no web identity."""
    key = (host, int(port), user)
    with _tokens_lock:
        token = _cached_token(key)
        if token is None:
            token = new_rds_auth_token(host, int(port), user)
            _tokens[key] = (time.monotonic(), token)
        return token


def clear_token_cache() -> None:
    with _tokens_lock:
        _tokens.clear()


def _target(conninfo: str) -> tuple[str, int, str]:
    """(host, port, user) of a libpq connection string or postgresql:// URL."""
    from psycopg.conninfo import conninfo_to_dict  # parses both forms, as libpq does

    params = conninfo_to_dict(conninfo)
    host, user = str(params.get("host") or ""), str(params.get("user") or "")
    if not host or not user or "," in host:
        raise ValueError("an rds-iam connection string must name one host and the user")
    return host, int(params.get("port") or 5432), user


def token_for(conninfo: str) -> str:
    """A token for the user and server CONNINFO names."""
    return rds_auth_token(*_target(conninfo))


def password_kwargs(conninfo: str) -> dict[str, str]:
    """Connect keyword arguments that log CONNINFO's user in: in `rds-iam` mode {"password": <fresh token>}, else
    nothing (the connection string carries its password)."""
    return {"password": token_for(conninfo)} if rds_iam_enabled() else {}


def async_password(conninfo: str) -> Callable[[], Awaitable[str]] | None:
    """asyncpg's `password=` for CONNINFO: in `rds-iam` mode a coroutine function asyncpg calls for every new
    connection (a token from the cache, or one made off the event loop), else None (the DSN's own password)."""
    if not rds_iam_enabled():
        return None
    host, port, user = _target(conninfo)  # a bad connection string fails now, not at the first connection

    async def password() -> str:
        with _tokens_lock:
            token = _cached_token((host, port, user))
        return token or await asyncio.to_thread(rds_auth_token, host, port, user)

    return password


def safe_error_text(e: BaseException) -> str:
    """What may be logged of E: the messages of Nemesis's own setting and AWS identity errors (they name variables,
    never values), the SQLSTATE of a PostgreSQL error, the code of an AWS error, else only its class."""
    from botocore.exceptions import ClientError
    from common.aws_auth import AwsAuthError
    from common.settings import SettingsError
    from psycopg import Error as PsycopgError

    name = type(e).__name__
    if isinstance(e, (SettingsError, AwsAuthError)) or getattr(e, "safe_to_log", False):
        return f"{name}: {e.args[0] if e.args else ''}"
    if isinstance(e, PsycopgError):
        return f"{name} (SQLSTATE {e.sqlstate})" if e.sqlstate else name
    if isinstance(e, ClientError):
        return f"{name} ({e.response.get('Error', {}).get('Code', 'unknown')})"
    return name
