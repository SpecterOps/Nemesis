"""Keep a file holding a current RDS IAM connection URL, for a program that reads its database URL from a file
(Hasura's dynamic database URLs).

    python -m common.rds_token_writer [--once]

Writes postgresql://<POSTGRES_USER>:<url-encoded token>@<POSTGRES_HOST>:<POSTGRES_PORT>/<POSTGRES_DB>?<POSTGRES_PARAMETERS>
to RDS_TOKEN_URL_FILE (replaced atomically, mode 0600), signed with the pod's web identity (common.aws_auth, region
AWS_REGION). With --once it writes the file and exits (an init container); without, it rewrites it every
RDS_TOKEN_REFRESH_SECONDS (default 600) and exits non-zero once it could not write a new token before the last one
written stops being accepted (15 minutes after it was made). The token is never logged.
"""

import argparse
import contextlib
import os
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Annotated

from common.db_auth import new_rds_auth_token, rds_iam_settings, rds_iam_url, safe_error_text
from common.logger import get_logger
from common.settings import ServiceSettings, SettingsError, load_settings
from pydantic import Field

logger = get_logger(__name__)

TOKEN_LIFETIME_SECONDS = 900  # RDS accepts a token for 15 minutes after it is made
RETRY_SECONDS = 15


class TokenWriterSettings(ServiceSettings):
    rds_token_url_file: str
    # Below the 15-minute token lifetime, so a refresh failure can be retried before the file's token expires
    rds_token_refresh_seconds: Annotated[int, Field(ge=30, le=840)] = 600


def connection_url() -> str:
    """The URL with a newly made token (not the process cache: every write carries a fresh one)."""
    s = rds_iam_settings()
    if not s.postgres_user.strip():
        raise SettingsError("Invalid setting(s): POSTGRES_USER: must be set")
    token = new_rds_auth_token(s.postgres_host, s.postgres_port, s.postgres_user.strip())
    return rds_iam_url(password=token)


def write_atomically(path: Path, content: str) -> None:
    """CONTENT into PATH: written to a private temporary file beside it, then renamed over it, so a reader sees the
    old URL or the new one, never part of one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")  # mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def write_once(path: Path, make_url: Callable[[], str] = connection_url) -> None:
    write_atomically(path, make_url())


def run(
    path: Path,
    refresh_seconds: int,
    *,
    make_url: Callable[[], str] = connection_url,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    iterations: int | None = None,
) -> int:
    """Write the URL now and every REFRESH_SECONDS. Returns 1 when the token in the file expired before a new one
    could be written (ITERATIONS limits the writes, for tests)."""
    written_at: float | None = None
    writes = 0
    while iterations is None or writes < iterations:
        try:
            write_once(path, make_url)
        except Exception as e:  # an STS, signing or file error: retried until the current token expires
            expires_in = None if written_at is None else written_at + TOKEN_LIFETIME_SECONDS - clock()
            if expires_in is None or expires_in <= RETRY_SECONDS:
                message = "Could not refresh the database token before the last one expired"
                logger.error(message, error=safe_error_text(e))  # noqa: TRY400 (no traceback: the message says it)
                return 1
            logger.warning("Could not refresh the database token: retrying", error=safe_error_text(e))
            sleep(RETRY_SECONDS)
            continue
        written_at = clock()
        writes += 1
        if iterations is not None and writes >= iterations:
            break
        sleep(refresh_seconds)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m common.rds_token_writer", description=__doc__.split("\n\n")[0])
    parser.add_argument("--once", action="store_true", help="write the file once and exit")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(TokenWriterSettings)
        rds_iam_settings()  # the coordinates: fail now, naming the variable
    except SettingsError as e:
        logger.error("Invalid settings", error=safe_error_text(e))  # noqa: TRY400 (no traceback: the message says it)
        return 2
    path = Path(settings.rds_token_url_file)
    if args.once:
        try:
            write_once(path)
        except Exception as e:
            logger.error("Could not write the database URL", error=safe_error_text(e))  # noqa: TRY400 (no traceback: the message says it)
            return 1
        logger.info("Wrote the database URL")
        return 0
    logger.info("Refreshing the database URL", every_seconds=settings.rds_token_refresh_seconds)
    return run(path, settings.rds_token_refresh_seconds)


if __name__ == "__main__":
    sys.exit(main())
