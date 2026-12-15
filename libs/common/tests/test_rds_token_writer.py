"""python -m common.rds_token_writer: the file of a current RDS IAM connection URL (tokens mocked)."""

import stat

import pytest
from common import rds_token_writer as writer
from common.aws_auth import AwsAuthError
from psycopg.conninfo import conninfo_to_dict

HOST = "nemesis.abc123.eu-west-1.rds.amazonaws.com"
TOKEN = f"{HOST}:5432/?Action=connect&DBUser=nemesis&X-Amz-Signature=a%2Fb+c"


@pytest.fixture
def env(monkeypatch, tmp_path):
    path = tmp_path / "db" / "url"
    monkeypatch.setenv("RDS_TOKEN_URL_FILE", str(path))
    monkeypatch.setenv("POSTGRES_HOST", HOST)
    monkeypatch.setenv("POSTGRES_PORT", "5432")
    monkeypatch.setenv("POSTGRES_DB", "enrichment")
    monkeypatch.setenv("POSTGRES_USER", "nemesis")
    monkeypatch.setenv("POSTGRES_PARAMETERS", "sslmode=verify-full&sslrootcert=/etc/nemesis/rds-ca/bundle.pem")
    made = []

    def make(host, port, user):
        made.append((host, port, user))
        return TOKEN

    monkeypatch.setattr(writer, "new_rds_auth_token", make)
    return path, made


def test_once_writes_a_private_url_with_the_encoded_token(env):
    path, made = env
    assert writer.main(["--once"]) == 0
    assert made == [(HOST, 5432, "nemesis")]
    url = path.read_text()
    parsed = conninfo_to_dict(url)
    assert (parsed["user"], parsed["password"], parsed["host"], parsed["dbname"]) == (
        "nemesis",
        TOKEN,
        HOST,
        "enrichment",
    )
    assert parsed["sslmode"] == "verify-full" and parsed["sslrootcert"] == "/etc/nemesis/rds-ca/bundle.pem"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert [p.name for p in path.parent.iterdir()] == ["url"]  # no temporary file left


def test_every_write_carries_a_new_token(env):
    path, made = env
    writer.write_once(path, writer.connection_url)
    writer.write_once(path, writer.connection_url)
    assert len(made) == 2


def test_a_failed_write_keeps_the_old_file(env, monkeypatch):
    path, _ = env
    writer.write_atomically(path, "old")
    monkeypatch.setattr(writer.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        writer.write_atomically(path, "new")
    assert path.read_text() == "old" and [p.name for p in path.parent.iterdir()] == ["url"]


def test_missing_settings_exit_2(env, monkeypatch):
    monkeypatch.delenv("RDS_TOKEN_URL_FILE")
    assert writer.main(["--once"]) == 2
    monkeypatch.setenv("RDS_TOKEN_URL_FILE", "/tmp/x")
    monkeypatch.delenv("POSTGRES_HOST")
    assert writer.main(["--once"]) == 2


def test_once_fails_without_a_web_identity(env, monkeypatch):
    def no_identity(*_):
        raise AwsAuthError("POSTGRES_AUTH=rds-iam needs the pod's AWS web identity")

    monkeypatch.setattr(writer, "new_rds_auth_token", no_identity)
    assert writer.main(["--once"]) == 1
    assert not env[0].exists()


def test_the_refresh_period_must_leave_time_to_retry(env, monkeypatch):
    monkeypatch.setenv("RDS_TOKEN_REFRESH_SECONDS", "900")
    assert writer.main([]) == 2


class FakeTime:
    def __init__(self):
        self.now = 0.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def test_the_loop_rewrites_every_period(env):
    path, _ = env
    t = FakeTime()
    urls = iter(["u1", "u2", "u3"])
    assert writer.run(path, 600, make_url=lambda: next(urls), clock=t.clock, sleep=t.sleep, iterations=3) == 0
    assert path.read_text() == "u3" and t.sleeps == [600, 600]


def test_the_loop_retries_and_recovers_before_the_token_expires(env):
    path, _ = env
    t = FakeTime()
    results = iter(["u1", RuntimeError("sts down"), RuntimeError("sts down"), "u2"])

    def make():
        r = next(results)
        if isinstance(r, Exception):
            raise r
        return r

    assert writer.run(path, 600, make_url=make, clock=t.clock, sleep=t.sleep, iterations=2) == 0
    assert path.read_text() == "u2" and t.sleeps == [600, writer.RETRY_SECONDS, writer.RETRY_SECONDS]


def test_the_loop_exits_non_zero_once_the_written_token_would_expire(env):
    path, _ = env
    t = FakeTime()
    first = [True]

    def make():
        if first[0]:
            first[0] = False
            return "u1"
        raise RuntimeError("sts down")

    assert writer.run(path, 600, make_url=make, clock=t.clock, sleep=t.sleep) == 1
    # Written at 0; gave up before 900 s (the token's lifetime), not before 600 + some retries
    assert 600 < t.now <= writer.TOKEN_LIFETIME_SECONDS
    assert path.read_text() == "u1"


def test_the_loop_exits_when_the_first_write_fails(env):
    t = FakeTime()

    def make() -> str:
        raise RuntimeError("sts down")

    assert writer.run(env[0], 600, make_url=make, clock=t.clock, sleep=t.sleep) == 1
    assert not env[0].exists()
