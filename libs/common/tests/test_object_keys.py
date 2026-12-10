"""Project object keys: wrapping, the keyrings (database, Dapr) and their cache."""

import base64
import json
from contextlib import contextmanager
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
import urllib3
from common import object_keys
from common.object_keys import (
    DaprKeyring,
    DatabaseKeyring,
    KeyServiceError,
    NoObjectKeyError,
    ObjectKey,
    ObjectKeyError,
    ObjectKeyring,
    ProjectClosedError,
    key_response,
    new_object_key,
    parse_key_response,
    unwrap_key,
    wrap_key,
)
from common.project_gate import is_closed_project_error
from common.secrets_key import SecretsKeyError

SECRET = "s" * 40
PID = UUID("22222222-2222-2222-2222-222222222222")


# --- wrapping ---


def test_a_wrapped_key_unwraps_with_the_same_secret_and_project():
    key = new_object_key()
    wrapped = wrap_key(SECRET, PID, key)
    assert key not in wrapped
    assert unwrap_key(SECRET, PID, wrapped) == key
    assert unwrap_key(SECRET, PID, memoryview(wrapped)) == key  # as psycopg returns bytea
    assert wrap_key(SECRET, PID, key) != wrapped  # a fresh nonce each time


@pytest.mark.parametrize(
    ("secret", "project_id"),
    [("t" * 40, PID), (SECRET, uuid4())],
    ids=["another secrets key", "another project"],
)
def test_a_wrapped_key_does_not_unwrap_otherwise(secret, project_id):
    wrapped = wrap_key(SECRET, PID, new_object_key())
    with pytest.raises(ObjectKeyError):
        unwrap_key(secret, project_id, wrapped)


@pytest.mark.parametrize("blob", [b"", b"\x01short", b"\x02" + b"x" * 60])
def test_garbage_is_not_a_wrapped_key(blob):
    with pytest.raises(ObjectKeyError):
        unwrap_key(SECRET, PID, blob)


def test_a_short_secrets_key_wraps_nothing():
    with pytest.raises(SecretsKeyError, match="NEMESIS_SECRETS_KEY"):
        wrap_key("short", PID, new_object_key())


def test_an_object_key_is_32_bytes_and_never_printed():
    with pytest.raises(ValueError):
        ObjectKey(PID, b"short")
    key = ObjectKey(PID, b"k" * 32)
    assert "kkkk" not in repr(key)


def test_the_closed_refusal_reads_as_a_fenced_write():
    assert is_closed_project_error(ProjectClosedError("closed"))
    assert not is_closed_project_error(NoObjectKeyError("gone"))


# --- the cache ---


class CountingKeyring(ObjectKeyring):
    def __init__(self, active: bool = True, cache_seconds: float = 60):
        super().__init__(cache_seconds)
        self.calls: list[tuple[str, bool]] = []
        self.active = active

    async def _fetch(self, project: str, write: bool) -> ObjectKey:
        self.calls.append((project, write))
        return ObjectKey(PID, b"k" * 32, self.active)


@pytest.mark.asyncio
async def test_a_key_is_reused_until_the_cache_runs_out(monkeypatch):
    keyring = CountingKeyring()
    clock = [100.0]
    monkeypatch.setattr(object_keys.time, "monotonic", lambda: clock[0])
    await keyring.get("alpha")
    await keyring.get("alpha", write=True)
    assert keyring.calls == [("alpha", False)]
    clock[0] += 61
    await keyring.get("alpha", write=True)
    assert keyring.calls == [("alpha", False), ("alpha", True)]
    keyring.forget("alpha")
    await keyring.get("alpha")
    assert len(keyring.calls) == 3


@pytest.mark.asyncio
async def test_a_closed_project_gives_its_key_for_reads_but_refuses_writes():
    keyring = CountingKeyring(active=False)
    assert (await keyring.get("alpha")).project_id == PID
    with pytest.raises(ProjectClosedError):
        await keyring.get("alpha", write=True)  # from the cache
    keyring.forget()
    with pytest.raises(ProjectClosedError):
        await keyring.get("alpha", write=True)  # fetched


# --- the database keyring (web-api) ---


class FakeConnection:
    """projects + project_keys, as the keyring's queries see them."""

    def __init__(self, projects: dict[str, tuple[UUID, str]], keys: dict[str, bytes], fence: bool = False):
        self.projects, self.keys, self.fence = projects, keys, fence
        self.commits = 0

    def execute(self, sql: str, params: tuple):
        cursor = MagicMock()
        if sql.lstrip().startswith("SELECT"):
            name = params[0]
            found = self.projects.get(name)
            cursor.fetchone.return_value = None if found is None else (*found, self.keys.get(name))
        else:
            if self.fence:
                error = Exception("the project is closed")
                error.sqlstate = "NM001"  # ty: ignore[unresolved-attribute]
                raise error
            self.keys.setdefault(params[0], params[1])
        return cursor

    def commit(self):
        self.commits += 1


def database_keyring(conn: FakeConnection) -> DatabaseKeyring:
    @contextmanager
    def connection():
        yield conn

    return DatabaseKeyring(connection, lambda: SECRET, cache_seconds=0)


@pytest.mark.asyncio
async def test_the_first_upload_creates_the_projects_key_and_later_calls_reuse_it():
    conn = FakeConnection({"alpha": (PID, "active")}, {})
    keyring = database_keyring(conn)
    with pytest.raises(NoObjectKeyError):
        await keyring.get("alpha")  # reading never creates a key
    first = await keyring.get("alpha", write=True)
    assert conn.commits == 1 and unwrap_key(SECRET, PID, conn.keys["alpha"]) == first.key
    assert await keyring.get("alpha") == first
    assert (await keyring.get("alpha", write=True)).key == first.key
    assert conn.commits == 1


@pytest.mark.asyncio
async def test_an_unknown_project_has_no_key():
    with pytest.raises(NoObjectKeyError):
        await database_keyring(FakeConnection({}, {})).get("nope", write=True)


@pytest.mark.asyncio
async def test_a_claimed_project_gets_no_key():
    conn = FakeConnection({"alpha": (PID, "expunging_raw")}, {})
    with pytest.raises(ProjectClosedError):
        await database_keyring(conn).get("alpha", write=True)
    assert conn.keys == {}


@pytest.mark.asyncio
async def test_the_fence_refusing_the_key_reads_as_closed():
    """Claimed between the read and the insert: the database's fence refuses the row."""
    conn = FakeConnection({"alpha": (PID, "active")}, {}, fence=True)
    with pytest.raises(ProjectClosedError):
        await database_keyring(conn).get("alpha", write=True)


@pytest.mark.asyncio
async def test_a_claimed_projects_existing_key_still_reads():
    key = new_object_key()
    conn = FakeConnection({"alpha": (PID, "expunging_raw")}, {"alpha": wrap_key(SECRET, PID, key)})
    found = await database_keyring(conn).get("alpha")
    assert found.key == key and found.active is False


# --- the Dapr keyring (every other service) ---


def test_the_key_service_answer_round_trips():
    key = ObjectKey(PID, new_object_key(), False)
    assert parse_key_response(200, json.dumps(key_response(key)).encode()) == key


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        (404, b"", NoObjectKeyError),
        (409, b"", ProjectClosedError),
        (500, b"", KeyServiceError),
        (401, b"", KeyServiceError),
        (200, b"not json", KeyServiceError),
        (200, json.dumps({"project_id": str(PID), "key": "!!", "active": True}).encode(), KeyServiceError),
        (
            200,
            json.dumps({"project_id": str(PID), "key": base64.b64encode(b"x").decode(), "active": True}).encode(),
            KeyServiceError,
        ),
    ],
)
def test_the_key_service_errors(status, body, error):
    with pytest.raises(error):
        parse_key_response(status, body)


@pytest.mark.asyncio
async def test_the_dapr_keyring_asks_web_api_through_the_sidecar(monkeypatch):
    monkeypatch.setenv("DAPR_API_TOKEN", "sidecar-token")
    key = ObjectKey(PID, new_object_key())
    http = MagicMock()
    http.request.return_value = MagicMock(status=200, data=json.dumps(key_response(key)).encode())
    monkeypatch.setattr(object_keys, "_http", http)
    assert await DaprKeyring(dapr_http_port=3999).get("alpha", write=True) == key
    method, url = http.request.call_args.args
    assert (method, url) == ("POST", "http://localhost:3999/v1.0/invoke/web-api/method/internal/object-keys")
    assert http.request.call_args.kwargs["json"] == {"project": "alpha", "write": True}
    assert http.request.call_args.kwargs["headers"]["dapr-api-token"] == "sidecar-token"


@pytest.mark.asyncio
async def test_an_unreachable_key_service_is_a_retryable_error(monkeypatch):
    http = MagicMock()
    http.request.side_effect = urllib3.exceptions.NewConnectionError(MagicMock(), "refused")
    monkeypatch.setattr(object_keys, "_http", http)
    with pytest.raises(KeyServiceError):
        await DaprKeyring(dapr_http_port=3999).get("alpha")
