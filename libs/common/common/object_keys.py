"""The keys a project's stored objects are encrypted with.

Every object is stored under ``<project id>/<object id>`` and encrypted by the object store with its project's own
256-bit key (S3 SSE-C: the key travels with each request and the store keeps only a hash of it). The key is kept in
the database (project_keys), wrapped with a key derived from NEMESIS_SECRETS_KEY. When housekeeping expunges a
project it deletes the key row, so whatever copy of the objects survives (an object-store backup or snapshot, blocks
not yet reclaimed) can no longer be read.

Only web-api holds NEMESIS_SECRETS_KEY: it unwraps keys (DatabaseKeyring) and hands them to the other services
through Dapr service invocation (DaprKeyring, POST /internal/object-keys on web-api; its Dapr configuration admits
only the services that store or read objects). A project gets its key with its first upload, and only while it is
active: once housekeeping has claimed it, uploads are refused (ProjectClosedError) and reads still work until the key
is gone.
"""

import asyncio
import base64
import json
import os
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

import urllib3
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .dapr_auth import dapr_api_headers
from .project_gate import CLOSED_PROJECT_SQLSTATE
from .secrets_key import derive_key

KEY_BYTES = 32
_PURPOSE = b"nemesis project object keys v1"
_VERSION = b"\x01"
_NONCE_BYTES = 12

# How long a key (and whether its project still takes uploads) is reused before it is asked for again
CACHE_SECONDS = 60.0

# The route on web-api that hands out keys, and who serves it
KEY_SERVICE_APP_ID = "web-api"
KEY_SERVICE_METHOD = "internal/object-keys"


class ObjectKeyError(Exception):
    """No key could be had for the project."""


class NoObjectKeyError(ObjectKeyError):
    """The project doesn't exist, has never stored an object, or its key was destroyed with its data."""


class ProjectClosedError(ObjectKeyError):
    """The project is being expunged (or is gone): it stores no new objects.

    Carries the database's closed-project SQLSTATE, so handlers that drop work for a closed project
    (common.project_gate.is_closed_project_error) drop a refused upload the same way.
    """

    sqlstate = CLOSED_PROJECT_SQLSTATE


class KeyServiceError(ObjectKeyError):
    """The key service could not be reached or gave an answer that can't be used (worth retrying)."""


@dataclass(frozen=True)
class ObjectKey:
    """A project's object key. ``active``: the project still takes uploads."""

    project_id: UUID
    key: bytes = field(repr=False)
    active: bool = True

    def __post_init__(self) -> None:
        if len(self.key) != KEY_BYTES:
            raise ValueError("an object key is 32 bytes")


# --- wrapping (web-api) ---


def new_object_key() -> bytes:
    return os.urandom(KEY_BYTES)


def wrap_key(secrets_key: str, project_id: UUID, key: bytes) -> bytes:
    """KEY encrypted (AES-256-GCM) with the wrapping key derived from SECRETS_KEY, bound to PROJECT_ID: a wrapped key
    copied onto another project's row does not unwrap."""
    nonce = os.urandom(_NONCE_BYTES)
    return _VERSION + nonce + AESGCM(derive_key(secrets_key, _PURPOSE)).encrypt(nonce, key, project_id.bytes)


def unwrap_key(secrets_key: str, project_id: UUID, wrapped: bytes | memoryview) -> bytes:
    """What wrap_key was given. ObjectKeyError when WRAPPED was made with another secrets key or another project."""
    wrapped = bytes(wrapped)
    if not wrapped.startswith(_VERSION) or len(wrapped) <= 1 + _NONCE_BYTES:
        raise ObjectKeyError("not a wrapped object key")
    nonce, sealed = wrapped[1 : 1 + _NONCE_BYTES], wrapped[1 + _NONCE_BYTES :]
    try:
        return AESGCM(derive_key(secrets_key, _PURPOSE)).decrypt(nonce, sealed, project_id.bytes)
    except InvalidTag as e:
        raise ObjectKeyError("a project's object key can't be unwrapped with the current NEMESIS_SECRETS_KEY") from e


# --- keyrings ---


class ObjectKeyring(ABC):
    """Finds a project's object key, by project id, and reuses it for CACHE_SECONDS."""

    def __init__(self, cache_seconds: float = CACHE_SECONDS) -> None:
        self._cache_seconds = cache_seconds
        self._cache: dict[UUID, tuple[float, ObjectKey]] = {}

    async def get(self, project_id: UUID, *, write: bool = False) -> ObjectKey:
        """The key of project PROJECT_ID. ``write``: for an upload, which creates the key if the project has none yet
        and is refused (ProjectClosedError) once the project has been claimed for expunging."""
        cached = self._cache.get(project_id)
        if cached is not None and cached[0] > time.monotonic():
            key = cached[1]
            if write and not key.active:
                raise ProjectClosedError("the project takes no new data")
            return key
        key = await self._fetch(project_id, write)
        self._cache[project_id] = (time.monotonic() + self._cache_seconds, key)
        if write and not key.active:
            raise ProjectClosedError("the project takes no new data")
        return key

    def forget(self, project_id: UUID | None = None) -> None:
        """Drop a cached key (every one when PROJECT_ID is None)."""
        if project_id is None:
            self._cache.clear()
        else:
            self._cache.pop(project_id, None)

    @abstractmethod
    async def _fetch(self, project_id: UUID, write: bool) -> ObjectKey: ...


_SELECT_KEY = """
    SELECT p.state, k.wrapped_key
    FROM projects p LEFT JOIN project_keys k ON k.project_id = p.id
    WHERE p.id = %s
"""


class DatabaseKeyring(ObjectKeyring):
    """Reads (and creates) keys in the database and unwraps them: web-api's keyring.

    ``connection`` returns a context manager yielding a psycopg connection that may read projects and read and insert
    project_keys (web-api's nemesis_web). ``secrets_key`` returns NEMESIS_SECRETS_KEY (read when a key is needed).
    """

    def __init__(
        self,
        connection: Callable[[], AbstractContextManager[Any]],
        secrets_key: Callable[[], str],
        cache_seconds: float = CACHE_SECONDS,
    ) -> None:
        super().__init__(cache_seconds)
        self._connection = connection
        self._secrets_key = secrets_key

    async def _fetch(self, project_id: UUID, write: bool) -> ObjectKey:
        return await asyncio.to_thread(self.lookup, project_id, write)

    def lookup(self, project_id: UUID, write: bool) -> ObjectKey:
        """(blocking) The key, uncached."""
        secrets_key = self._secrets_key()
        with self._connection() as conn:
            row = conn.execute(_SELECT_KEY, (project_id,)).fetchone()
            if row is None:
                raise NoObjectKeyError("no such project")
            state, wrapped = row
            active = state == "active"
            if wrapped is None:
                if not write:
                    raise NoObjectKeyError("the project has no object key")
                if not active:
                    raise ProjectClosedError("the project takes no new data")
                try:
                    conn.execute(
                        "INSERT INTO project_keys (project_id, wrapped_key) VALUES (%s, %s) "
                        "ON CONFLICT (project_id) DO NOTHING",
                        (project_id, wrap_key(secrets_key, project_id, new_object_key())),
                    )
                    conn.commit()
                except Exception as e:
                    # The fence (reject_closed_project) refuses the insert once the project is claimed
                    if getattr(e, "sqlstate", None) == CLOSED_PROJECT_SQLSTATE:
                        raise ProjectClosedError("the project takes no new data") from e
                    raise
                row = conn.execute(_SELECT_KEY, (project_id,)).fetchone()
                if row is None or row[1] is None:
                    raise NoObjectKeyError("the project has no object key")
                state, wrapped = row
                active = state == "active"
        return ObjectKey(project_id, unwrap_key(secrets_key, project_id, wrapped), active)


# Connections to the local sidecar, shared by every DaprKeyring in the process
_http = urllib3.PoolManager(num_pools=1, maxsize=8, timeout=urllib3.Timeout(connect=5, read=30), retries=False)


class DaprKeyring(ObjectKeyring):
    """Asks web-api for keys, through the service's Dapr sidecar: every service but web-api."""

    def __init__(self, dapr_http_port: int | None = None, cache_seconds: float = CACHE_SECONDS) -> None:
        super().__init__(cache_seconds)
        self._port = dapr_http_port

    def _url(self) -> str:
        port = self._port
        if port is None:
            from .settings import DaprSettings, load_settings

            port = load_settings(DaprSettings).dapr_http_port
        return f"http://localhost:{port}/v1.0/invoke/{KEY_SERVICE_APP_ID}/method/{KEY_SERVICE_METHOD}"

    async def _fetch(self, project_id: UUID, write: bool) -> ObjectKey:
        return await asyncio.to_thread(self._request, project_id, write)

    def _request(self, project_id: UUID, write: bool) -> ObjectKey:
        try:
            response = _http.request(
                "POST",
                self._url(),
                json={"project_id": str(project_id), "write": write},
                headers=dapr_api_headers(),
            )
        except urllib3.exceptions.HTTPError as e:
            raise KeyServiceError("the key service can't be reached") from e
        return parse_key_response(response.status, response.data)


def parse_key_response(status: int, body: bytes) -> ObjectKey:
    """The key in web-api's answer to POST /internal/object-keys, or the error its status means."""
    if status == 404:
        raise NoObjectKeyError("the project has no object key")
    if status == 409:
        raise ProjectClosedError("the project takes no new data")
    if status != 200:
        raise KeyServiceError(f"the key service answered {status}")
    try:
        data = json.loads(body)
        return ObjectKey(UUID(data["project_id"]), base64.b64decode(data["key"], validate=True), bool(data["active"]))
    except (ValueError, KeyError, TypeError) as e:
        raise KeyServiceError("the key service's answer can't be read") from e


def key_response(key: ObjectKey) -> dict[str, Any]:
    """The body web-api answers POST /internal/object-keys with (parse_key_response reads it)."""
    return {"project_id": str(key.project_id), "key": base64.b64encode(key.key).decode(), "active": key.active}


class StaticKeyring(ObjectKeyring):
    """Keys held in memory, one per project, made up on first use: for tests. ``closed`` projects refuse uploads."""

    def __init__(self, closed: set[UUID] | None = None) -> None:
        super().__init__(cache_seconds=0)
        self.closed = closed if closed is not None else set()
        self.keys: dict[UUID, ObjectKey] = {}

    async def _fetch(self, project_id: UUID, write: bool) -> ObjectKey:
        key = self.keys.get(project_id)
        if key is None:
            key = self.keys[project_id] = ObjectKey(project_id, new_object_key())
        return ObjectKey(key.project_id, key.key, project_id not in self.closed)
