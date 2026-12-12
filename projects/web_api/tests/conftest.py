"""Shared test fixtures for web_api tests.

Patches are applied at module level to prevent web_api.main from connecting
to real services (Dapr, S3 storage, PostgreSQL) during import.
"""

import os
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# --- Module-level patches ---
# These must be applied BEFORE web_api.main is imported, because it
# instantiates StorageS3() and LargeContainerProcessor() at module scope, and
# reads secrets through DaprClient.


def _fake_get_secret(store_name, key):
    """Return a mock secret response where secret[key] = 'test'."""
    mock_resp = MagicMock()
    mock_resp.secret = {key: "test"}
    return mock_resp


_mock_dapr_client = MagicMock()
_mock_dapr_client.__enter__ = MagicMock(return_value=_mock_dapr_client)
_mock_dapr_client.__exit__ = MagicMock(return_value=False)
_mock_dapr_client.get_secret = _fake_get_secret

_mock_minio_client = MagicMock()
_mock_minio_client.bucket_exists.return_value = True

# The service's own S3 keys, which StorageS3 reads from the environment
os.environ.setdefault("S3_ACCESS_KEY", "test")
os.environ.setdefault("S3_SECRET_KEY", "test")

# Patch DaprClient and Minio before web_api.main loads
_dapr_patch = patch("dapr.clients.DaprClient", return_value=_mock_dapr_client)
_minio_patch = patch("minio.Minio", return_value=_mock_minio_client)
_dapr_patch.start()
_minio_patch.start()

# Also need to clear the lru_cache on get_postgres_connection_str in case it was cached
# from a real call (shouldn't happen in tests, but safety measure)
from common.db import get_postgres_connection_str  # noqa: E402

get_postgres_connection_str.cache_clear()

# Now it's safe to import the app
from auth_helpers import ADMIN, signed_in_as  # noqa: E402
from common.projects import EXAMPLE_PROJECT_ID  # noqa: E402
from web_api.main import app  # noqa: E402


@pytest.fixture(autouse=True)
def llm_on(monkeypatch):
    """The LLM services are deployed (most tests of the agent routes need them); tests of a deployment without them
    patch web_api.main.llm_enabled to return False."""
    monkeypatch.setattr("web_api.main.llm_enabled", lambda: True)


@asynccontextmanager
async def noop_lifespan(app):
    """No-op lifespan to avoid connecting to real services in tests."""
    yield


async def async_chunks(*chunks: bytes):
    """What storage.download_stream returns: an async iterator of byte chunks."""
    for chunk in chunks:
        yield chunk


@pytest.fixture
def mock_storage():
    """Provide the mocked storage instance with sensible defaults for download tests.

    Every StorageS3 method is a coroutine (AsyncMock) except download_stream, an async generator function.
    """
    mock = AsyncMock()
    mock.check_file_exists.return_value = True
    stats = MagicMock()
    stats.size = 10 * 1024 * 1024  # 10MB
    mock.get_object_stats.return_value = stats
    mock.download_stream = MagicMock(side_effect=lambda *_args, **_kwargs: async_chunks(b"streaming-data"))
    mock.download_bytes.return_value = b"\x00" * 100

    with patch("web_api.main.storage", mock):
        yield mock


@pytest.fixture
def test_client(mock_storage):
    """A test client with mocked storage and no-op lifespan; nobody is signed in (see signed_in_as)."""
    from fastapi.testclient import TestClient

    original_router_lifespan = app.router.lifespan_context
    app.router.lifespan_context = noop_lifespan
    try:
        with TestClient(app, raise_server_exceptions=False) as c:
            yield c
    finally:
        app.router.lifespan_context = original_router_lifespan


# The project every object belongs to under the `client` fixture
TEST_PROJECT = EXAMPLE_PROJECT_ID  # one of the projects the admin principal holds its permissions in

ACCESS_CHECKS = (
    "require_object",
    "require_request_object",
    "require_container",
    "require_project",
    "require_assistants_on",
)


@pytest.fixture
def client(test_client, monkeypatch):
    """The test client, signed in as an admin who can see every file and project: for tests about what a route
    does, not who may call it (tests/test_auth_coverage.py and tests/test_access_checks.py cover that).

    The access checks ask the database as the caller (web_api.main.user_db); here they pass without one. A test
    whose route reads the caller's data replaces `web_api.main.user_db` with its own fake pool.
    """
    import web_api.main as main

    async def allowed(*_args, **_kwargs):
        return None

    async def object_project(*_args, **_kwargs):
        return TEST_PROJECT  # require_object answers with the object's project

    for check in ACCESS_CHECKS:
        monkeypatch.setattr(main, check, object_project if check == "require_object" else allowed)
    # Calls to the agents service carry a token minted for the caller (a database write): a fixed one here.
    # tests/test_agents_delegation.py covers the real thing.
    monkeypatch.setattr(main, "_agents_headers", lambda: {"Authorization": "Bearer nmd_test"})
    monkeypatch.setattr(main, "connections_for", lambda principal: [])
    with signed_in_as(ADMIN):
        yield test_client


@pytest.fixture(autouse=True)
def scratch_root(tmp_path, monkeypatch):
    """Container members are written to the project's scratch directory: here under tmp_path, not /tmp/nemesis."""
    from common.scratch import project_scratch_dir
    from web_api import large_containers

    root = tmp_path / "scratch"
    monkeypatch.setattr(
        large_containers, "project_scratch_dir", lambda project_id: project_scratch_dir(project_id, root)
    )
    return root
