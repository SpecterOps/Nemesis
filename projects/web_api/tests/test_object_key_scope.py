"""POST /internal/object-keys hands a project's key to the archive worker only while it has work in the project (an
import not finished, or a read waiting for it), and to the trusted services as before. No database: the keyring and
the work check's connection are fakes."""

import asyncio
from contextlib import contextmanager
from unittest.mock import MagicMock
from uuid import UUID

import pytest
import web_api.main as main
from common.object_keys import NoObjectKeyError
from fastapi import HTTPException
from starlette.requests import Request
from web_api import object_key_scope

PROJECT = UUID("11111111-1111-1111-1111-111111111111")


class Conn:
    """Answers the archive worker's work check with WORK and records each statement."""

    def __init__(self, work: bool) -> None:
        self.work = work
        self.executed: list[tuple[str, dict]] = []

    def execute(self, sql, params):
        self.executed.append((sql, params))
        return MagicMock(fetchone=lambda: (self.work,))


@pytest.fixture
def env(monkeypatch):
    state = MagicMock()
    state.conn = Conn(work=False)
    state.connections = 0

    @contextmanager
    def connection():
        state.connections += 1
        yield state.conn

    monkeypatch.setattr(main, "get_db_pool", lambda: MagicMock(connection=connection))
    key = MagicMock(active=True)
    state.lookup = MagicMock(return_value=key)
    monkeypatch.setattr(main.object_keyring, "lookup", state.lookup)
    monkeypatch.setattr(main, "key_response", lambda k: {"key": "k"})
    return state


def call(caller: str | None, write: bool = False):
    headers = [(b"dapr-caller-app-id", caller.encode())] if caller is not None else []
    request = Request({"type": "http", "method": "POST", "path": "/internal/object-keys", "headers": headers})
    try:
        return 200, asyncio.run(main.get_object_key(main.ObjectKeyRequest(project_id=PROJECT, write=write), request))
    except HTTPException as e:
        return e.status_code, e.detail


@pytest.mark.parametrize("write", [False, True])
def test_the_archive_worker_gets_the_key_while_an_import_or_a_read_is_active(env, write):
    env.conn.work = True
    assert call("archive-worker", write) == (200, {"key": "k"})
    env.lookup.assert_called_once_with(PROJECT, write)
    ((sql, params),) = env.conn.executed  # one statement
    assert "container_processing" in sql and "'submitted', 'processing', 'extracting'" in sql
    assert "archive_worker_requests" in sql and "expires_at > now()" in sql
    assert params == {"project": PROJECT}


def test_the_archive_worker_without_work_is_answered_as_for_a_project_with_no_key(env):
    # no import, only finished ones, an unknown project, or only expired reads: the check finds no work
    env.conn.work = False
    assert call("archive-worker") == (404, "No object key")
    env.lookup.assert_not_called()


def test_the_same_answer_as_a_project_that_has_no_key(env):
    env.lookup.side_effect = NoObjectKeyError
    assert call("web-api") == (404, "No object key")


@pytest.mark.parametrize("caller", [None, ""])
def test_a_request_that_names_no_calling_app_is_refused(env, caller):
    assert call(caller) == (404, "No object key")
    env.lookup.assert_not_called()
    assert env.connections == 0


@pytest.mark.parametrize("caller", ["file-enrichment", "document-conversion", "housekeeping"])
def test_trusted_callers_are_answered_as_before_without_a_work_check(env, caller):
    assert call(caller, write=True) == (200, {"key": "k"})
    env.lookup.assert_called_once_with(PROJECT, True)
    assert env.connections == 0


def test_the_untrusted_callers_are_the_ones_that_parse_hostile_files():
    assert set(object_key_scope.UNTRUSTED_CALLERS) == {"archive-worker"}
    assert object_key_scope.CALLER_HEADER == "dapr-caller-app-id"


def test_the_work_query_uses_the_indexes_the_schema_defines():
    from pathlib import Path

    schema = (Path(__file__).parents[3] / "infra/postgres/01-schema.sql").read_text()
    assert "idx_container_processing_worker_active ON container_processing (project_id, deadline)" in schema
    assert "WHERE status IN ('submitted', 'processing', 'extracting')" in schema
    assert "idx_archive_worker_requests_project ON archive_worker_requests (project_id, expires_at)" in schema
