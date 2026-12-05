"""Signing in to the operations tools: the cookie a session gets, and the proxy's check of every request to them."""

from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from auth_helpers import make_principal, signed_in_as
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind, token_hash
from fastapi import HTTPException
from web_api.auth import operations

EXPIRES = datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)
OPERATOR = make_principal(Permission.SYSTEM_OPERATE, Permission.PROJECTS_ACCESS_ALL)


@pytest.fixture
def settings(monkeypatch):
    values = SimpleNamespace(nemesis_url="https://nemesis.example.test/")
    monkeypatch.setattr(operations, "get_settings", lambda: values)
    return values


@pytest.fixture
def db(monkeypatch, settings):
    """The pass store and the authenticator, replaced: valid passes and what a bearer token resolves to."""
    state = {"passes": set(), "opened": [], "principal": None, "open_result": ("cookie-value", EXPIRES)}

    def open_pass(conn, session):
        state["opened"].append(session)
        return state["open_result"]

    def resolve(request):
        if state["principal"] is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        return state["principal"]

    monkeypatch.setattr(operations, "get_db_pool", MagicMock())
    monkeypatch.setattr(operations, "open_pass", open_pass)
    monkeypatch.setattr(operations, "pass_is_valid", lambda conn, token: token in state["passes"])
    monkeypatch.setattr(operations.authenticator, "resolve", resolve)
    return state


def check(client, cookie=None, **headers):
    if cookie is not None:
        client.cookies.set(operations.COOKIE, cookie)
    try:
        return client.get("/auth/operations/check", headers=headers, follow_redirects=False)
    finally:
        client.cookies.clear()


# --- opening the tools -------------------------------------------------------------------------------------------


def test_open_sets_the_cookie_on_each_tool_path_only(test_client, db):
    with signed_in_as(OPERATOR):
        response = test_client.post("/auth/operations")
    assert response.status_code == 204
    assert db["opened"] == [OPERATOR.credential_id]
    cookies = response.headers.get_list("set-cookie")
    assert sorted(c.split("Path=")[1].split(";")[0] for c in cookies) == sorted(operations.PATHS)
    for cookie in cookies:
        assert cookie.startswith(f"{operations.COOKIE}=cookie-value;")
        assert all(flag in cookie for flag in ("HttpOnly", "Secure", "SameSite=strict", "expires="))


def test_open_without_https_drops_the_secure_flag(test_client, db, settings):
    settings.nemesis_url = "http://localhost:7443/"
    with signed_in_as(OPERATOR):
        response = test_client.post("/auth/operations")
    assert all("Secure" not in c for c in response.headers.get_list("set-cookie"))


def test_open_needs_the_permission(test_client, db):
    with signed_in_as(make_principal(*(set(Permission) - {Permission.SYSTEM_OPERATE}))):
        assert test_client.post("/auth/operations").status_code == 403
    assert db["opened"] == []


def test_open_refuses_an_api_token(test_client, db):
    with signed_in_as(make_principal(*Permission, credential=TokenKind.API, credential_id="token-id")):
        response = test_client.post("/auth/operations")
    assert response.status_code == 403
    assert "set-cookie" not in response.headers
    assert db["opened"] == []


def test_open_refuses_a_session_that_has_ended(test_client, db):
    db["open_result"] = None
    with signed_in_as(OPERATOR):
        response = test_client.post("/auth/operations")
    assert response.status_code == 401
    assert "set-cookie" not in response.headers


# --- the proxy's check ---------------------------------------------------------------------------------------------


def test_check_admits_a_valid_pass(test_client, db):
    db["passes"].add("good")
    assert check(test_client, "good").status_code == 204


def test_check_refuses_an_unknown_pass(test_client, db):
    db["passes"].add("good")
    assert check(test_client, "forged").status_code == 401


def test_check_admits_a_bearer_token_with_the_permission(test_client, db):
    db["principal"] = make_principal(*Permission, credential=TokenKind.API, credential_id="t")
    assert check(test_client, Authorization="Bearer nem_x").status_code == 204


@pytest.mark.parametrize(
    "principal",
    [
        make_principal(*(set(Permission) - {Permission.SYSTEM_OPERATE}), credential=TokenKind.API),
        # A token limited to some projects never reaches tools that show all of them
        make_principal(*Permission, credential=TokenKind.API, token_projects=("alpha",)),
    ],
    ids=["no-permission", "project-limited-token"],
)
def test_check_refuses_a_bearer_token_that_may_not_operate(test_client, db, principal):
    db["principal"] = principal
    assert check(test_client, Authorization="Bearer nem_x").status_code == 401


def test_check_refuses_an_invalid_bearer_token_and_other_schemes(test_client, db):
    assert check(test_client, Authorization="Bearer nem_wrong").status_code == 401
    # RabbitMQ's UI sends its own account as Basic credentials: that is not a Nemesis login
    assert check(test_client, Authorization="Basic Z3Vlc3Q6Z3Vlc3Q=").status_code == 401


def test_check_sends_a_browser_without_a_pass_to_the_web_interface(test_client, db):
    response = check(
        test_client,
        **{"X-Forwarded-Uri": "/grafana/d/abc?x=1", "X-Forwarded-Method": "GET", "Sec-Fetch-Mode": "navigate"},
    )
    assert response.status_code == 302
    assert response.headers["location"] == "https://nemesis.example.test/operations?next=/grafana/d/abc%3Fx%3D1"


def test_check_answers_401_to_requests_that_are_not_navigations(test_client, db):
    headers = {"X-Forwarded-Uri": "/grafana/api/search", "X-Forwarded-Method": "GET", "Accept": "application/json"}
    assert check(test_client, **headers).status_code == 401
    post = {"X-Forwarded-Uri": "/grafana/login", "X-Forwarded-Method": "POST", "Sec-Fetch-Mode": "navigate"}
    assert check(test_client, **post).status_code == 401


@pytest.mark.parametrize("uri", ["https://evil.example/grafana", "//evil.example/grafana", "/api/files", "/grafanax"])
def test_check_never_redirects_outside_the_tools(test_client, db, uri):
    headers = {"X-Forwarded-Uri": uri, "X-Forwarded-Method": "GET", "Sec-Fetch-Mode": "navigate"}
    assert check(test_client, **headers).status_code == 401


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("/grafana", "/grafana"),
        ("/llm/ui/?a=b", "/llm/ui/?a=b"),
        ("/hasura/console", "/hasura/console"),
        ("/jaeger/search", "/jaeger/search"),
        ("/prometheus/", None),
        ("/\\evil.example", None),
        ("/grafana/../api/files", None),
        ("grafana/", None),
    ],
)
def test_tool_path(uri, expected):
    assert operations.tool_path(uri) == expected


# --- the store ---------------------------------------------------------------------------------------------------


def fake_conn(rows):
    cursor = MagicMock()
    cursor.fetchone.side_effect = rows
    conn = MagicMock()
    conn.cursor.return_value.__enter__.return_value = cursor
    return conn, cursor


def test_open_pass_stores_only_the_hash_and_replaces_the_sessions_earlier_pass():
    conn, cursor = fake_conn([(EXPIRES,)])
    token, expires_at = operations.open_pass(conn, "s" * 64)
    assert expires_at == EXPIRES
    delete, insert = cursor.execute.call_args_list
    assert "session_sha256 = %s" in delete.args[0] and delete.args[1] == ("s" * 64,)
    assert insert.args[1] == (token_hash(token), "s" * 64)
    assert token not in str(cursor.execute.call_args_list)


def test_open_pass_gives_the_expiry_in_utc():
    """psycopg returns timestamptz in the connection's time zone; set_cookie accepts only UTC."""
    conn, _ = fake_conn([(EXPIRES.astimezone(timezone(timedelta(hours=-5))),)])
    _, expires_at = operations.open_pass(conn, "s" * 64)
    assert expires_at == EXPIRES and expires_at.tzinfo is UTC


def test_open_pass_for_an_ended_session_is_none():
    conn, _ = fake_conn([None])
    assert operations.open_pass(conn, "s" * 64) is None


def test_pass_is_valid_asks_for_the_permission_now():
    conn, cursor = fake_conn([(1,), None])
    assert operations.pass_is_valid(conn, "tok") is True
    assert cursor.execute.call_args.args[1] == (token_hash("tok"), "system:Operate")
    assert operations.pass_is_valid(conn, "tok") is False
