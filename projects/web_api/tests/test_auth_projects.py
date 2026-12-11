"""web_api.auth.projects and its routes: who can create, change and staff a project."""

from datetime import UTC, datetime
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from auth_helpers import ADMIN, make_principal, signed_in_as
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind
from fake_db import FakePool
from fastapi import HTTPException
from psycopg.errors import ForeignKeyViolation, RestrictViolation, UniqueViolation
from web_api.auth import projects, routes

UID = UUID("00000000-0000-0000-0000-0000000000bb")
NOW = datetime(2026, 1, 1, tzinfo=UTC)
MANAGER = make_principal(Permission.PROJECTS_MANAGE, Permission.PROJECTS_ACCESS_ALL)
# projects:Manage without projects:AccessAll, which no role can hold: the functions still keep to the caller's projects
LEAD = make_principal(Permission.PROJECTS_MANAGE)
SET_CALLER: list = [()]  # the result of naming the caller, which every function does first


def conn_for(results):
    pool = FakePool(results)
    with pool.connection() as conn:
        return conn, pool


def sql_of(pool):
    return [" ".join(sql.split()) for sql, _ in pool.executed]


def project_row(name="alpha", description="", archived=False, members=0):
    return (name, description, archived, NOW, members, False)


class Refusing:
    """A cursor whose Nth statement fails with ERROR; the earlier ones return RESULTS in order."""

    def __init__(self, results, error):
        self.results, self.error, self.executed = list(results), error, []

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.executed.append(sql)
        if not self.results:
            raise self.error()
        self.current = list(self.results.pop(0))

    def fetchone(self):
        return self.current.pop(0) if self.current else None


# --- the service ---------------------------------------------------------------------------------------------


def test_every_function_asks_the_database_which_projects_are_the_callers():
    """One rule (auth.current_projects()), asked as the caller: nothing here decides access on its own."""
    conn, pool = conn_for([SET_CALLER, [project_row(), project_row("beta", archived=True)]])
    listed = projects.list_projects(conn, LEAD)
    assert [p["name"] for p in listed] == ["alpha", "beta"]
    statements = sql_of(pool)
    assert "set_config('nemesis.user_id'" in statements[0]
    assert pool.executed[0][1] == (str(LEAD.user_id), "")
    assert "WHERE p.name = ANY (auth.current_projects())" in statements[1]


def test_an_api_tokens_project_limit_is_passed_on():
    token = make_principal(Permission.PROJECTS_MANAGE, credential=TokenKind.API, token_projects=("alpha",))
    conn, pool = conn_for([SET_CALLER, []])
    projects.list_projects(conn, token)
    assert pool.executed[0][1] == (str(token.user_id), '["alpha"]')


@pytest.mark.parametrize(
    "call",
    [
        lambda conn: projects.update_project(conn, LEAD, "beta", "x", None),
        lambda conn: projects.delete_project(conn, LEAD, "beta"),
        lambda conn: projects.list_members(conn, LEAD, "beta"),
        lambda conn: projects.add_member(conn, LEAD, "beta", UID),
        lambda conn: projects.remove_member(conn, LEAD, "beta", UID),
    ],
)
def test_a_project_the_caller_cannot_reach_is_not_found_and_untouched(call):
    conn, pool = conn_for([SET_CALLER, []])  # the lookup, filtered by the caller's projects, finds nothing
    with pytest.raises(HTTPException) as e:
        call(conn)
    assert e.value.status_code == 404
    assert len(pool.executed) == 2  # nothing ran after the lookup


def test_create_project_with_access_to_every_project_adds_no_member():
    conn, pool = conn_for([SET_CALLER, [], [project_row()]])
    assert projects.create_project(conn, MANAGER, "alpha", "first")["name"] == "alpha"
    statements = sql_of(pool)
    assert statements[1].startswith("INSERT INTO projects") and pool.executed[1][1] == ("alpha", "first", None)
    assert not any("project_members (project, user_id)" in s and s.startswith("INSERT") for s in statements)


def test_create_project_is_refused_to_a_caller_who_does_not_see_every_project():
    """A taken name would answer 409 and tell them the names of projects that aren't theirs."""
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        projects.create_project(conn, LEAD, "someone-elses", "")
    assert e.value.status_code == 403 and pool.executed == []


def test_create_project_with_a_taken_name_is_a_conflict():
    conn = Refusing([SET_CALLER], UniqueViolation)
    with pytest.raises(HTTPException) as e:
        projects.create_project(conn, MANAGER, "alpha", "")
    assert e.value.status_code == 409


def test_a_token_limited_to_projects_cannot_create_one():
    token = make_principal(Permission.PROJECTS_MANAGE, credential=TokenKind.API, token_projects=("alpha",))
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        projects.create_project(conn, token, "beta", "")
    assert e.value.status_code == 403 and pool.executed == []


def test_update_project_changes_only_what_was_given():
    conn, pool = conn_for([SET_CALLER, [project_row()], [], [project_row(archived=True)]])
    assert projects.update_project(conn, MANAGER, "alpha", None, True)["archived"] is True
    assert pool.executed[2][1] == (None, True, False, None, "alpha")
    assert "COALESCE(%s, description)" in sql_of(pool)[2]


@pytest.mark.parametrize("error", [ForeignKeyViolation, RestrictViolation])
def test_a_project_that_holds_data_cannot_be_deleted(error):
    conn = Refusing([SET_CALLER, [project_row()]], error)
    with pytest.raises(HTTPException) as e:
        projects.delete_project(conn, MANAGER, "alpha")
    assert e.value.status_code == 409 and "archive" in e.value.detail


def test_delete_an_empty_project():
    conn, pool = conn_for([SET_CALLER, [project_row()], []])
    projects.delete_project(conn, MANAGER, "alpha")
    assert sql_of(pool)[2] == "DELETE FROM projects WHERE name = %s"


def test_list_members_has_no_credentials_in_it():
    person = (UID, "bob", "Bob", "user", "Operator", False, False, NOW)
    conn, pool = conn_for([SET_CALLER, [project_row()], [person]])
    assert projects.list_members(conn, MANAGER, "alpha") == [
        {
            "id": UID,
            "username": "bob",
            "display_name": "Bob",
            "kind": "user",
            "role": "Operator",
            "disabled": False,
            "all_projects": False,
            "added_at": NOW,
        }
    ]
    assert "password" not in sql_of(pool)[2] and "email" not in sql_of(pool)[2]


def test_add_member_twice_is_not_an_error():
    conn, pool = conn_for([SET_CALLER, [project_row()], []])
    projects.add_member(conn, MANAGER, "alpha", UID)
    assert "ON CONFLICT DO NOTHING" in sql_of(pool)[2] and pool.executed[2][1] == ("alpha", UID)


def test_add_member_who_does_not_exist_is_404():
    conn = Refusing([SET_CALLER, [project_row()]], ForeignKeyViolation)
    with pytest.raises(HTTPException) as e:
        projects.add_member(conn, MANAGER, "alpha", UID)
    assert e.value.status_code == 404 and e.value.detail == "User not found"


def test_remove_member():
    conn, pool = conn_for([SET_CALLER, [project_row()], [("deleted",)]])
    projects.remove_member(conn, MANAGER, "alpha", UID)
    assert pool.executed[2][1] == ("alpha", UID)


def test_remove_someone_who_is_not_a_member_is_404():
    conn, _ = conn_for([SET_CALLER, [project_row()], []])
    with pytest.raises(HTTPException) as e:
        projects.remove_member(conn, MANAGER, "alpha", UID)
    assert e.value.status_code == 404


# --- the routes ----------------------------------------------------------------------------------------------


@pytest.fixture
def svc(monkeypatch):
    service = MagicMock()
    monkeypatch.setattr(routes, "projects", service)
    monkeypatch.setattr(routes, "get_db_pool", MagicMock())
    return service


def project(**overrides):
    return {"name": "alpha", "description": "", "archived": False, "created_at": NOW, "members": 0, **overrides}


def test_anyone_signed_in_lists_their_projects(test_client, svc):
    svc.list_projects.return_value = [project()]
    operator = make_principal(Permission.FILES_READ)
    with signed_in_as(operator):
        response = test_client.get("/projects")
    assert response.status_code == 200 and response.json()[0]["name"] == "alpha"
    assert svc.list_projects.call_args.args[1] is operator


@pytest.mark.parametrize(
    "method, url, body",
    [
        ("post", "/projects", {"name": "alpha"}),
        ("patch", "/projects/alpha", {"archived": True}),
        ("delete", "/projects/alpha", None),
        ("get", "/projects/alpha/members", None),
        ("put", f"/projects/alpha/members/{UID}", None),
        ("delete", f"/projects/alpha/members/{UID}", None),
        ("get", "/people", None),
    ],
)
def test_managing_projects_needs_the_permission(test_client, svc, method, url, body):
    with signed_in_as(make_principal(Permission.FILES_READ, Permission.USERS_MANAGE)):
        response = test_client.request(method, url, json=body)
    assert response.status_code == 403
    assert svc.mock_calls == []


def test_a_token_limited_to_some_projects_cannot_manage_projects(test_client, svc):
    """projects:Manage reaches every project, so a project-limited token can't use it."""
    token = make_principal(
        Permission.PROJECTS_MANAGE, Permission.PROJECTS_ACCESS_ALL, credential=TokenKind.API, token_projects=("alpha",)
    )
    with signed_in_as(token):
        assert test_client.post("/projects", json={"name": "beta"}).status_code == 403
        assert test_client.put(f"/projects/alpha/members/{UID}").status_code == 403
    assert svc.mock_calls == []


def test_create_project(test_client, svc):
    svc.create_project.return_value = project(description="first")
    with signed_in_as(MANAGER):
        response = test_client.post("/projects", json={"name": "alpha", "description": "first"})
    assert response.status_code == 201 and response.json()["description"] == "first"
    assert svc.create_project.call_args.args[1:] == (MANAGER, "alpha", "first")


@pytest.mark.parametrize("name", ["", " alpha", "alpha ", "a/b", "/", "a" * 256, "\talpha"])
def test_create_project_rejects_names_that_cannot_be_addressed(test_client, svc, name):
    with signed_in_as(ADMIN):
        assert test_client.post("/projects", json={"name": name}).status_code == 422
    svc.create_project.assert_not_called()


def test_a_project_name_may_hold_spaces_and_dots(test_client, svc):
    svc.create_project.return_value = project(name="Client A - 2026.1")
    with signed_in_as(ADMIN):
        assert test_client.post("/projects", json={"name": "Client A - 2026.1"}).status_code == 201
        svc.update_project.return_value = project(name="Client A - 2026.1", archived=True)
        response = test_client.patch("/projects/Client A - 2026.1", json={"archived": True})
    assert response.status_code == 200
    assert svc.update_project.call_args.args[1:] == (ADMIN, "Client A - 2026.1", None, True)


def test_update_project_rejects_unknown_fields(test_client, svc):
    with signed_in_as(ADMIN):
        assert test_client.patch("/projects/alpha", json={"name": "renamed"}).status_code == 422
    svc.update_project.assert_not_called()


def test_membership_routes_pass_the_caller_on(test_client, svc):
    with signed_in_as(LEAD):
        assert test_client.put(f"/projects/alpha/members/{UID}").status_code == 204
        assert test_client.delete(f"/projects/alpha/members/{UID}").status_code == 204
        assert test_client.put("/projects/alpha/members/not-a-uuid").status_code == 422
    assert svc.add_member.call_args.args[1:] == (LEAD, "alpha", UID)
    assert svc.remove_member.call_args.args[1:] == (LEAD, "alpha", UID)


def test_service_errors_reach_the_caller(test_client, svc):
    svc.delete_project.side_effect = HTTPException(status_code=404, detail="Project not found")
    with signed_in_as(LEAD):
        response = test_client.delete("/projects/beta")
    assert response.status_code == 404 and response.json()["detail"] == "Project not found"


def test_people_lists_who_can_be_assigned(test_client, svc):
    svc.list_people.return_value = [
        {
            "id": UID,
            "username": "bob",
            "display_name": "Bob",
            "kind": "user",
            "role": "Operator",
            "disabled": False,
            "all_projects": False,
        }
    ]
    with signed_in_as(LEAD):
        response = test_client.get("/people")
    assert response.status_code == 200
    assert set(response.json()[0]) == {"id", "username", "display_name", "kind", "role", "disabled", "all_projects"}


@pytest.mark.parametrize("enabled", [True, False])
def test_project_alert_destination_is_write_only(test_client, svc, monkeypatch, enabled):
    from common.project_alerts import Policy

    token = "example-secret-abcdef"
    monkeypatch.setattr(routes, "get_project_alert_policy", lambda: Policy(("discord",) if enabled else (), {}))
    svc.create_project.return_value = project(alert_destination_configured=True)
    destination = {"provider": "discord", "mode": "webhook", "fields": {"webhook_id": "1234", "token": token}}
    with signed_in_as(MANAGER):
        response = test_client.post("/projects", json={"name": "alpha", "alert_destination": destination})
        invalid = test_client.patch("/projects/alpha", json={"alert_destination": {token: token}})
    assert invalid.status_code == 422
    assert token not in invalid.text
    assert token not in response.text
    assert response.status_code == (201 if enabled else 422)
    if enabled:
        assert response.json()["alert_destination_configured"]
        assert "alert_destination" not in response.json()
        assert svc.create_project.call_args.kwargs["alert_apprise_url"] == f"discord://1234/{token}?footer=no"
    else:
        svc.create_project.assert_not_called()


def test_patch_project_can_clear_alert_destination(test_client, svc):
    svc.update_project.return_value = project()
    with signed_in_as(MANAGER):
        response = test_client.patch("/projects/alpha", json={"alert_destination": None})
    assert response.status_code == 200
    assert svc.update_project.call_args.kwargs == {"update_alert_destination": True, "alert_apprise_url": None}
