"""web_api.auth.projects, grants and groups, and their routes: who can create, change and staff a project.

What the database decides (which grants are in force, global access grants, tool switches, the grant history) is checked against a real PostgreSQL in tests/test_rls_integration.py.
"""

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from auth_helpers import PLACEHOLDER_PROJECT, make_principal, signed_in_as
from common.auth.permissions import PROJECT_PERMISSIONS, TOOL_PERMISSIONS, Permission
from common.auth.tokens import TokenKind
from common.workspaces import SWITCHES, TOOLS
from fake_db import FakePool
from fastapi import HTTPException
from web_api.auth import access_routes, grants, groups, projects

UID = UUID("00000000-0000-0000-0000-0000000000bb")
GID = UUID("00000000-0000-0000-0000-0000000000cc")
RID = UUID("00000000-0000-0000-0000-0000000000dd")
NOW = datetime(2026, 1, 1, tzinfo=UTC)
PID = uuid4()
FUTURE = datetime.now(UTC) + timedelta(days=30)

ALL_PROJECT = (*PROJECT_PERMISSIONS, *TOOL_PERMISSIONS)
# A Lead of alpha; a Project Manager of alpha (runs it, can't see its data); someone who can only create projects
LEAD = make_principal(*ALL_PROJECT, projects=("alpha",))
PM = make_principal(
    Permission.PROJECT_VIEW,
    Permission.PROJECT_MANAGE_MEMBERS,
    Permission.PROJECT_MANAGE_LIFECYCLE,
    projects=("alpha",),
)
CREATOR = make_principal(Permission.PROJECTS_CREATE, projects=())
ADMIN = make_principal(*Permission, projects=("alpha",))


def conn_for(results):
    pool = FakePool(results)
    with pool.connection() as conn:
        return conn, pool


def project_row(name="alpha", ends_at=FUTURE, raw=90, retained=365, phase="active"):
    """A row of projects._PROJECT_SELECT: project_lifecycle's columns, then members, permissions, access_ends_at."""
    return (
        name,
        PID,
        "",
        NOW,
        ends_at,
        raw,
        retained,
        ends_at + timedelta(days=raw),
        ends_at + timedelta(days=retained),
        phase,
        NOW,
        2,
        ["files:List", "project:View"],
        ends_at,
    )


def test_the_row_helper_matches_the_selected_columns():
    row = projects._project_row(project_row())
    assert set(row) == {*projects._PROJECT_COLUMNS, "members", "permissions", "access_ends_at"}
    assert (row["name"], row["phase"], row["members"], row["permissions"]) == (
        "alpha",
        "active",
        2,
        ["files:List", "project:View"],
    )


# --- projects ------------------------------------------------------------------------------------------------


def test_list_projects_asks_for_the_callers_access_within_the_token_limit():
    token = make_principal(*ALL_PROJECT, projects=("alpha",), credential=TokenKind.API, token_projects=("alpha",))
    conn, pool = conn_for([[project_row()]])
    assert [p["name"] for p in projects.list_projects(conn, token)] == ["alpha"]
    ((sql, params),) = pool.executed
    assert "auth.project_access" in sql
    assert params == {"user": token.user_id, "limit": ["alpha"]}


@pytest.mark.parametrize(
    "call",
    [
        lambda conn: projects.update_project(conn, LEAD, "beta", "x", None, None, None),
        lambda conn: projects.expunge_project(conn, LEAD, "beta", "beta"),
        lambda conn: projects.get_project(conn.cursor(), LEAD, "beta"),
    ],
)
def test_a_project_the_caller_has_no_access_to_is_not_found_and_untouched(call):
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        call(conn)
    assert e.value.status_code == 404
    assert pool.executed == []


def test_a_token_limited_to_projects_cannot_create_one():
    token = make_principal(Permission.PROJECTS_CREATE, credential=TokenKind.API, token_projects=("alpha",))
    with pytest.raises(HTTPException) as e:
        projects.create_project(MagicMock(), token, "beta", "", FUTURE, 90)
    assert e.value.status_code == 403


@pytest.mark.parametrize(
    ("ends_at", "raw", "detail"),
    [
        (datetime.now(UTC) - timedelta(days=1), 90, "must be in the future"),
        # The retained data is kept 365 days, for every project: the rest goes no later
        (FUTURE, 366, "can't be kept for more than 365 days"),
    ],
)
def test_create_project_refuses_dates_that_make_no_sense(ends_at, raw, detail):
    with pytest.raises(HTTPException) as e:
        projects.create_project(MagicMock(), CREATOR, "beta", "", ends_at, raw)
    assert e.value.status_code == 422 and detail in e.value.detail


def test_create_project_takes_a_start_date_before_its_end():
    with pytest.raises(HTTPException) as e:
        projects.create_project(MagicMock(), CREATOR, "beta", "", FUTURE, 90, starts_at=FUTURE + timedelta(days=1))
    assert e.value.status_code == 422 and "after its start date" in e.value.detail
    starts = datetime.now(UTC) + timedelta(days=2)
    conn, pool = conn_for([[], *([[]] * len(SWITCHES)), [project_row("beta")]])
    projects.create_project(conn, CREATOR, "beta", "", FUTURE, 90, starts_at=starts)
    sql, params = pool.executed[0]
    assert "COALESCE(%s, now())" in sql and params[2] == starts


def test_create_project_switches_on_each_tool_unless_it_sends_data_out():
    switches = projects._tool_switches(None)
    assert set(switches) == set(SWITCHES) > set(TOOLS)
    assert switches["assistants"] is False and switches["files"] is True
    # What sends data out is off in a new project unless asked for, except the alert notifications
    assert switches["alerts"] and not switches["secret_validation"] and not switches["mcp_connectors"]
    assert projects._tool_switches({"alerts": False})["alerts"] is False
    assert projects._tool_switches({"assistants": True})["assistants"] is True
    with pytest.raises(HTTPException) as e:
        projects._tool_switches({"nope": True})
    assert e.value.status_code == 422


def test_create_project_stores_its_tool_switches_and_its_first_lead():
    conn, pool = conn_for([[], *([[]] * len(SWITCHES)), [(uuid4(),)], [project_row("beta")]])
    created = projects.create_project(conn, CREATOR, "beta", "", FUTURE, 90, lead=UID)
    assert created["name"] == "beta"
    statements = [" ".join(sql.split()) for sql, _ in pool.executed]
    assert statements[0].startswith("INSERT INTO projects")
    tools = [params for sql, params in pool.executed if "auth.project_tools" in sql]
    assert {(t[1], t[2]) for t in tools} == {(name, tool.default_in_project) for name, tool in SWITCHES.items()}
    lead = next(params for sql, params in pool.executed if "INSERT INTO auth.grants" in sql)
    assert lead["user"] == UID and lead["role"] == "Lead" and lead["kind"] == "project"


def test_a_creator_naming_themself_lead_needs_the_new_projects_data_already():
    """Naming oneself the first Lead is a self-grant: refused (before any grant is written, and the request's
    transaction rolls back the project) unless global access grants already give the creator tool permissions there."""
    conn, pool = conn_for([[], *([[]] * len(SWITCHES)), [("project:View",)]])
    with pytest.raises(HTTPException) as e:
        projects.create_project(conn, CREATOR, "beta", "", FUTURE, 90, lead=CREATOR.user_id)
    assert e.value.status_code == 403 and "your own access" in e.value.detail
    assert not any("INSERT INTO auth.grants" in sql for sql, _ in pool.executed)
    asked = next(params for sql, params in pool.executed if "auth.project_access" in sql)
    assert asked == (CREATOR.user_id, "beta")
    # A global access grant already gives the creator the project's files
    conn, pool = conn_for([[], *([[]] * len(SWITCHES)), [("files:List",)], [(uuid4(),)], [project_row("beta")]])
    assert projects.create_project(conn, CREATOR, "beta", "", FUTURE, 90, lead=CREATOR.user_id)["name"] == "beta"
    assert any("INSERT INTO auth.grants" in sql for sql, _ in pool.executed)


def test_create_project_without_a_lead_grants_nothing():
    conn, pool = conn_for([[], *([[]] * len(SWITCHES)), [project_row("beta")]])
    projects.create_project(conn, CREATOR, "beta", "", FUTURE, 90)
    assert not any("auth.grants" in sql and "INSERT" in sql for sql, _ in pool.executed)


def test_changing_dates_needs_manage_lifecycle_in_the_project():
    viewer = make_principal(Permission.PROJECT_VIEW, Permission.FILES_LIST, projects=("alpha",))
    conn, pool = conn_for([[(1,)], [project_row()]])
    with pytest.raises(HTTPException) as e:
        projects.update_project(conn, viewer, "alpha", "x", None, None, None)
    assert e.value.status_code == 403 and "project:ManageLifecycle" in e.value.detail
    assert not any(sql.startswith("UPDATE") for sql, _ in pool.executed)


@pytest.mark.parametrize("phase", ["expunging_raw", "expunging_retained", "expunged"])
def test_dates_cannot_change_once_the_data_is_being_deleted(phase):
    conn, _ = conn_for([[(1,)], [project_row(phase=phase)]])
    with pytest.raises(HTTPException) as e:
        projects.update_project(conn, PM, "alpha", None, FUTURE, None, None)
    assert e.value.status_code == 409


def test_dates_already_past_need_the_projects_name():
    past = datetime.now(UTC) - timedelta(days=400)
    row = project_row()
    row = (*row[:3], past - timedelta(days=10), *row[4:])
    conn, _ = conn_for([[(1,)], [row]])
    with pytest.raises(HTTPException) as e:
        projects.update_project(conn, PM, "alpha", None, past, 1, None)
    assert e.value.status_code == 422 and "confirm_name" in e.value.detail


@pytest.mark.parametrize("phase", ["active", "retention"])
def test_expunge_now_hands_the_project_to_housekeeping(phase):
    conn, pool = conn_for([[(1,)], [project_row(phase=phase)], [], [project_row(phase="expunging_raw")]])
    assert projects.expunge_project(conn, PM, "alpha", "alpha")["phase"] == "expunging_raw"
    assert any("SET state = 'expunging_raw'" in sql for sql, _ in pool.executed)


def test_expunge_now_needs_the_projects_name():
    conn, _ = conn_for([[(1,)], [project_row()]])
    with pytest.raises(HTTPException) as e:
        projects.expunge_project(conn, PM, "alpha", "Alpha")
    assert e.value.status_code == 422


def test_switching_an_unknown_tool_is_not_found():
    for call in (
        lambda: projects.set_project_tool(MagicMock(), LEAD, "alpha", "nope", True),
        lambda: projects.set_tool(MagicMock(), ADMIN, "nope", True),
    ):
        with pytest.raises(HTTPException) as e:
            call()
        assert e.value.status_code == 404


def test_the_workspaces_list_every_tool_with_its_switch():
    conn, _ = conn_for([[("files", True), ("assistants", False), ("alerts", True)]])
    workspace, outbound = projects.list_tools(conn)
    assert workspace["name"] == "file_triage"
    # Then the external integrations: switches without permissions, off in new projects (but the alerts)
    features = {tool["name"]: tool for tool in outbound["tools"]}
    assert outbound["name"] == "outbound" and outbound["title"] == "External integrations"
    assert set(features) == {"alerts", "secret_validation", "mcp_connectors"}
    assert all(
        f["sends_data_out"] and f["default_in_project"] == (name == "alerts") and f["permissions"] == []
        for name, f in features.items()
    )
    assert features["alerts"]["enabled"] is True and features["mcp_connectors"]["enabled"] is False
    tools = {tool["name"]: tool for tool in workspace["tools"]}
    assert set(tools) == set(TOOLS)
    assert tools["files"]["enabled"] is True and tools["assistants"]["enabled"] is False
    assert tools["findings"]["enabled"] is False  # no row: off
    assert "files:List" in tools["files"]["permissions"] and "files:List" in tools["files"]["read_permissions"]


def test_a_project_lists_and_switches_its_outbound_features():
    conn, pool = conn_for([[], [(name, name == "alerts", True) for name in SWITCHES]])
    lead = make_principal()
    listed = projects.set_project_tool(conn, lead, "alpha", "alerts", True)
    assert pool.executed[0][1] == ("alpha", "alerts", True, lead.user_id)
    by_name = {tool["name"]: tool for tool in listed}
    assert set(by_name) == set(SWITCHES)
    assert by_name["alerts"] == {
        "name": "alerts",
        "title": "Alert notifications",
        "workspace": "outbound",
        "enabled": True,
        "enabled_globally": True,
        "sends_data_out": True,
    }
    with pytest.raises(HTTPException) as e:
        projects.set_project_tool(MagicMock(), make_principal(), "alpha", "telemetry", True)
    assert e.value.status_code == 404


# --- grants --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("starts", "ends", "revoked", "status"),
    [
        (NOW, None, None, "current"),
        (datetime.now(UTC) + timedelta(days=1), None, None, "scheduled"),
        (NOW, NOW + timedelta(days=1), None, "ended"),
        (NOW, None, NOW, "revoked"),
    ],
)
def test_a_grants_status(starts, ends, revoked, status):
    assert grants._status(starts, ends, revoked) == status


def test_a_grant_goes_to_an_account_or_a_group():
    for user_id, group_id in ((None, None), (UID, GID)):
        with pytest.raises(HTTPException) as e:
            grants.create_grant(
                MagicMock(),
                LEAD,
                "alpha",
                user_id=user_id,
                group_id=group_id,
                role_id=RID,
                starts_at=None,
                ends_at=None,
                retention_access=False,
            )
        assert e.value.status_code == 422


def test_a_grant_ends_after_it_starts():
    with pytest.raises(HTTPException) as e:
        grants.create_grant(
            MagicMock(),
            LEAD,
            "alpha",
            user_id=UID,
            group_id=None,
            role_id=RID,
            starts_at=FUTURE,
            ends_at=FUTURE,
            retention_access=False,
        )
    assert e.value.status_code == 422


def new_grant(conn, principal, user_id):
    return grants.create_grant(
        conn,
        principal,
        "alpha",
        user_id=user_id,
        group_id=None,
        role_id=RID,
        starts_at=None,
        ends_at=None,
        retention_access=False,
    )


def test_a_project_manager_cannot_give_themselves_access_to_the_data():
    conn, pool = conn_for([[("active",)], [(1,)], [(1,)]])  # open project, project role, the account exists
    with pytest.raises(HTTPException) as e:
        new_grant(conn, PM, PM.user_id)
    assert e.value.status_code == 403 and "your own access" in e.value.detail
    assert not any("INSERT" in sql for sql, _ in pool.executed)


def test_a_project_manager_cannot_give_a_group_they_belong_to_access_either():
    conn, _ = conn_for([[("active",)], [(1,)], [(1,)], [(1,)]])  # ... and PM is in the group
    with pytest.raises(HTTPException) as e:
        grants.create_grant(
            conn,
            PM,
            "alpha",
            user_id=None,
            group_id=GID,
            role_id=RID,
            starts_at=None,
            ends_at=None,
            retention_access=False,
        )
    assert e.value.status_code == 403


def test_a_lead_can_change_their_own_access():
    grant_id = uuid4()
    row = (
        grant_id,
        "alpha",
        LEAD.user_id,
        "tester",
        "",
        None,
        None,
        RID,
        "Lead",
        NOW,
        None,
        False,
        NOW,
        NOW,
        None,
        None,
    )
    conn, pool = conn_for([[("active",)], [(1,)], [(1,)], [(grant_id,)], [], [row]])
    assert new_grant(conn, LEAD, LEAD.user_id)["subject"]["id"] == LEAD.user_id
    assert any("INSERT INTO auth.grants" in sql for sql, _ in pool.executed)


def test_a_project_manager_gives_others_roles_they_dont_hold():
    grant_id = uuid4()
    row = (grant_id, "alpha", UID, "bob", "Bob", None, None, RID, "Operator", NOW, None, False, NOW, NOW, "pm", None)
    conn, _ = conn_for([[("active",)], [(1,)], [(1,)], [(grant_id,)], [], [row]])
    granted = new_grant(conn, PM, UID)
    assert granted["role"]["name"] == "Operator" and granted["status"] == "current" and not granted["is_global"]


@pytest.mark.parametrize("phase", ["expunging_raw", "expunged"])
def test_no_grants_once_the_data_is_being_deleted(phase):
    conn, _ = conn_for([[(phase,)]])
    with pytest.raises(HTTPException) as e:
        new_grant(conn, PM, UID)
    assert e.value.status_code == 409


def test_only_project_roles_are_granted():
    conn, _ = conn_for([[("active",)], []])
    with pytest.raises(HTTPException) as e:
        new_grant(conn, PM, UID)
    assert e.value.status_code == 422 and "project role" in e.value.detail


def test_a_grant_of_another_project_is_not_found():
    conn, _ = conn_for([[], []])
    with pytest.raises(HTTPException) as e:
        grants.revoke_grant(conn, PM, "alpha", uuid4())
    assert e.value.status_code == 404


def test_history_pages_back_by_event_id():
    conn, pool = conn_for([[]])
    grants.history(conn, "alpha", 50, before=900)
    assert pool.executed[0][1] == {"project": "alpha", "before": 900, "limit": 50}


# --- groups --------------------------------------------------------------------------------------------------


def test_members_of_a_group_that_follows_the_identity_provider_are_not_edited_here():
    conn, pool = conn_for([[(GID, "red", "", "red-team", 3, NOW)]])
    with pytest.raises(HTTPException) as e:
        groups.add_member(conn, GID, UID)
    assert e.value.status_code == 409
    assert len(pool.executed) == 1


def test_sign_in_sets_the_groups_that_follow_the_identity_provider():
    conn, pool = conn_for([[], []])
    with conn.cursor() as cur:
        groups.sync_oidc_groups(cur, UID, ["red-team"])
    leave, join = pool.executed
    assert leave[0].lstrip().startswith("DELETE FROM auth.group_members") and "oidc_group IS NOT NULL" in leave[0]
    assert join[0].lstrip().startswith("INSERT INTO auth.group_members")
    assert leave[1] == join[1] == {"user": UID, "groups": ["red-team"]}


# --- the routes ----------------------------------------------------------------------------------------------


@pytest.fixture
def svc(monkeypatch):
    services = MagicMock()
    for name in ("projects", "grants", "groups"):
        monkeypatch.setattr(access_routes, name, getattr(services, name))
    monkeypatch.setattr(access_routes, "get_db_pool", MagicMock())
    return services


ENDS = FUTURE.isoformat()


def project(**overrides):
    return {**projects._project_row(project_row()), **overrides}


def grant(**overrides):
    return {
        "id": uuid4(),
        "project": "alpha",
        "is_global": False,
        "subject": {"kind": "user", "id": UID, "name": "bob", "display_name": "Bob"},
        "role": {"id": RID, "name": "Operator"},
        "starts_at": NOW,
        "ends_at": None,
        "retention_access": False,
        "status": "current",
        "created_at": NOW,
        "changed_at": NOW,
        "changed_by": "tester",
        "revoked_at": None,
        **overrides,
    }


def test_anyone_signed_in_lists_their_projects(test_client, svc):
    svc.projects.list_projects.return_value = [project()]
    operator = make_principal(Permission.FILES_LIST)
    with signed_in_as(operator):
        response = test_client.get("/projects")
    assert response.status_code == 200 and response.json()[0]["permissions"] == ["files:List", "project:View"]
    assert svc.projects.list_projects.call_args.args[1] is operator


@pytest.mark.parametrize(
    ("method", "url", "body"),
    [
        ("post", "/projects", {"name": "alpha", "ends_at": ENDS}),
        ("post", "/projects/alpha/expunge", {"confirm_name": "alpha"}),
        ("get", "/projects/alpha/grants", None),
        ("post", "/projects/alpha/grants", {"user_id": str(UID), "role_id": str(RID)}),
        ("patch", f"/projects/alpha/grants/{UID}", {"ends_at": None}),
        ("delete", f"/projects/alpha/grants/{UID}", None),
        ("get", "/projects/alpha/history", None),
        ("get", "/projects/alpha/tools", None),
        ("put", "/projects/alpha/tools/files", {"enabled": False}),
        ("get", "/global-project-access", None),
        ("post", "/global-project-access", {"user_id": str(UID), "role_id": str(RID)}),
        ("get", "/global-project-access/history", None),
        ("get", "/people", None),
        ("get", "/groups", None),
        ("post", "/groups", {"name": "red"}),
        ("put", "/tools/files", {"enabled": False}),
    ],
)
def test_managing_access_needs_the_permission(test_client, svc, method, url, body):
    """A Files Operator in alpha (and users:Manage, which manages accounts, not access) can do none of these."""
    operator = make_principal(
        Permission.USERS_MANAGE, project_permissions={"alpha": frozenset({"files:List", "files:Upload"})}
    )
    with signed_in_as(operator):
        response = test_client.request(method, url, json=body)
    assert response.status_code == 403, url
    assert svc.mock_calls == []


def test_a_project_the_caller_has_no_access_to_is_not_found(test_client, svc):
    with signed_in_as(LEAD):
        for method, url in (("get", "/projects/beta/grants"), ("post", "/projects/beta/expunge")):
            response = test_client.request(method, url, json={"confirm_name": "beta"})
            assert response.status_code == 404 and response.json()["detail"] == "Project not found"
    assert svc.mock_calls == []


def test_project_routes_check_the_project_in_the_path_not_the_active_one(test_client, svc):
    svc.grants.list_grants.return_value = [grant()]
    with signed_in_as(make_principal(*ALL_PROJECT, projects=("alpha",), active_project="beta")):
        assert test_client.get("/projects/alpha/grants").status_code == 200


def test_a_token_limited_to_some_projects_cannot_create_projects(test_client, svc):
    token = make_principal(Permission.PROJECTS_CREATE, credential=TokenKind.API, token_projects=("alpha",))
    with signed_in_as(token):
        assert test_client.post("/projects", json={"name": "beta", "ends_at": ENDS}).status_code == 403
    assert svc.mock_calls == []


def test_create_project_uses_the_deployments_retention_unless_told(test_client, svc):
    svc.projects.create_project.return_value = project()
    with signed_in_as(CREATOR):
        body = {"name": "alpha", "description": "first", "ends_at": ENDS, "lead": str(UID), "tools": {"files": False}}
        response = test_client.post("/projects", json=body)
        assert response.status_code == 201
        assert svc.projects.create_project.call_args.args[1:] == (
            CREATOR,
            "alpha",
            "first",
            FUTURE,
            90,
            UID,
            {"files": False},
            None,
        )
        body = {"name": "alpha", "ends_at": ENDS, "raw_retention_days": 365}
        assert test_client.post("/projects", json=body).status_code == 201
        assert svc.projects.create_project.call_args.args[4:6] == (FUTURE, 365)


@pytest.mark.parametrize(
    "body",
    [
        {"name": "alpha"},  # a project always has an end date
        {"name": "alpha", "ends_at": "2030-01-01T00:00:00"},  # no timezone
        {"name": "alpha", "ends_at": ENDS, "raw_retention_days": -1},
        {"name": "alpha", "ends_at": ENDS, "raw_retention_days": 366},
        # Fixed at 365 days, not a choice
        {"name": "alpha", "ends_at": ENDS, "retained_retention_days": 365},
        {"name": "alpha", "ends_at": ENDS, "archived": False},
        {"name": "alpha", "ends_at": ENDS, "lead": "bob"},
    ],
)
def test_create_project_rejects_a_bad_body(test_client, svc, body):
    with signed_in_as(CREATOR):
        assert test_client.post("/projects", json=body).status_code == 422
    svc.projects.create_project.assert_not_called()


@pytest.mark.parametrize("name", ["", " alpha", "alpha ", "a/b", "/", "a" * 256, "\talpha"])
def test_create_project_rejects_names_that_cannot_be_addressed(test_client, svc, name):
    with signed_in_as(CREATOR):
        assert test_client.post("/projects", json={"name": name, "ends_at": ENDS}).status_code == 422
    svc.projects.create_project.assert_not_called()


def test_update_project_passes_everything_on(test_client, svc):
    svc.projects.update_project.return_value = project()
    body = {"ends_at": ENDS, "raw_retention_days": 10, "confirm_name": "alpha"}
    with signed_in_as(PM):
        assert test_client.patch("/projects/alpha", json=body).status_code == 200
        assert svc.projects.update_project.call_args.args[1:] == (PM, "alpha", None, FUTURE, 10, "alpha")
        assert test_client.patch("/projects/alpha", json={"name": "renamed"}).status_code == 422
        assert test_client.patch("/projects/alpha", json={"retained_retention_days": 30}).status_code == 422
        assert test_client.patch("/projects/alpha", json={"created_at": ENDS}).status_code == 422


def test_expunge_route_needs_a_confirmation_and_passes_it_on(test_client, svc):
    svc.projects.expunge_project.return_value = project(phase="expunging_raw")
    with signed_in_as(PM):
        assert test_client.post("/projects/alpha/expunge", json={}).status_code == 422
        response = test_client.post("/projects/alpha/expunge", json={"confirm_name": "alpha"})
    assert response.status_code == 200 and response.json()["phase"] == "expunging_raw"
    assert svc.projects.expunge_project.call_args.args[1:] == (PM, "alpha", "alpha")


def test_there_is_no_route_to_delete_a_project_or_its_members(test_client, svc):
    with signed_in_as(ADMIN):
        assert test_client.delete("/projects/alpha").status_code == 405
        assert test_client.get("/projects/alpha/members").status_code == 404


def test_grant_routes_pass_the_caller_and_the_project_on(test_client, svc):
    svc.grants.create_grant.return_value = grant()
    svc.grants.update_grant.return_value = grant()
    grant_id = uuid4()
    with signed_in_as(PM):
        body = {"user_id": str(UID), "role_id": str(RID), "ends_at": ENDS, "retention_access": True}
        assert test_client.post("/projects/alpha/grants", json=body).status_code == 201
        assert svc.grants.create_grant.call_args.args[1:] == (PM, "alpha")
        assert svc.grants.create_grant.call_args.kwargs == {
            "user_id": UID,
            "group_id": None,
            "role_id": RID,
            "starts_at": None,
            "ends_at": FUTURE,
            "retention_access": True,
        }
        # Only what was sent changes; null ends_at means "until the project ends"
        assert test_client.patch(f"/projects/alpha/grants/{grant_id}", json={"ends_at": None}).status_code == 200
        assert svc.grants.update_grant.call_args.args[1:] == (PM, "alpha", grant_id, {"ends_at": None})
        assert test_client.patch(f"/projects/alpha/grants/{grant_id}", json={"role_id": None}).status_code == 200
        assert svc.grants.update_grant.call_args.args[4] == {}
        assert test_client.delete(f"/projects/alpha/grants/{grant_id}").status_code == 204
        assert svc.grants.revoke_grant.call_args.args[1:] == (PM, "alpha", grant_id)
        assert test_client.post("/projects/alpha/grants", json={"role_id": str(RID), "extra": 1}).status_code == 422


def test_global_grants_are_grants_without_a_project(test_client, svc):
    svc.grants.create_grant.return_value = grant(project=None, is_global=True)
    admin = make_principal(Permission.PROJECTS_MANAGE_GLOBAL_ACCESS, projects=())
    with signed_in_as(admin):
        response = test_client.post("/global-project-access", json={"group_id": str(GID), "role_id": str(RID)})
        assert response.status_code == 201 and response.json()["is_global"] is True
        assert svc.grants.create_grant.call_args.args[1:] == (admin, None)
        assert test_client.get("/global-project-access/history?limit=10").status_code == 200
        assert svc.grants.history.call_args.args[1:] == (None, 10, None)
        assert test_client.get("/global-project-access/history?limit=0").status_code == 422


def test_project_history_needs_project_view_only(test_client, svc):
    svc.grants.history.return_value = []
    with signed_in_as(make_principal(Permission.PROJECT_VIEW, projects=("alpha",))):
        assert test_client.get("/projects/alpha/history?before=5").status_code == 200
    assert svc.grants.history.call_args.args[1:] == ("alpha", 200, 5)


def test_switching_a_tool_in_a_project_needs_manage_tools_there(test_client, svc):
    svc.projects.set_project_tool.return_value = []
    lead = make_principal(Permission.PROJECT_MANAGE_TOOLS, projects=("alpha", PLACEHOLDER_PROJECT))
    with signed_in_as(lead):
        assert test_client.put("/projects/alpha/tools/assistants", json={"enabled": True}).status_code == 200
    assert svc.projects.set_project_tool.call_args.args[1:] == (lead, "alpha", "assistants", True)


def test_group_routes(test_client, svc):
    svc.groups.create_group.return_value = {
        "id": GID,
        "name": "red",
        "description": "",
        "oidc_group": "red-team",
        "members": 0,
        "created_at": NOW,
    }
    svc.groups.update_group.return_value = svc.groups.create_group.return_value
    with signed_in_as(make_principal(Permission.GROUPS_MANAGE, projects=())):
        body = {"name": "red", "oidc_group": "red-team"}
        assert test_client.post("/groups", json=body).status_code == 201
        assert svc.groups.create_group.call_args.args[1:] == ("red", "", "red-team")
        assert test_client.patch(f"/groups/{GID}", json={"oidc_group": None}).status_code == 200
        assert svc.groups.update_group.call_args.args[1:] == (GID, {"oidc_group": None})
        assert test_client.put(f"/groups/{GID}/members/{UID}").status_code == 204
        assert svc.groups.add_member.call_args.args[1:] == (GID, UID)
        assert test_client.delete(f"/groups/{GID}").status_code == 204


def test_people_lists_who_grants_can_be_given_to(test_client, svc):
    svc.projects.list_people.return_value = [
        {"id": UID, "username": "bob", "display_name": "Bob", "kind": "user", "role": "Member", "disabled": False}
    ]
    with signed_in_as(PM):
        response = test_client.get("/people")
    assert response.status_code == 200
    assert set(response.json()[0]) == {"id", "username", "display_name", "kind", "role", "disabled"}


@pytest.mark.parametrize("permission", [Permission.PROJECTS_MANAGE_GLOBAL_ACCESS, Permission.PROJECTS_CREATE])
def test_people_and_groups_are_listed_for_global_grants_and_new_projects_leads(test_client, svc, permission):
    """Those who give global access grants, and those who create a project and name its first Lead, pick the subject
    without managing a project's people (or accounts)."""
    svc.projects.list_people.return_value = []
    svc.groups.list_groups.return_value = []
    with signed_in_as(make_principal(permission, projects=())):
        assert test_client.get("/people").status_code == 200
        assert test_client.get("/people/groups").status_code == 200
    with signed_in_as(make_principal(Permission.USERS_MANAGE, Permission.FILES_LIST)):
        assert test_client.get("/people").status_code == 403
        assert test_client.get("/people/groups").status_code == 403


def test_service_errors_reach_the_caller(test_client, svc):
    svc.grants.revoke_grant.side_effect = HTTPException(status_code=409, detail="The grant is already revoked")
    with signed_in_as(PM):
        response = test_client.delete(f"/projects/alpha/grants/{uuid4()}")
    assert response.status_code == 409 and response.json()["detail"] == "The grant is already revoked"


# --- expunges that need attention ----------------------------------------------------------------------------


def test_expunge_problems_say_what_is_late_or_failing():
    late = datetime.now(UTC) - timedelta(days=3)
    recent = datetime.now(UTC) - timedelta(hours=1)
    conn, pool = conn_for(
        [
            [
                ("alpha", PID, "raw", late, 0, None),  # housekeeping never ran it
                ("beta", PID, "retained", recent, 12, "StepIncomplete"),  # due an hour ago, failing
            ]
        ]
    )
    alpha, beta = projects.expunge_problems(conn)
    assert alpha == {
        "project": "alpha",
        "project_id": PID,
        "stage": "raw",
        "due_at": late,
        "attempts": 0,
        "last_error_class": None,
        "overdue": True,
        "failing": False,
    }
    assert beta["overdue"] is False and beta["failing"] is True and beta["last_error_class"] == "StepIncomplete"
    sql, params = pool.executed[0]
    assert params == {"attempts": 12, "overdue": timedelta(hours=24)}
    # Only stages still due, not yet verified, and either failing or a day late
    assert "verified_at IS NULL" in sql and "project_expunge_runs" in sql


def test_expunge_problems_are_empty_when_all_is_well():
    conn, _ = conn_for([[]])
    assert projects.expunge_problems(conn) == []


def test_expunge_problems_need_system_read(test_client, monkeypatch):
    monkeypatch.setattr(access_routes, "get_db_pool", lambda: FakePool([[]]))
    with signed_in_as(make_principal(Permission.PROJECT_VIEW)):
        assert test_client.get("/system/project-expunges").status_code == 403
    with signed_in_as(make_principal(Permission.SYSTEM_READ)):
        response = test_client.get("/system/project-expunges")
    assert response.status_code == 200 and response.json() == []
