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
from psycopg.errors import UniqueViolation
from web_api.auth import access_routes, grants, groups, projects

UID = UUID("00000000-0000-0000-0000-0000000000bb")
GID = UUID("00000000-0000-0000-0000-0000000000cc")
RID = UUID("00000000-0000-0000-0000-0000000000dd")
NOW = datetime(2026, 1, 1, tzinfo=UTC)
PID = UUID("00000000-0000-0000-0000-0000000a1fa0")
ALPHA = PID  # project_row's project
BETA = UUID("00000000-0000-0000-0000-00000000be7a")
FUTURE = datetime.now(UTC) + timedelta(days=30)

ALL_PROJECT = (*PROJECT_PERMISSIONS, *TOOL_PERMISSIONS)
# A Lead of alpha; a Pm of alpha (runs it, can't see its data or delete it); someone who can only create projects
LEAD = make_principal(*ALL_PROJECT, projects=(ALPHA,))
PM = make_principal(
    Permission.PROJECT_VIEW,
    Permission.PROJECT_MANAGE_MEMBERS,
    Permission.PROJECT_MANAGE_DATES,
    Permission.PROJECT_MANAGE_TOOLS,
    projects=(ALPHA,),
)
CREATOR = make_principal(Permission.PROJECTS_CREATE, projects=())
ADMIN = make_principal(*Permission, projects=(ALPHA,))


def conn_for(results):
    pool = FakePool(results)
    with pool.connection() as conn:
        return conn, pool


def project_row(name="alpha", ends_at=FUTURE, raw=90, retained=365, phase="active"):
    """A row of projects._PROJECT_SELECT: project_lifecycle's columns, then members, permissions, access_ends_at and
    whether it has its own alert destination."""
    return (
        PID,
        name,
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
        False,
    )


def test_the_row_helper_matches_the_selected_columns():
    row = projects._project_row(project_row())
    assert set(row) == {
        *projects._PROJECT_COLUMNS,
        "members",
        "permissions",
        "access_ends_at",
        "alert_destination_configured",
    }
    assert (row["name"], row["phase"], row["members"], row["permissions"]) == (
        "alpha",
        "active",
        2,
        ["files:List", "project:View"],
    )


# --- projects ------------------------------------------------------------------------------------------------


def test_list_projects_asks_for_the_callers_access_within_the_token_limit():
    token = make_principal(*ALL_PROJECT, projects=(ALPHA,), credential=TokenKind.API, token_project_ids=(ALPHA,))
    conn, pool = conn_for([[project_row()]])
    assert [p["name"] for p in projects.list_projects(conn, token)] == ["alpha"]
    ((sql, params),) = pool.executed
    assert "auth.project_access" in sql
    assert params == {
        "name": None, "user": token.user_id, "limit": [ALPHA], "all": False, "closed": False, "open": ["active", "retention"],
    }  # fmt: skip


@pytest.mark.parametrize(
    "call",
    [
        lambda conn: projects.update_project(conn, LEAD, BETA, "x", None, None, None),
        lambda conn: projects.expunge_project(conn, LEAD, BETA, "beta"),
        lambda conn: projects.get_project(conn.cursor(), LEAD, BETA),
    ],
)
def test_a_project_the_caller_has_no_access_to_is_not_found_and_untouched(call):
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        call(conn)
    assert e.value.status_code == 404
    assert pool.executed == []


def test_a_token_limited_to_projects_cannot_create_one():
    token = make_principal(Permission.PROJECTS_CREATE, credential=TokenKind.API, token_project_ids=(ALPHA,))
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
    conn, pool = conn_for([[(PID,)], *([[]] * len(SWITCHES)), [project_row("beta")]])
    projects.create_project(conn, CREATOR, "beta", "", FUTURE, 90, starts_at=starts)
    sql, params = pool.executed[0]
    assert "COALESCE(%s, now())" in sql and params[2] == starts


def test_create_project_switches_on_each_tool_unless_it_sends_data_out():
    switches = projects._tool_switches(None)
    assert set(switches) == set(SWITCHES) > set(TOOLS)
    assert switches["assistants"] is False and switches["files"] is True
    # What sends data out is off in a new project unless asked for, the alert notifications included
    assert not switches["alerts"] and not switches["secret_validation"] and not switches["mcp_connectors"]
    assert projects._tool_switches({"alerts": True})["alerts"] is True
    assert projects._tool_switches({"assistants": True})["assistants"] is True
    with pytest.raises(HTTPException) as e:
        projects._tool_switches({"nope": True})
    assert e.value.status_code == 422


def test_create_project_stores_its_tool_switches_and_its_first_lead():
    conn, pool = conn_for([[(PID,)], *([[]] * len(SWITCHES)), [(uuid4(),)], [project_row("beta")]])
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
    conn, pool = conn_for([[(PID,)], *([[]] * len(SWITCHES)), [("project:View",)]])
    with pytest.raises(HTTPException) as e:
        projects.create_project(conn, CREATOR, "beta", "", FUTURE, 90, lead=CREATOR.user_id)
    assert e.value.status_code == 403 and "your own access" in e.value.detail
    assert not any("INSERT INTO auth.grants" in sql for sql, _ in pool.executed)
    asked = next(params for sql, params in pool.executed if "auth.project_access" in sql)
    assert asked == (CREATOR.user_id, PID)
    # A global access grant already gives the creator the project's files
    conn, pool = conn_for([[(PID,)], *([[]] * len(SWITCHES)), [("files:List",)], [(uuid4(),)], [project_row("beta")]])
    assert projects.create_project(conn, CREATOR, "beta", "", FUTURE, 90, lead=CREATOR.user_id)["name"] == "beta"
    assert any("INSERT INTO auth.grants" in sql for sql, _ in pool.executed)


def test_create_project_without_a_lead_grants_nothing():
    conn, pool = conn_for([[(PID,)], *([[]] * len(SWITCHES)), [project_row("beta")]])
    projects.create_project(conn, CREATOR, "beta", "", FUTURE, 90)
    assert not any("auth.grants" in sql and "INSERT" in sql for sql, _ in pool.executed)


def test_changing_dates_needs_manage_dates_in_the_project():
    viewer = make_principal(Permission.PROJECT_VIEW, Permission.FILES_LIST, projects=(ALPHA,))
    conn, pool = conn_for([[(1,)], [project_row()]])
    with pytest.raises(HTTPException) as e:
        projects.update_project(conn, viewer, ALPHA, "x", None, None, None)
    assert e.value.status_code == 403 and "project:ManageDates" in e.value.detail
    assert not any(sql.startswith("UPDATE") for sql, _ in pool.executed)


def test_renaming_needs_manage_dates_and_a_free_name():
    viewer = make_principal(Permission.PROJECT_VIEW, Permission.FILES_LIST, projects=(ALPHA,))
    conn, pool = conn_for([[(1,)], [project_row()]])
    with pytest.raises(HTTPException) as e:
        projects.update_project(conn, viewer, ALPHA, None, None, None, None, name="renamed")
    assert e.value.status_code == 403
    assert not any(sql.startswith("UPDATE") for sql, _ in pool.executed)
    conn, pool = conn_for([[(1,)], [project_row()], [], [project_row("renamed")]])
    assert projects.update_project(conn, PM, ALPHA, None, None, None, None, name="renamed")["name"] == "renamed"
    sql, params = next((sql, params) for sql, params in pool.executed if sql.startswith("UPDATE projects"))
    assert "name = COALESCE(%s, name)" in sql and params == ("renamed", None, None, None, None, ALPHA)


def test_renaming_to_a_name_another_project_has_is_a_conflict():
    conn, pool = conn_for([[(1,)], [project_row()]])
    real_execute = pool.cursor_obj.execute

    def execute(sql, params=None):
        if sql.startswith("UPDATE projects"):
            raise UniqueViolation("duplicate key value violates unique constraint")
        return real_execute(sql, params)

    pool.cursor_obj.execute = execute
    with pytest.raises(HTTPException) as e:
        projects.update_project(conn, PM, ALPHA, None, None, None, None, name="Beta")
    assert e.value.status_code == 409


def test_list_projects_finds_a_project_by_its_name_any_case():
    conn, pool = conn_for([[project_row()]])
    projects.list_projects(conn, LEAD, name="ALPHA")
    ((sql, params),) = pool.executed
    assert "lower(p.name) = lower(%(name)s::text)" in sql and params["name"] == "ALPHA"


def test_the_projects_route_takes_a_name_to_resolve(test_client, svc):
    svc.projects.list_projects.return_value = [project()]
    with signed_in_as(LEAD):
        response = test_client.get("/projects?name=Alpha")
    assert response.status_code == 200 and response.json()[0]["id"] == str(ALPHA)
    assert svc.projects.list_projects.call_args.kwargs == {"include_closed": False, "name": "Alpha"}


@pytest.mark.parametrize("phase", ["expunging_raw", "expunging_retained", "expunged"])
def test_dates_cannot_change_once_the_data_is_being_deleted(phase):
    conn, _ = conn_for([[(1,)], [project_row(phase=phase)]])
    with pytest.raises(HTTPException) as e:
        projects.update_project(conn, PM, ALPHA, None, FUTURE, None, None)
    assert e.value.status_code == 409


def test_dates_already_past_need_the_projects_name():
    past = datetime.now(UTC) - timedelta(days=400)
    row = project_row()
    row = (*row[:3], past - timedelta(days=10), *row[4:])
    conn, _ = conn_for([[(1,)], [row]])
    with pytest.raises(HTTPException) as e:
        projects.update_project(conn, LEAD, ALPHA, None, past, 1, None)
    assert e.value.status_code == 422 and "confirm_name" in e.value.detail


@pytest.mark.parametrize(
    ("ends_in", "retention"),
    [(5, 0), (10, None), (None, 30), (20, 60)],  # no retention; sooner end; shorter retention; sooner on the whole
)
def test_bringing_the_datas_deletion_forward_needs_delete_data(ends_in, retention):
    """The project ends in 30 days and keeps its data 90 more (project_row): anything deleting it sooner is as
    destructive as deleting it now, given time."""
    ends_at = None if ends_in is None else NOW + timedelta(days=ends_in)
    conn, pool = conn_for([[(1,)], [project_row()]])
    with pytest.raises(HTTPException) as e:
        projects.update_project(conn, PM, ALPHA, None, ends_at, retention, "alpha")
    assert e.value.status_code == 403 and "project:DeleteData" in e.value.detail
    assert not any(sql.startswith("UPDATE") for sql, _ in pool.executed)


@pytest.mark.parametrize(
    ("ends_in", "retention"),
    [(60, None), (None, 120), (10, 120), (None, None)],  # later end; longer retention; same day or later; no change
)
def test_dates_that_keep_the_data_as_long_or_longer_need_only_manage_dates(ends_in, retention):
    ends_at = None if ends_in is None else FUTURE + timedelta(days=ends_in - 30)
    conn, pool = conn_for([[(1,)], [project_row()], [], [project_row()]])
    projects.update_project(conn, PM, ALPHA, "new description", ends_at, retention, None)
    assert any(sql.startswith("UPDATE projects") for sql, _ in pool.executed)


def test_the_start_date_moves_like_the_end_date():
    starts = NOW - timedelta(days=5)
    conn, pool = conn_for([[(1,)], [project_row()], [], [project_row()]])
    projects.update_project(conn, PM, ALPHA, None, None, None, None, starts_at=starts)
    sql, params = next((sql, params) for sql, params in pool.executed if sql.startswith("UPDATE projects"))
    assert "starts_at = COALESCE(%s, starts_at)" in sql
    assert params == (None, None, starts, None, None, ALPHA)


@pytest.mark.parametrize(
    ("starts_at", "ends_at"),
    [
        (FUTURE, None),  # the new start at the stored end
        (FUTURE + timedelta(days=1), None),  # after it
        (FUTURE + timedelta(days=10), FUTURE + timedelta(days=5)),  # both new, the end first
        (None, NOW),  # a new end at the stored start
    ],
)
def test_the_end_date_stays_after_the_start_date(starts_at, ends_at):
    conn, pool = conn_for([[(1,)], [project_row()]])
    with pytest.raises(HTTPException) as e:
        projects.update_project(conn, PM, ALPHA, None, ends_at, None, None, starts_at=starts_at)
    assert e.value.status_code == 422 and "after its start date" in e.value.detail
    assert not any(sql.startswith("UPDATE") for sql, _ in pool.executed)


def test_both_dates_move_together_past_the_old_end():
    starts, ends = FUTURE + timedelta(days=10), FUTURE + timedelta(days=40)
    conn, pool = conn_for([[(1,)], [project_row()], [], [project_row()]])
    projects.update_project(conn, PM, ALPHA, None, ends, None, None, starts_at=starts)
    assert [params for sql, params in pool.executed if sql.startswith("UPDATE projects")] == [
        (None, None, starts, ends, None, ALPHA)
    ]


@pytest.mark.parametrize("phase", ["expunging_raw", "expunging_retained", "expunged"])
def test_the_start_date_cannot_change_once_the_data_is_being_deleted(phase):
    conn, pool = conn_for([[(1,)], [project_row(phase=phase)]])
    with pytest.raises(HTTPException) as e:
        projects.update_project(conn, PM, ALPHA, None, None, None, None, starts_at=NOW - timedelta(days=1))
    assert e.value.status_code == 409
    assert not any(sql.startswith("UPDATE") for sql, _ in pool.executed)


def test_a_new_start_alone_needs_no_confirmation_when_the_dates_are_past():
    # Due for deletion already, not yet claimed by housekeeping: the start changes nothing about that
    past = datetime.now(UTC) - timedelta(days=400)
    row = project_row(ends_at=past, raw=1, phase="retention")
    row = (*row[:3], past - timedelta(days=10), *row[4:])
    conn, pool = conn_for([[(1,)], [row], [], [row]])
    projects.update_project(conn, PM, ALPHA, None, None, None, None, starts_at=past - timedelta(days=20))
    assert any(sql.startswith("UPDATE projects") for sql, _ in pool.executed)


@pytest.mark.parametrize("phase", ["active", "retention"])
def test_expunge_now_hands_the_project_to_housekeeping(phase):
    conn, pool = conn_for([[(1,)], [project_row(phase=phase)], [], [project_row(phase="expunging_raw")]])
    assert projects.expunge_project(conn, PM, ALPHA, "alpha")["phase"] == "expunging_raw"
    assert any("SET state = 'expunging_raw'" in sql for sql, _ in pool.executed)


def test_expunge_now_needs_the_projects_name():
    conn, _ = conn_for([[(1,)], [project_row()]])
    with pytest.raises(HTTPException) as e:
        projects.expunge_project(conn, PM, ALPHA, "Alpha")
    assert e.value.status_code == 422


def test_switching_an_unknown_tool_is_not_found():
    for call in (
        lambda: projects.set_project_tool(MagicMock(), LEAD, ALPHA, "nope", True),
        lambda: projects.set_tool(MagicMock(), ADMIN, "nope", True),
    ):
        with pytest.raises(HTTPException) as e:
            call()
        assert e.value.status_code == 404


def test_the_workspaces_list_every_tool_with_its_switch():
    conn, _ = conn_for([[("files", True), ("assistants", False), ("alerts", True)]])
    workspace, outbound = projects.list_tools(conn)
    assert workspace["name"] == "file_triage"
    # Then the external integrations: switches without permissions, off in new projects
    features = {tool["name"]: tool for tool in outbound["tools"]}
    assert outbound["name"] == "outbound" and outbound["title"] == "External integrations"
    assert set(features) == {"alerts", "secret_validation", "mcp_connectors"}
    assert all(
        f["sends_data_out"] and not f["default_in_project"] and f["permissions"] == [] for f in features.values()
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
    listed = projects.set_project_tool(conn, lead, ALPHA, "alerts", True)
    assert pool.executed[0][1] == (ALPHA, "alerts", True, lead.user_id)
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
        projects.set_project_tool(MagicMock(), make_principal(), ALPHA, "telemetry", True)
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
                ALPHA,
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
            ALPHA,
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
        ALPHA,
        user_id=user_id,
        group_id=None,
        role_id=RID,
        starts_at=None,
        ends_at=None,
        retention_access=False,
    )


# project_lifecycle's phase, ends_at and raw_expunge_at for a project still being worked on
OPEN = ("active", FUTURE, FUTURE + timedelta(days=90))
# A project role's name and permissions, as grants._role_of_kind reads them
ROLE = ("Operator", ["files:List", "project:View"])


def test_a_project_manager_cannot_give_themselves_access_to_the_data():
    conn, pool = conn_for([[OPEN], [ROLE], [(1,)]])  # open project, project role, the account exists
    with pytest.raises(HTTPException) as e:
        new_grant(conn, PM, PM.user_id)
    assert e.value.status_code == 403 and "your own access" in e.value.detail
    assert not any("INSERT" in sql for sql, _ in pool.executed)


def test_a_project_manager_cannot_give_a_group_they_belong_to_access_either():
    conn, _ = conn_for([[OPEN], [ROLE], [(1,)], [(1,)]])  # ... and PM is in the group
    with pytest.raises(HTTPException) as e:
        grants.create_grant(
            conn,
            PM,
            ALPHA,
            user_id=None,
            group_id=GID,
            role_id=RID,
            starts_at=None,
            ends_at=None,
            retention_access=False,
        )
    assert e.value.status_code == 403


def test_a_project_manager_cannot_change_their_own_grant_either():
    grant_id = uuid4()
    own = (
        grant_id, ALPHA, "alpha", PM.user_id, "pm", "", None, None, RID, "Pm", NOW - timedelta(days=1), None,
        False, NOW, NOW, "admin", None, "project",
    )  # fmt: skip
    conn, pool = conn_for([[(1,)], [own], [OPEN]])  # the lock, the grant, the open project
    with pytest.raises(HTTPException) as e:
        grants.update_grant(conn, PM, ALPHA, grant_id, {"role_id": uuid4()})
    assert e.value.status_code == 403 and "your own access" in e.value.detail
    assert not any("UPDATE auth.grants" in sql for sql, _ in pool.executed)


def test_a_lead_can_change_their_own_access():
    grant_id = uuid4()
    row = (
        grant_id,
        ALPHA,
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
        "project",
    )
    conn, pool = conn_for([[OPEN], [ROLE], [(1,)], [(grant_id,)], [], [row]])
    assert new_grant(conn, LEAD, LEAD.user_id)["subject"]["id"] == LEAD.user_id
    assert any("INSERT INTO auth.grants" in sql for sql, _ in pool.executed)


def test_a_project_manager_gives_others_roles_they_dont_hold():
    grant_id = uuid4()
    row = (
        grant_id,
        ALPHA,
        "alpha",
        UID,
        "bob",
        "Bob",
        None,
        None,
        RID,
        "Operator",
        NOW,
        None,
        False,
        NOW,
        NOW,
        "pm",
        None,
        "project",
    )
    conn, _ = conn_for([[OPEN], [ROLE], [(1,)], [(grant_id,)], [], [row]])
    granted = new_grant(conn, PM, UID)
    assert granted["role"]["name"] == "Operator" and granted["status"] == "current" and not granted["is_global"]


@pytest.mark.parametrize("phase", ["expunging_raw", "expunged"])
def test_no_grants_once_the_data_is_being_deleted(phase):
    conn, _ = conn_for([[(phase, FUTURE, FUTURE)]])
    with pytest.raises(HTTPException) as e:
        new_grant(conn, PM, UID)
    assert e.value.status_code == 409


def test_only_project_roles_are_granted():
    conn, _ = conn_for([[OPEN], []])
    with pytest.raises(HTTPException) as e:
        new_grant(conn, PM, UID)
    assert e.value.status_code == 422 and "project role" in e.value.detail


def test_a_grant_of_another_project_is_not_found():
    conn, _ = conn_for([[], []])
    with pytest.raises(HTTPException) as e:
        grants.revoke_grant(conn, PM, ALPHA, uuid4())
    assert e.value.status_code == 404


def test_history_pages_back_by_event_id():
    conn, pool = conn_for([[]])
    grants.history(conn, ALPHA, 50, before=900)
    assert pool.executed[0][1] == {"project": ALPHA, "kind": "project", "before": 900, "limit": 50}


# --- groups --------------------------------------------------------------------------------------------------


def test_members_of_a_group_that_follows_the_identity_provider_are_not_edited_here():
    conn, pool = conn_for([[(GID, "red", "", "red-team", 3, NOW, [])]])
    with pytest.raises(HTTPException) as e:
        groups.add_member(conn, ADMIN, GID, UID)
    assert e.value.status_code == 409
    assert len(pool.executed) == 1


# --- the routes ----------------------------------------------------------------------------------------------


@pytest.fixture
def svc(monkeypatch):
    services = MagicMock()
    for name in ("projects", "grants", "groups"):
        monkeypatch.setattr(access_routes, name, getattr(services, name))
    monkeypatch.setattr(access_routes, "get_db_pool", MagicMock())
    # Whether a caller without access may look at a project is decided for real, against the phase a test sets
    services.projects.check_unreached.side_effect = projects.check_unreached
    return services


ENDS = FUTURE.isoformat()
PAST = NOW - timedelta(days=3)
STARTS = PAST.isoformat()


def project(**overrides):
    return {**projects._project_row(project_row()), **overrides}


def grant(**overrides):
    return {
        "id": uuid4(),
        "kind": "project",
        "project_id": ALPHA,
        "project_name": "alpha",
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


def grant_db_row(project_id=ALPHA, project_name="alpha"):
    """A row of grants._GRANT_SELECT: a current grant of Operator to bob."""
    return (uuid4(), project_id, project_name, UID, "bob", "Bob", None, None, RID, "Operator",
            NOW, None, False, NOW, NOW, "tester", None, "project")  # fmt: skip


@pytest.mark.parametrize(
    ("principal", "sees_global", "every", "viewed"),
    [
        (PM, True, False, [ALPHA]),
        (make_principal(Permission.PROJECTS_VIEW_ALL, projects=()), True, True, []),
        (make_principal(Permission.PROJECTS_MANAGE_GLOBAL_ACCESS, projects=()), True, False, []),
        (CREATOR, False, False, []),
    ],
)
def test_a_roles_grants_are_those_the_caller_may_see(principal, sees_global, every, viewed):
    """Grants in the projects whose grants the caller may list, and global access grants (which those lists show)."""
    conn, pool = conn_for([[("project",)], [grant_db_row(None, None), grant_db_row()]])
    rows = grants.list_role_grants(conn, principal, RID)
    assert [(g["is_global"], g["project_name"], g["subject"]["name"]) for g in rows] == [
        (True, None, "bob"),
        (False, "alpha", "bob"),
    ]
    params = pool.executed[1][1]
    assert params == {"role": RID, "global": sees_global, "every": every, "viewed": viewed}
    assert "g.revoked_at IS NULL" in pool.executed[1][0]


def test_a_roles_grants_count_wherever_the_caller_holds_project_view_not_only_in_the_active_project():
    principal = make_principal(Permission.PROJECT_VIEW, projects=(ALPHA, BETA), active_project_id=ALPHA)
    conn, pool = conn_for([[("project",)], []])
    grants.list_role_grants(conn, principal, RID)
    assert pool.executed[1][1]["viewed"] == sorted([ALPHA, BETA])


def test_the_grants_of_an_unknown_project_role_are_not_found():
    conn, pool = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        grants.list_role_grants(conn, PM, RID)
    assert e.value.status_code == 404 and len(pool.executed) == 1


def test_anyone_signed_in_lists_the_grants_of_a_role_they_may_see(test_client, svc):
    svc.grants.list_role_grants.return_value = [grant(), grant(project_id=None, project_name=None, is_global=True)]
    with signed_in_as(PM):
        response = test_client.get(f"/roles/{RID}/grants")
    assert response.status_code == 200 and [g["is_global"] for g in response.json()] == [False, True]
    assert svc.grants.list_role_grants.call_args.args[1:] == (PM, RID)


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
        ("post", f"/projects/{ALPHA}/expunge", {"confirm_name": "alpha"}),
        ("get", f"/projects/{ALPHA}/grants", None),
        ("post", f"/projects/{ALPHA}/grants", {"user_id": str(UID), "role_id": str(RID)}),
        ("patch", f"/projects/{ALPHA}/grants/{UID}", {"ends_at": None}),
        ("delete", f"/projects/{ALPHA}/grants/{UID}", None),
        ("get", f"/projects/{ALPHA}/history", None),
        ("get", f"/projects/{ALPHA}/tools", None),
        ("put", f"/projects/{ALPHA}/tools/files", {"enabled": False}),
        ("get", "/global-project-access", None),
        ("post", "/global-project-access", {"user_id": str(UID), "role_id": str(RID)}),
        ("get", "/global-project-access/history", None),
        ("get", "/groups", None),
        ("post", "/groups", {"name": "red"}),
        ("put", "/tools/files", {"enabled": False}),
    ],
)
def test_managing_access_needs_the_permission(test_client, svc, method, url, body):
    """A Files Operator in alpha (and users:Manage, which manages accounts, not access) can do none of these. (It lists
    the people grants go to: system roles are given to them.)"""
    operator = make_principal(
        Permission.USERS_MANAGE, project_permissions={ALPHA: frozenset({"files:List", "files:Upload"})}
    )
    with signed_in_as(operator):
        response = test_client.request(method, url, json=body)
    assert response.status_code == 403, url
    assert svc.mock_calls == []


def test_a_project_the_caller_has_no_access_to_is_not_found(test_client, svc):
    with signed_in_as(LEAD):
        for method, url in (("get", f"/projects/{BETA}/grants"), ("post", f"/projects/{BETA}/expunge")):
            response = test_client.request(method, url, json={"confirm_name": "beta"})
            assert response.status_code == 404 and response.json()["detail"] == "Project not found"
    # Only asked whether the caller may look at a project they have no access to (they may not): nothing was read or
    # changed
    assert [c for c in svc.mock_calls if not str(c).startswith("call.projects.check_unreached(")] == []


def test_project_routes_check_the_project_in_the_path_not_the_active_one(test_client, svc):
    svc.grants.list_grants.return_value = [grant()]
    with signed_in_as(make_principal(*ALL_PROJECT, projects=(ALPHA,), active_project_id=BETA)):
        assert test_client.get(f"/projects/{ALPHA}/grants").status_code == 200


def test_a_token_limited_to_some_projects_cannot_create_projects(test_client, svc):
    token = make_principal(Permission.PROJECTS_CREATE, credential=TokenKind.API, token_project_ids=(ALPHA,))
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
        assert test_client.patch(f"/projects/{ALPHA}", json=body).status_code == 200
        assert svc.projects.update_project.call_args.args[1:] == (PM, ALPHA, None, FUTURE, 10, "alpha")
        assert svc.projects.update_project.call_args.kwargs == {"starts_at": None, "name": None}
        assert test_client.patch(f"/projects/{ALPHA}", json={"starts_at": STARTS}).status_code == 200
        assert svc.projects.update_project.call_args.kwargs == {"starts_at": PAST, "name": None}
        assert test_client.patch(f"/projects/{ALPHA}", json={"starts_at": "2026-01-01T00:00:00"}).status_code == 422
        assert test_client.patch(f"/projects/{ALPHA}", json={"name": "renamed"}).status_code == 200
        assert svc.projects.update_project.call_args.kwargs == {"starts_at": None, "name": "renamed"}
        assert test_client.patch(f"/projects/{ALPHA}", json={"name": "a/b"}).status_code == 422
        assert test_client.patch(f"/projects/{ALPHA}", json={"name": " padded"}).status_code == 422
        assert test_client.patch("/projects/alpha", json={"description": "x"}).status_code == 422
        assert test_client.patch(f"/projects/{ALPHA}", json={"retained_retention_days": 30}).status_code == 422
        assert test_client.patch(f"/projects/{ALPHA}", json={"created_at": ENDS}).status_code == 422


def test_expunge_route_needs_a_confirmation_and_passes_it_on(test_client, svc):
    svc.projects.expunge_project.return_value = project(phase="expunging_raw")
    with signed_in_as(LEAD):
        assert test_client.post(f"/projects/{ALPHA}/expunge", json={}).status_code == 422
        response = test_client.post(f"/projects/{ALPHA}/expunge", json={"confirm_name": "alpha"})
    assert response.status_code == 200 and response.json()["phase"] == "expunging_raw"
    assert svc.projects.expunge_project.call_args.args[1:] == (LEAD, ALPHA, "alpha")


def test_a_pm_cant_delete_the_projects_data(test_client, svc):
    with signed_in_as(PM):
        response = test_client.post(f"/projects/{ALPHA}/expunge", json={"confirm_name": "alpha"})
    assert response.status_code == 403 and "project:DeleteData" in response.json()["detail"]
    svc.projects.expunge_project.assert_not_called()


def test_there_is_no_route_to_delete_a_project_or_its_members(test_client, svc):
    with signed_in_as(ADMIN):
        assert test_client.delete(f"/projects/{ALPHA}").status_code == 405
        assert test_client.get(f"/projects/{ALPHA}/members").status_code == 404


def test_grant_routes_pass_the_caller_and_the_project_on(test_client, svc):
    svc.grants.create_grant.return_value = grant()
    svc.grants.update_grant.return_value = grant()
    grant_id = uuid4()
    with signed_in_as(PM):
        body = {"user_id": str(UID), "role_id": str(RID), "ends_at": ENDS, "retention_access": True}
        assert test_client.post(f"/projects/{ALPHA}/grants", json=body).status_code == 201
        assert svc.grants.create_grant.call_args.args[1:] == (PM, ALPHA)
        assert svc.grants.create_grant.call_args.kwargs == {
            "user_id": UID,
            "group_id": None,
            "role_id": RID,
            "starts_at": None,
            "ends_at": FUTURE,
            "retention_access": True,
        }
        # Only what was sent changes; null ends_at means "until the project ends"
        assert test_client.patch(f"/projects/{ALPHA}/grants/{grant_id}", json={"ends_at": None}).status_code == 200
        assert svc.grants.update_grant.call_args.args[1:] == (PM, ALPHA, grant_id, {"ends_at": None})
        assert test_client.patch(f"/projects/{ALPHA}/grants/{grant_id}", json={"role_id": None}).status_code == 200
        assert svc.grants.update_grant.call_args.args[4] == {}
        assert test_client.delete(f"/projects/{ALPHA}/grants/{grant_id}").status_code == 204
        assert svc.grants.revoke_grant.call_args.args[1:] == (PM, ALPHA, grant_id)
        assert test_client.post(f"/projects/{ALPHA}/grants", json={"role_id": str(RID), "extra": 1}).status_code == 422


def test_global_grants_are_grants_without_a_project(test_client, svc):
    svc.grants.create_grant.return_value = grant(project_id=None, project_name=None, is_global=True)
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
    with signed_in_as(make_principal(Permission.PROJECT_VIEW, projects=(ALPHA,))):
        assert test_client.get(f"/projects/{ALPHA}/history?before=5").status_code == 200
    assert svc.grants.history.call_args.args[1:] == (ALPHA, 200, 5)


def test_switching_a_tool_in_a_project_needs_manage_tools_there(test_client, svc):
    svc.projects.set_project_tool.return_value = []
    lead = make_principal(Permission.PROJECT_MANAGE_TOOLS, projects=(ALPHA, PLACEHOLDER_PROJECT))
    with signed_in_as(lead):
        assert test_client.put(f"/projects/{ALPHA}/tools/assistants", json={"enabled": True}).status_code == 200
    assert svc.projects.set_project_tool.call_args.args[1:] == (lead, ALPHA, "assistants", True)


def test_group_routes(test_client, svc):
    svc.groups.create_group.return_value = {
        "id": GID,
        "name": "red",
        "description": "",
        "oidc_group": "red-team",
        "members": 0,
        "created_at": NOW,
        "permissions": [],
    }
    svc.groups.update_group.return_value = svc.groups.create_group.return_value
    manager = make_principal(Permission.GROUPS_MANAGE, projects=())
    with signed_in_as(manager):
        body = {"name": "red", "oidc_group": "red-team"}
        created = test_client.post("/groups", json=body)
        assert created.status_code == 201 and created.json()["manageable"] is True
        assert svc.groups.create_group.call_args.args[1:] == ("red", "", "red-team")
        assert test_client.patch(f"/groups/{GID}", json={"oidc_group": None}).status_code == 200
        assert svc.groups.update_group.call_args.args[1:] == (manager, GID, {"oidc_group": None})
        assert test_client.put(f"/groups/{GID}/members/{UID}").status_code == 204
        assert svc.groups.add_member.call_args.args[1:] == (manager, GID, UID)
        assert test_client.delete(f"/groups/{GID}/members/{UID}").status_code == 204
        assert svc.groups.remove_member.call_args.args[1:] == (manager, GID, UID)
        assert test_client.delete(f"/groups/{GID}").status_code == 204
        assert svc.groups.delete_group.call_args.args[1:] == (manager, GID)


def test_a_groups_members_come_with_their_email(test_client, svc):
    svc.groups.list_members.return_value = [
        {"id": UID, "username": "bob", "display_name": "Bob", "kind": "user", "roles": ["Admin"], "disabled": False,
         "email": "bob@example.com", "added_at": NOW},
        {"id": uuid4(), "username": "svc", "display_name": "", "kind": "service", "roles": [], "disabled": False,
         "email": None, "added_at": NOW},
    ]  # fmt: skip
    with signed_in_as(make_principal(Permission.GROUPS_MANAGE, projects=())):
        response = test_client.get(f"/groups/{GID}/members")
    assert response.status_code == 200
    assert [m["email"] for m in response.json()] == ["bob@example.com", None]
    assert [m["roles"] for m in response.json()] == [["Admin"], []]


def test_groups_say_whether_the_caller_may_manage_them(test_client, svc):
    """A group whose system-role grants give a permission the caller doesn't hold is not theirs to change."""

    def group(name, permissions):
        return {"id": uuid4(), "name": name, "description": "", "oidc_group": None, "members": 1, "created_at": NOW,
                "permissions": permissions}  # fmt: skip

    svc.groups.list_groups.return_value = [group("admins", ["groups:Manage", "system:Reset"]), group("red", [])]
    with signed_in_as(make_principal(Permission.GROUPS_MANAGE, projects=())):
        response = test_client.get("/groups")
    assert response.status_code == 200
    listed = {g["name"]: g for g in response.json()}
    assert listed["admins"]["manageable"] is False and listed["admins"]["permissions"] == [
        "groups:Manage",
        "system:Reset",
    ]
    assert listed["red"]["manageable"] is True
    with signed_in_as(make_principal(Permission.GROUPS_MANAGE, Permission.SYSTEM_RESET, projects=())):
        assert all(g["manageable"] for g in test_client.get("/groups").json())


def test_people_lists_who_grants_can_be_given_to(test_client, svc):
    svc.projects.list_people.return_value = [
        {"id": UID, "username": "bob", "display_name": "Bob", "kind": "user", "roles": ["Operator"], "disabled": False}
    ]
    with signed_in_as(PM):
        response = test_client.get("/people")
    assert response.status_code == 200
    assert set(response.json()[0]) == {"id", "username", "display_name", "kind", "roles", "disabled"}


@pytest.mark.parametrize(
    "permission",
    [
        Permission.PROJECTS_MANAGE_GLOBAL_ACCESS,
        Permission.PROJECTS_CREATE,
        Permission.USERS_MANAGE,
        Permission.GROUPS_MANAGE,
    ],
)
def test_people_and_groups_are_listed_for_global_grants_and_new_projects_leads(test_client, svc, permission):
    """Those who give global access grants, create a project and name its first Lead, give system roles or choose
    groups' members pick the subject without managing a project's people."""
    svc.projects.list_people.return_value = []
    svc.groups.list_groups.return_value = []
    with signed_in_as(make_principal(permission, projects=())):
        assert test_client.get("/people").status_code == 200
        assert test_client.get("/people/groups").status_code == 200
    with signed_in_as(make_principal(Permission.TOKENS_MANAGE, Permission.FILES_LIST)):
        assert test_client.get("/people").status_code == 403
        assert test_client.get("/people/groups").status_code == 403


def test_service_errors_reach_the_caller(test_client, svc):
    svc.grants.revoke_grant.side_effect = HTTPException(status_code=409, detail="The grant is already revoked")
    with signed_in_as(PM):
        response = test_client.delete(f"/projects/{ALPHA}/grants/{uuid4()}")
    assert response.status_code == 409 and response.json()["detail"] == "The grant is already revoked"


# --- expunges that need attention ----------------------------------------------------------------------------


def test_expunge_problems_say_what_is_late_or_failing():
    late = datetime.now(UTC) - timedelta(days=3)
    recent = datetime.now(UTC) - timedelta(hours=1)
    conn, pool = conn_for(
        [
            [
                (PID, "alpha", "raw", late, 0, None),  # housekeeping never ran it
                (BETA, "beta", "retained", recent, 12, "StepIncomplete"),  # due an hour ago, failing
            ]
        ]
    )
    alpha, beta = projects.expunge_problems(conn)
    assert alpha == {
        "project_id": PID,
        "project_name": "alpha",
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


# --- projects:ViewAll: every project's details, without access -----------------------------------------------

CLOSED_PHASES = ("expunging_raw", "raw_expunged", "expunging_retained", "expunged")
VIEWER = make_principal(Permission.PROJECTS_VIEW_ALL)


def phase_cursor(phase):
    """A cursor whose project_lifecycle lookup finds PHASE (None: no such project)."""
    cur = MagicMock()
    cur.fetchone.return_value = (phase,) if phase else None
    return cur


@pytest.mark.parametrize("phase", ("active", "retention", *CLOSED_PHASES))
def test_a_viewer_of_every_project_looks_at_one_without_access_but_never_changes_it(phase):
    projects.check_unreached(phase_cursor(phase), VIEWER, BETA, write=False)
    with pytest.raises(HTTPException) as e:
        projects.check_unreached(phase_cursor(phase), VIEWER, BETA, write=True)
    # Changing it needs a grant while it holds data; nobody changes it after
    assert e.value.status_code == (403 if phase in ("active", "retention") else 409)


def test_a_viewer_of_every_project_cant_change_its_dates_or_description():
    """PATCH /projects/{name} checks in the service: the project is read for a change (get_project, write)."""
    with pytest.raises(HTTPException) as e:
        projects.get_project(phase_cursor("active"), VIEWER, BETA, write=True)
    assert e.value.status_code == 403


@pytest.mark.parametrize("write", [False, True])
def test_a_project_that_doesnt_exist_is_not_found_even_by_a_viewer_of_every_project(write):
    with pytest.raises(HTTPException) as e:
        projects.check_unreached(phase_cursor(None), VIEWER, BETA, write=write)
    assert e.value.status_code == 404


def test_without_projects_view_all_a_project_without_access_is_not_found():
    limited = make_principal(*Permission, projects=(ALPHA,), credential=TokenKind.API, token_project_ids=(ALPHA,))
    global_access = make_principal(Permission.PROJECTS_MANAGE_GLOBAL_ACCESS)
    for who in (LEAD, PM, limited, global_access):
        cur = phase_cursor("active")
        with pytest.raises(HTTPException) as e:
            projects.check_unreached(cur, who, BETA, write=False)
        assert e.value.status_code == 404
        cur.execute.assert_not_called()


def test_list_projects_adds_every_project_only_for_viewers_of_every_project():
    for who, asked, everything in (
        (VIEWER, True, True),
        (VIEWER, False, True),
        (ADMIN, False, True),
        (LEAD, True, False),
    ):
        conn, pool = conn_for([[project_row()]])
        projects.list_projects(conn, who, include_closed=asked)
        ((_sql, params),) = pool.executed
        assert params["all"] is everything
        assert params["closed"] is asked


def closed_route_cursor(phase):
    """The cursor access_routes' check reads the project's phase from (svc mocks get_db_pool)."""
    pool = access_routes.get_db_pool.return_value
    cur = pool.connection.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
    cur.fetchone.return_value = (phase,)


def test_an_access_administrator_reads_a_closed_projects_grants_and_gets_409_for_changes(test_client, svc):
    closed_route_cursor("raw_expunged")
    svc.grants.list_grants.return_value = [grant(project_id=BETA, project_name="beta")]
    svc.projects.list_project_tools.return_value = []
    with signed_in_as(ADMIN):
        assert test_client.get(f"/projects/{BETA}/grants").status_code == 200
        assert test_client.get(f"/projects/{BETA}/tools").status_code == 200
        writes = (
            ("post", f"/projects/{BETA}/grants", {"user_id": str(UID), "role_id": str(RID)}),
            ("delete", f"/projects/{BETA}/grants/{uuid4()}", None),
            ("put", f"/projects/{BETA}/tools/files", {"enabled": False}),
            ("post", f"/projects/{BETA}/expunge", {"confirm_name": "beta"}),
        )
        for method, url, body in writes:
            response = test_client.request(method, url, json=body)
            assert response.status_code == 409, (method, url, response.text)
    svc.grants.create_grant.assert_not_called()
    svc.grants.revoke_grant.assert_not_called()


def test_a_viewer_of_every_project_reads_one_without_access_and_gets_403_for_changes(test_client, svc):
    closed_route_cursor("active")
    svc.grants.list_grants.return_value = [grant(project_id=BETA, project_name="beta")]
    svc.grants.history.return_value = []
    svc.projects.list_project_tools.return_value = []
    with signed_in_as(VIEWER):
        for url in (f"/projects/{BETA}/grants", f"/projects/{BETA}/tools", f"/projects/{BETA}/history"):
            assert test_client.get(url).status_code == 200, url
        writes = (
            ("post", f"/projects/{BETA}/grants", {"user_id": str(UID), "role_id": str(RID)}),
            ("delete", f"/projects/{BETA}/grants/{uuid4()}", None),
            ("put", f"/projects/{BETA}/tools/files", {"enabled": False}),
            ("post", f"/projects/{BETA}/expunge", {"confirm_name": "beta"}),
        )
        for method, url, body in writes:
            response = test_client.request(method, url, json=body)
            assert response.status_code == 403, (method, url, response.text)
    svc.grants.create_grant.assert_not_called()
    svc.grants.revoke_grant.assert_not_called()
    svc.projects.set_project_tool.assert_not_called()


def test_a_closed_project_is_still_not_found_for_others(test_client, svc):
    closed_route_cursor("expunged")
    with signed_in_as(LEAD):
        assert test_client.get(f"/projects/{BETA}/grants").status_code == 404


# --- a grant never outlasts its project ----------------------------------------------------------------------


def granted_ends(pool):
    """The ends_at the INSERT stored."""
    ((_sql, params),) = [(sql, p) for sql, p in pool.executed if "INSERT INTO auth.grants" in sql]
    return params[6]


def give(conn, ends_at, retention_access=False, starts_at=None):
    return grants.create_grant(
        conn,
        PM,
        ALPHA,
        user_id=UID,
        group_id=None,
        role_id=RID,
        starts_at=starts_at,
        ends_at=ends_at,
        retention_access=retention_access,
    )


def granted_row(grant_id):
    return (
        grant_id,
        ALPHA,
        "alpha",
        UID,
        "bob",
        "Bob",
        None,
        None,
        RID,
        "Operator",
        NOW,
        None,
        False,
        NOW,
        NOW,
        "pm",
        None,
        "project",
    )


@pytest.mark.parametrize(
    ("asked", "retention", "stored"),
    [
        (OPEN[1] + timedelta(days=400), False, OPEN[1]),  # past the end: the end
        (OPEN[1] + timedelta(days=400), True, OPEN[2]),  # with retention access: the end of the retention
        (OPEN[1] + timedelta(days=10), True, OPEN[1] + timedelta(days=10)),  # within the retention: as asked
        (OPEN[1] - timedelta(days=1), False, OPEN[1] - timedelta(days=1)),  # before the end: as asked
        (None, False, None),  # until the project ends
    ],
)
def test_a_grant_end_after_the_project_is_stored_as_the_project_end(asked, retention, stored):
    grant_id = uuid4()
    conn, pool = conn_for([[OPEN], [ROLE], [(1,)], [(grant_id,)], [], [granted_row(grant_id)]])
    give(conn, asked, retention)
    assert granted_ends(pool) == stored


@pytest.mark.parametrize("retention", [False, True])
def test_a_grant_starting_after_the_project_is_refused(retention):
    starts = OPEN[2] + timedelta(days=1)
    conn, pool = conn_for([[OPEN]])
    with pytest.raises(HTTPException) as e:
        give(conn, None, retention, starts_at=starts)
    assert e.value.status_code == 422 and "start before" in e.value.detail
    assert not any("INSERT" in sql for sql, _ in pool.executed)


def stored_grant(grant_id, ends_at, retention_access=False):
    return (grant_id, ALPHA, "alpha", UID, "bob", "Bob", None, None, RID, "Operator", NOW, ends_at, retention_access, NOW,
            NOW, "pm", None, "project")  # fmt: skip


def updated_ends(pool):
    ((_sql, params),) = [(sql, p) for sql, p in pool.executed if "UPDATE auth.grants" in sql]
    return params["ends"]


def test_changing_a_grants_end_or_retention_keeps_it_within_the_project():
    grant_id = uuid4()
    later = OPEN[1] + timedelta(days=60)
    conn, pool = conn_for([[], [stored_grant(grant_id, None)], [OPEN], [], [], [stored_grant(grant_id, OPEN[1])]])
    grants.update_grant(conn, PM, ALPHA, grant_id, {"ends_at": later})
    assert updated_ends(pool) == OPEN[1]
    # Taking retention access away brings an end within the retention back to the project's end
    conn, pool = conn_for(
        [[], [stored_grant(grant_id, later, True)], [OPEN], [], [], [stored_grant(grant_id, OPEN[1])]]
    )
    grants.update_grant(conn, PM, ALPHA, grant_id, {"retention_access": False})
    assert updated_ends(pool) == OPEN[1]


def test_changing_only_a_grants_role_leaves_its_dates_alone():
    grant_id = uuid4()
    overtaken = OPEN[1] + timedelta(days=5)  # the project's end was moved earlier since
    conn, pool = conn_for(
        [[], [stored_grant(grant_id, overtaken)], [OPEN], [ROLE], [], [], [stored_grant(grant_id, overtaken)]]
    )
    grants.update_grant(conn, PM, ALPHA, grant_id, {"role_id": RID})
    assert updated_ends(pool) == overtaken


# --- a project's alert destination ---------------------------------------------------------------------------

SECRET = "example-secret-abcdef"
DISCORD = {"provider": "discord", "mode": "webhook", "fields": {"webhook_id": "1234", "token": SECRET}}


@pytest.fixture
def discord_allowed(monkeypatch):
    from common.project_alerts import Policy

    monkeypatch.setattr(access_routes, "get_project_alert_policy", lambda: Policy(("discord",), {}))


def test_create_project_stores_its_alert_destination():
    conn, pool = conn_for([[(PID,)], *([[]] * len(SWITCHES)), [], [project_row()]])
    projects.create_project(conn, CREATOR, "alpha", "", FUTURE, 90, alert_apprise_url="discord://1/x")
    (params,) = [params for sql, params in pool.executed if "INSERT INTO auth.project_alert_destinations" in sql]
    assert params == (PID, "discord://1/x", CREATOR.user_id)


def test_create_project_builds_the_destination_and_never_echoes_it(test_client, svc, discord_allowed):
    svc.projects.create_project.return_value = project(alert_destination_configured=True)
    with signed_in_as(CREATOR):
        response = test_client.post("/projects", json={"name": "alpha", "ends_at": ENDS, "alert_destination": DISCORD})
    assert response.status_code == 201 and response.json()["alert_destination_configured"] is True
    assert SECRET not in response.text
    assert svc.projects.create_project.call_args.args[-1] == f"discord://1234/{SECRET}?footer=no"


@pytest.mark.parametrize(
    "destination",
    [
        {**DISCORD, "provider": "slack"},  # not allowed in this deployment
        {**DISCORD, "fields": {"webhook_id": "not-a-number", "token": SECRET}},
        {**DISCORD, "fields": {SECRET: SECRET}},
        {**DISCORD, "extra": SECRET},
    ],
)
def test_a_refused_destination_never_echoes_what_was_sent(test_client, svc, discord_allowed, destination):
    with signed_in_as(CREATOR):
        response = test_client.post(
            "/projects", json={"name": "alpha", "ends_at": ENDS, "alert_destination": destination}
        )
    assert response.status_code == 422 and SECRET not in response.text
    svc.projects.create_project.assert_not_called()


def test_setting_a_projects_destination_needs_manage_tools_there(test_client, svc, discord_allowed):
    svc.projects.set_alert_destination.return_value = project(alert_destination_configured=True)
    lead = make_principal(Permission.PROJECT_MANAGE_TOOLS, projects=(ALPHA, PLACEHOLDER_PROJECT))
    with signed_in_as(lead):
        response = test_client.put(f"/projects/{ALPHA}/alert-destination", json=DISCORD)
        assert response.status_code == 200 and SECRET not in response.text
        assert svc.projects.set_alert_destination.call_args.args[1:] == (
            lead,
            ALPHA,
            f"discord://1234/{SECRET}?footer=no",
        )
        assert test_client.delete(f"/projects/{ALPHA}/alert-destination").status_code == 200
        assert svc.projects.set_alert_destination.call_args.args[1:] == (lead, ALPHA, None)
    with signed_in_as(make_principal(Permission.PROJECT_MANAGE_DATES, projects=(ALPHA,))):
        assert test_client.put(f"/projects/{ALPHA}/alert-destination", json=DISCORD).status_code == 403
        assert test_client.delete(f"/projects/{ALPHA}/alert-destination").status_code == 403


def test_a_wrong_destination_for_a_project_never_echoes_what_was_sent(test_client, svc, discord_allowed):
    with signed_in_as(LEAD):
        response = test_client.put(f"/projects/{ALPHA}/alert-destination", json={**DISCORD, "extra": SECRET})
    assert response.status_code == 422 and SECRET not in response.text
    svc.projects.set_alert_destination.assert_not_called()


def test_the_alert_providers_are_listed_to_creators_and_tool_managers(test_client, svc, discord_allowed):
    with signed_in_as(CREATOR):
        response = test_client.get("/projects/alert-destination-options")
    assert response.status_code == 200 and [p["provider"] for p in response.json()] == ["discord"]
    with signed_in_as(make_principal(Permission.PROJECT_VIEW, projects=(ALPHA,))):
        assert test_client.get("/projects/alert-destination-options").status_code == 403


@pytest.mark.parametrize(("apprise_url", "statement"), [("discord://1/x", "INSERT"), (None, "DELETE")])
def test_set_alert_destination_replaces_or_removes_it(apprise_url, statement):
    conn, pool = conn_for([[], [project_row()], [], [project_row()]])
    projects.set_alert_destination(conn, LEAD, ALPHA, apprise_url)
    (sql,) = [sql for sql, _ in pool.executed if "auth.project_alert_destinations" in sql and "EXISTS" not in sql]
    assert sql.strip().startswith(statement)


@pytest.mark.parametrize("apprise_url", ["discord://1/x", None])
def test_the_destination_cannot_change_once_the_data_is_being_deleted(apprise_url):
    conn, _ = conn_for([[], [project_row(phase="expunging_raw")]])
    with pytest.raises(HTTPException) as e:
        projects.set_alert_destination(conn, LEAD, ALPHA, apprise_url)
    assert e.value.status_code == 409


# --- a project's alert filters -----------------------------------------------------------------------------------


def test_a_project_without_alert_filters_has_the_defaults():
    from common.alert_filters import AlertFilters

    conn, _ = conn_for([[project_row()], []])
    assert projects.get_alert_filters(conn, LEAD, ALPHA) == AlertFilters()


def test_saved_alert_filters_are_read_back():
    from common.alert_filters import AlertFilters

    saved = AlertFilters(minimum_severity=7, category_excluded=["misc"], file_path_included_regex=[r"^/etc/"])
    conn, _ = conn_for([[project_row()], [tuple(saved.model_dump().values())]])
    assert projects.get_alert_filters(conn, LEAD, ALPHA) == saved


def test_set_alert_filters_replaces_them():
    from common.alert_filters import AlertFilters

    conn, pool = conn_for([[], [project_row()], []])
    projects.set_alert_filters(conn, LEAD, ALPHA, AlertFilters(minimum_severity=2))
    (sql, params) = [(sql, params) for sql, params in pool.executed if "auth.project_alert_settings" in sql][0]
    assert sql.strip().startswith("INSERT") and "ON CONFLICT (project_id) DO UPDATE" in sql
    assert params["minimum_severity"] == 2 and params["project_id"] == ALPHA and params["user"] == LEAD.user_id


def test_alert_filters_cannot_change_once_the_data_is_being_deleted():
    from common.alert_filters import AlertFilters

    conn, _ = conn_for([[], [project_row(phase="expunging_raw")]])
    with pytest.raises(HTTPException) as e:
        projects.set_alert_filters(conn, LEAD, ALPHA, AlertFilters())
    assert e.value.status_code == 409


def test_alert_filters_are_seen_in_the_project_and_changed_with_manage_tools(test_client, svc):
    from common.alert_filters import AlertFilters

    svc.projects.get_alert_filters.return_value = AlertFilters()
    svc.projects.set_alert_filters.side_effect = lambda _conn, _who, _project, filters: filters
    body = {"minimum_severity": 6, "category_included": [" credential ", "credential"], "file_path_excluded_regex": []}
    viewer = make_principal(Permission.PROJECT_VIEW, projects=(ALPHA, PLACEHOLDER_PROJECT))
    with signed_in_as(viewer):
        response = test_client.get(f"/projects/{ALPHA}/alert-filters")
        assert response.status_code == 200 and response.json()["minimum_severity"] == 4
        assert test_client.put(f"/projects/{ALPHA}/alert-filters", json=body).status_code == 403
    with signed_in_as(PM):
        response = test_client.put(f"/projects/{ALPHA}/alert-filters", json=body)
    assert response.status_code == 200
    assert response.json()["category_included"] == ["credential"]  # trimmed, once
    assert response.json()["llm_triage_values_to_alert"] == ["true_positive"]


@pytest.mark.parametrize(
    "body",
    [
        {"minimum_severity": 11},
        {"file_path_included_regex": ["(unclosed"]},
        {"llm_triage_values_to_alert": ["maybe"]},
        {"category_excluded": [""]},
        {"alerting_enabled": False},
    ],
)
def test_wrong_alert_filters_are_refused(test_client, svc, body):
    with signed_in_as(PM):
        assert test_client.put(f"/projects/{ALPHA}/alert-filters", json=body).status_code == 422
    svc.projects.set_alert_filters.assert_not_called()
