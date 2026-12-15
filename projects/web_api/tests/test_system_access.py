"""System roles held through grants (web_api.auth.grants with kind SYSTEM, the /system-access routes) and the guards
on groups whose grants give system permissions (web_api.auth.groups).

What the database decides (which system grants are in force, through groups, for disabled accounts) is checked
against a real PostgreSQL in tests/test_rls_integration.py.
"""

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from auth_helpers import make_principal, signed_in_as
from common.auth.permissions import Permission
from common.auth.roles import PROJECT, SYSTEM
from fake_db import FakePool
from fastapi import HTTPException
from web_api.auth import access_routes, grants, groups

UID = UUID("00000000-0000-0000-0000-0000000000bb")
GID = UUID("00000000-0000-0000-0000-0000000000cc")
RID = UUID("00000000-0000-0000-0000-0000000000dd")
NOW = datetime(2026, 1, 1, tzinfo=UTC)
FUTURE = datetime.now(UTC) + timedelta(days=30)

ADMIN_PERMISSIONS = ("users:Manage", "roles:Manage", "system:Reset", "tokens:Manage")
# Manages accounts, and holds what an Operator holds: not everything an Admin does
ACCOUNTS = make_principal(Permission.USERS_MANAGE, Permission.TOKENS_MANAGE, Permission.CONNECTORS_MANAGE)
ADMIN = make_principal(*Permission)
OPERATOR_ROLE = ("Operator", ["tokens:Manage", "connectors:Manage"])
ADMIN_ROLE = ("Admin", list(ADMIN_PERMISSIONS))


def conn_for(results):
    pool = FakePool(results)
    with pool.connection() as conn:
        return conn, pool


def sql_of(pool):
    return [" ".join(sql.split()) for sql, _ in pool.executed]


def system_grant_row(grant_id, user_id=UID, group_id=None, role="Operator", ends_at=None, revoked_at=None):
    """A row of grants._GRANT_SELECT: a system-role grant."""
    return (
        grant_id, None, None, user_id, "bob" if user_id else None, "Bob" if user_id else None, group_id,
        "admins" if group_id else None, RID, role, NOW, ends_at, False, NOW, NOW, "admin", revoked_at, SYSTEM,
    )  # fmt: skip


def give(conn, principal, *, user_id=UID, group_id=None, retention_access=False, starts_at=None, ends_at=None):
    return grants.create_grant(
        conn,
        principal,
        None,
        user_id=user_id,
        group_id=group_id,
        role_id=RID,
        starts_at=starts_at,
        ends_at=ends_at,
        retention_access=retention_access,
        kind=SYSTEM,
    )


# --- giving a system role ------------------------------------------------------------------------------------


def test_a_system_role_is_given_by_a_grant_with_no_project():
    grant_id = uuid4()
    conn, pool = conn_for([[OPERATOR_ROLE], [(1,)], [(grant_id,)], [], [system_grant_row(grant_id)]])

    granted = give(conn, ACCOUNTS, ends_at=FUTURE)

    assert granted["kind"] == "system" and granted["is_global"] is False and granted["project_id"] is None
    role_sql, role_params = pool.executed[0]
    assert "r.kind = %s" in role_sql and role_params == (RID, SYSTEM)
    ((_insert_sql, params),) = [(sql, p) for sql, p in pool.executed if "INSERT INTO auth.grants" in sql]
    project_id, user_id, group_id, role_id, kind, _starts, ends, retention, by = params
    assert (project_id, user_id, group_id, role_id, kind, ends, retention, by) == (
        None, UID, None, RID, SYSTEM, FUTURE, False, ACCOUNTS.user_id,
    )  # fmt: skip
    # Read back as a system grant: a global access grant's id doesn't answer here
    assert "g.role_kind = %s" in sql_of(pool)[-1] and pool.executed[-1][1][2] == SYSTEM


def test_a_project_role_is_not_a_system_role():
    conn, pool = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        give(conn, ADMIN)
    assert e.value.status_code == 422 and "system role" in e.value.detail
    assert not [sql for sql in sql_of(pool) if sql.startswith("INSERT")]


def test_a_system_role_is_not_given_where_project_roles_are():
    """The global access and project routes keep refusing system roles."""
    conn, _ = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        grants.create_grant(
            conn, ADMIN, None, user_id=UID, group_id=None, role_id=RID, starts_at=None, ends_at=None,
            retention_access=False,
        )  # fmt: skip
    assert e.value.status_code == 422 and "project role" in e.value.detail


def test_nobody_gives_a_role_with_permissions_they_dont_hold():
    conn, pool = conn_for([[ADMIN_ROLE]])
    with pytest.raises(HTTPException) as e:
        give(conn, ACCOUNTS)
    assert e.value.status_code == 403 and "Admin" in e.value.detail
    assert len(pool.executed) == 1  # nothing written


def test_nobody_gives_a_system_role_to_their_own_account():
    conn, pool = conn_for([[OPERATOR_ROLE]])
    with pytest.raises(HTTPException) as e:
        give(conn, ADMIN, user_id=ADMIN.user_id)
    assert e.value.status_code == 409 and "your own" in e.value.detail
    assert len(pool.executed) == 1


def test_a_group_the_caller_belongs_to_may_be_given_a_role_they_hold():
    """They hold its permissions anyway: nothing is gained."""
    grant_id = uuid4()
    conn, pool = conn_for(
        [[OPERATOR_ROLE], [(1,)], [(grant_id,)], [], [system_grant_row(grant_id, user_id=None, group_id=GID)]]
    )
    assert give(conn, ACCOUNTS, user_id=None, group_id=GID)["subject"]["kind"] == "group"
    assert not [sql for sql in sql_of(pool) if "group_members" in sql]  # membership isn't what decides


def test_a_system_role_has_no_retention_access():
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        give(conn, ADMIN, retention_access=True)
    assert e.value.status_code == 422 and pool.executed == []


def test_a_system_grant_ends_after_it_starts():
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        give(conn, ADMIN, starts_at=FUTURE, ends_at=FUTURE - timedelta(days=1))
    assert e.value.status_code == 422 and pool.executed == []


def test_a_system_role_for_an_unknown_account_is_refused():
    conn, pool = conn_for([[OPERATOR_ROLE], []])
    with pytest.raises(HTTPException) as e:
        give(conn, ADMIN)
    assert e.value.status_code == 422 and not [sql for sql in sql_of(pool) if sql.startswith("INSERT")]


# --- changing and revoking -----------------------------------------------------------------------------------


def test_changing_a_system_grant_to_no_end():
    grant_id = uuid4()
    conn, pool = conn_for(
        [[], [system_grant_row(grant_id, ends_at=FUTURE)], [OPERATOR_ROLE], [], [], [system_grant_row(grant_id)]]
    )
    changed = grants.update_grant(conn, ACCOUNTS, None, grant_id, {"ends_at": None}, kind=SYSTEM)
    assert changed["ends_at"] is None
    ((_sql, params),) = [(sql, p) for sql, p in pool.executed if "UPDATE auth.grants" in sql]
    assert params["ends"] is None and params["by"] == ACCOUNTS.user_id


def test_nobody_changes_a_grant_of_a_role_above_their_own():
    """Shortening an Admin's grant, or turning it into another role, strips access above the caller's."""
    grant_id = uuid4()
    conn, pool = conn_for([[], [system_grant_row(grant_id, role="Admin")], [ADMIN_ROLE]])
    with pytest.raises(HTTPException) as e:
        grants.update_grant(conn, ACCOUNTS, None, grant_id, {"ends_at": FUTURE}, kind=SYSTEM)
    assert e.value.status_code == 403
    assert not [sql for sql in sql_of(pool) if sql.startswith("UPDATE")]


def test_nobody_turns_a_grant_into_a_role_above_their_own():
    grant_id = uuid4()
    conn, pool = conn_for([[], [system_grant_row(grant_id)], [OPERATOR_ROLE], [ADMIN_ROLE]])
    with pytest.raises(HTTPException) as e:
        grants.update_grant(conn, ACCOUNTS, None, grant_id, {"role_id": uuid4()}, kind=SYSTEM)
    assert e.value.status_code == 403
    assert not [sql for sql in sql_of(pool) if sql.startswith("UPDATE")]


def test_a_system_grant_changes_only_to_another_system_role():
    grant_id = uuid4()
    conn, _ = conn_for([[], [system_grant_row(grant_id)], [OPERATOR_ROLE], []])
    with pytest.raises(HTTPException) as e:
        grants.update_grant(conn, ADMIN, None, grant_id, {"role_id": uuid4()}, kind=SYSTEM)
    assert e.value.status_code == 422


def test_nobody_changes_or_revokes_their_own_accounts_system_grant():
    grant_id = uuid4()
    own = system_grant_row(grant_id, user_id=ADMIN.user_id)
    conn, pool = conn_for([[], [own]])
    with pytest.raises(HTTPException) as e:
        grants.update_grant(conn, ADMIN, None, grant_id, {"ends_at": FUTURE}, kind=SYSTEM)
    assert e.value.status_code == 409
    conn, pool = conn_for([[], [own]])
    with pytest.raises(HTTPException) as e:
        grants.revoke_grant(conn, ADMIN, None, grant_id, kind=SYSTEM)
    assert e.value.status_code == 409
    assert not [sql for sql in sql_of(pool) if sql.startswith("UPDATE")]


def test_a_system_grant_takes_no_retention_access_when_changed():
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        grants.update_grant(conn, ADMIN, None, uuid4(), {"retention_access": True}, kind=SYSTEM)
    assert e.value.status_code == 422 and pool.executed == []


def test_a_revoked_system_grant_does_not_change():
    grant_id = uuid4()
    conn, _ = conn_for([[], [system_grant_row(grant_id, revoked_at=NOW)]])
    with pytest.raises(HTTPException) as e:
        grants.update_grant(conn, ADMIN, None, grant_id, {"ends_at": None}, kind=SYSTEM)
    assert e.value.status_code == 409


def test_revoking_a_system_grant():
    grant_id = uuid4()
    conn, pool = conn_for([[], [system_grant_row(grant_id)], [OPERATOR_ROLE], []])
    grants.revoke_grant(conn, ACCOUNTS, None, grant_id, kind=SYSTEM)
    assert sql_of(pool)[-1].startswith("UPDATE auth.grants SET revoked_at = now()")


def test_nobody_revokes_a_grant_of_a_role_above_their_own():
    grant_id = uuid4()
    conn, pool = conn_for([[], [system_grant_row(grant_id, user_id=None, group_id=GID, role="Admin")], [ADMIN_ROLE]])
    with pytest.raises(HTTPException) as e:
        grants.revoke_grant(conn, ACCOUNTS, None, grant_id, kind=SYSTEM)
    assert e.value.status_code == 403
    assert not [sql for sql in sql_of(pool) if sql.startswith("UPDATE")]


def test_a_global_access_grant_is_not_found_among_system_grants():
    conn, pool = conn_for([[], []])
    with pytest.raises(HTTPException) as e:
        grants.revoke_grant(conn, ADMIN, None, uuid4(), kind=SYSTEM)
    assert e.value.status_code == 404 and pool.executed[1][1][1:] == (None, SYSTEM)


# --- lists and history ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", [SYSTEM, PROJECT])
def test_global_access_and_system_grants_are_listed_apart(kind):
    conn, pool = conn_for([[]])
    grants.list_unscoped_grants(conn, kind, include_revoked=True)
    assert "g.project_id IS NULL AND g.role_kind = %(kind)s" in sql_of(pool)[0]
    assert pool.executed[0][1] == {"kind": kind, "revoked": True}


def test_a_projects_grants_leave_out_system_grants():
    conn, pool = conn_for([[]])
    grants.list_grants(conn, uuid4())
    assert "(g.project_id = %(project)s OR (g.project_id IS NULL AND g.role_kind = 'project'))" in sql_of(pool)[0]


def test_the_system_grants_history_is_its_own():
    conn, pool = conn_for([[]])
    grants.history(conn, None, 20, kind=SYSTEM)
    assert "role_kind = %(kind)s" in sql_of(pool)[0]
    assert pool.executed[0][1] == {"project": None, "kind": SYSTEM, "before": None, "limit": 20}


def test_a_system_roles_holders_are_shown_to_those_who_manage_accounts():
    grant_id = uuid4()
    conn, pool = conn_for([[(SYSTEM,)], [system_grant_row(grant_id)]])
    (held,) = grants.list_role_grants(conn, ACCOUNTS, RID)
    assert held["kind"] == "system" and held["subject"]["name"] == "bob"
    assert "g.role_kind = 'system' AND g.revoked_at IS NULL" in sql_of(pool)[1]


def test_a_system_roles_holders_are_not_shown_to_others():
    conn, pool = conn_for([[(SYSTEM,)]])
    assert grants.list_role_grants(conn, make_principal(Permission.PROJECTS_VIEW_ALL), RID) == []
    assert len(pool.executed) == 1


def test_the_columns_that_show_roles_read_grants_in_force_and_ignore_project_roles():
    for column in (grants.SYSTEM_ROLES_HELD, grants.SYSTEM_PERMISSIONS_HELD, grants.SYSTEM_PERMISSIONS_REACHED):
        sql = " ".join(column.split())
        assert "g.role_kind = 'system' AND g.revoked_at IS NULL" in sql
        assert "g.group_id IN (SELECT m.group_id FROM auth.group_members m WHERE m.user_id = u.id)" in sql
    assert "g.starts_at <= now()" in grants.SYSTEM_ROLES_HELD
    assert "starts_at" not in grants.SYSTEM_PERMISSIONS_REACHED  # scheduled grants count for who may manage


# --- groups whose grants give system permissions -------------------------------------------------------------

GROUP = (GID, "admins", "", None, 1, NOW, ["system:Reset", "users:Manage"])
FOLLOWING = (GID, "admins", "", "idp-admins", 1, NOW, ["system:Reset"])
GROUPS = make_principal(Permission.GROUPS_MANAGE)


@pytest.mark.parametrize(
    "change",
    [
        lambda conn: groups.add_member(conn, GROUPS, GID, UID),
        lambda conn: groups.remove_member(conn, GROUPS, GID, UID),
        lambda conn: groups.delete_group(conn, GROUPS, GID),
    ],
    ids=["add", "remove", "delete"],
)
def test_a_group_whose_grants_give_more_than_the_caller_holds_is_not_theirs_to_change(change):
    """Adding someone to a group that holds Admin would make them an Admin."""
    conn, pool = conn_for([[GROUP], [("system:Reset",), ("users:Manage",)]])
    with pytest.raises(HTTPException) as e:
        change(conn)
    assert e.value.status_code == 403 and "system:Reset" in e.value.detail
    assert len(pool.executed) == 2  # nothing written
    guard = sql_of(pool)[1]
    assert "sg.group_id = %s AND sg.role_kind = 'system' AND sg.revoked_at IS NULL" in guard
    assert "(sg.ends_at IS NULL OR now() < sg.ends_at)" in guard and "starts_at" not in guard  # scheduled ones count


def test_a_group_with_only_project_grants_is_managed_with_groups_manage_alone():
    conn, pool = conn_for([[GROUP], [], []])
    groups.add_member(conn, GROUPS, GID, UID)
    assert sql_of(pool)[-1].startswith("INSERT INTO auth.group_members")


def test_a_caller_holding_the_groups_permissions_changes_its_members():
    conn, pool = conn_for([[GROUP], [("users:Manage",)], [(1,)]])  # one membership removed
    groups.remove_member(conn, ACCOUNTS, GID, UID)
    assert sql_of(pool)[-1].startswith("DELETE FROM auth.group_members")


def test_which_provider_group_a_group_follows_is_guarded_like_its_members():
    conn, pool = conn_for([[FOLLOWING], [("system:Reset",)]])
    with pytest.raises(HTTPException) as e:
        groups.update_group(conn, GROUPS, GID, {"oidc_group": "everyone"})
    assert e.value.status_code == 403 and len(pool.executed) == 2
    # Stopping to follow takes the provider's members' roles away just the same
    conn, _ = conn_for([[FOLLOWING], [("system:Reset",)]])
    with pytest.raises(HTTPException):
        groups.update_group(conn, GROUPS, GID, {"oidc_group": None})


def test_renaming_a_group_needs_no_more_than_groups_manage():
    conn, pool = conn_for([[FOLLOWING], [], [], [FOLLOWING]])
    groups.update_group(conn, GROUPS, GID, {"name": "admins", "oidc_group": "idp-admins"})
    assert not [sql for sql in sql_of(pool) if sql.startswith("SELECT DISTINCT rp.permission")]  # no guard


def test_a_group_lists_the_system_permissions_its_grants_give_scheduled_ones_too():
    conn, pool = conn_for([[GROUP]])
    (group,) = groups.list_groups(conn)
    assert group["permissions"] == ["system:Reset", "users:Manage"]
    listed = sql_of(pool)[0]
    assert "sg.group_id = g.id AND sg.role_kind = 'system'" in listed and "starts_at" not in listed


def test_a_groups_members_show_their_system_roles():
    conn, pool = conn_for([[GROUP], [(UID, "bob", "Bob", "user", ["Admin"], False, None, NOW)]])
    (member,) = groups.list_members(conn, GID)
    assert member["roles"] == ["Admin"] and "role_kind = 'system'" in sql_of(pool)[1]


# --- the routes ----------------------------------------------------------------------------------------------


@pytest.fixture
def svc(monkeypatch):
    services = MagicMock()
    monkeypatch.setattr(access_routes, "grants", services.grants)
    monkeypatch.setattr(access_routes, "get_db_pool", MagicMock())
    return services


def grant(**overrides):
    return {
        "id": uuid4(),
        "kind": "system",
        "project_id": None,
        "project_name": None,
        "is_global": False,
        "subject": {"kind": "user", "id": UID, "name": "bob", "display_name": "Bob"},
        "role": {"id": RID, "name": "Operator"},
        "starts_at": NOW,
        "ends_at": None,
        "retention_access": False,
        "status": "current",
        "created_at": NOW,
        "changed_at": NOW,
        "changed_by": "admin",
        "revoked_at": None,
        **overrides,
    }


def test_the_system_access_routes_pass_the_kind_on(test_client, svc):
    svc.grants.list_unscoped_grants.return_value = [grant()]
    svc.grants.create_grant.return_value = grant()
    svc.grants.update_grant.return_value = grant()
    svc.grants.history.return_value = []
    grant_id = uuid4()
    with signed_in_as(ACCOUNTS):
        response = test_client.get("/system-access?include_revoked=true")
        assert response.status_code == 200 and response.json()[0]["kind"] == "system"
        assert svc.grants.list_unscoped_grants.call_args.args[1:] == (SYSTEM, True)
        body = {"group_id": str(GID), "role_id": str(RID), "ends_at": FUTURE.isoformat()}
        assert test_client.post("/system-access", json=body).status_code == 201
        assert svc.grants.create_grant.call_args.args[1:] == (ACCOUNTS, None)
        assert svc.grants.create_grant.call_args.kwargs["kind"] == SYSTEM
        assert svc.grants.create_grant.call_args.kwargs["group_id"] == GID
        assert test_client.patch(f"/system-access/{grant_id}", json={"ends_at": None}).status_code == 200
        assert svc.grants.update_grant.call_args.args[1:] == (ACCOUNTS, None, grant_id, {"ends_at": None})
        assert svc.grants.update_grant.call_args.kwargs == {"kind": SYSTEM}
        assert test_client.delete(f"/system-access/{grant_id}").status_code == 204
        assert svc.grants.revoke_grant.call_args.args[1:] == (ACCOUNTS, None, grant_id)
        assert svc.grants.revoke_grant.call_args.kwargs == {"kind": SYSTEM}
        assert test_client.get("/system-access/history?limit=5&before=9").status_code == 200
        assert svc.grants.history.call_args.args[1:] == (None, 5, 9)
        assert svc.grants.history.call_args.kwargs == {"kind": SYSTEM}


def test_the_global_access_routes_stay_on_project_roles(test_client, svc):
    svc.grants.list_unscoped_grants.return_value = []
    with signed_in_as(make_principal(Permission.PROJECTS_MANAGE_GLOBAL_ACCESS, projects=())):
        assert test_client.get("/global-project-access").status_code == 200
    assert svc.grants.list_unscoped_grants.call_args.args[1:] == (PROJECT, False)


@pytest.mark.parametrize(
    ("method", "url"),
    [("GET", "/system-access"), ("POST", "/system-access"), ("GET", "/system-access/history")],
)
def test_system_access_needs_users_manage(test_client, svc, method, url):
    with signed_in_as(make_principal(Permission.PROJECTS_MANAGE_GLOBAL_ACCESS, Permission.GROUPS_MANAGE)):
        response = test_client.request(method, url, json={"user_id": str(UID), "role_id": str(RID)})
    assert response.status_code == 403
    svc.grants.create_grant.assert_not_called()


def test_a_refusal_reaches_the_caller(test_client, svc):
    detail = "You can't give or change a role with permissions you don't hold: Admin"
    svc.grants.create_grant.side_effect = HTTPException(status_code=403, detail=detail)
    with signed_in_as(ACCOUNTS):
        response = test_client.post("/system-access", json={"user_id": str(UID), "role_id": str(RID)})
    assert response.status_code == 403 and response.json()["detail"] == detail


def test_a_system_grant_body_is_checked(test_client, svc):
    with signed_in_as(ACCOUNTS):
        assert test_client.post("/system-access", json={"user_id": str(UID)}).status_code == 422
        body = {"user_id": str(UID), "role_id": str(RID), "project_id": str(uuid4())}
        assert test_client.post("/system-access", json=body).status_code == 422
    svc.grants.create_grant.assert_not_called()
