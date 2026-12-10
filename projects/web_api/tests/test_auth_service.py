"""web_api.auth.service and passwords: signing in, lockout, and the rules for managing users, roles and tokens."""

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from auth_helpers import ADMIN, make_principal
from common.auth.permissions import AGENT, BUILTIN_ROLES, Permission
from common.auth.tokens import TokenKind, token_hash, token_kind
from fake_db import FakePool
from fastapi import HTTPException
from psycopg.errors import ForeignKeyViolation, RestrictViolation
from web_api.auth import service
from web_api.auth.passwords import hash_password, verify_password

UID = UUID("00000000-0000-0000-0000-0000000000bb")
RID = UUID("00000000-0000-0000-0000-0000000000cc")
PASSWORD = "correct horse battery staple"
HASH = hash_password(PASSWORD)
NOW = datetime(2026, 1, 1, tzinfo=UTC)


def conn_for(results):
    """A connection over scripted results (one per query), and the pool to read what ran."""
    pool = FakePool(results)
    with pool.connection() as conn:
        return conn, pool


def sql_of(pool):
    return [" ".join(sql.split()) for sql, _ in pool.executed]


def user_row(user_id=UID, username="bob", kind="user", role="Operator", permissions=("files:Read",), disabled=False):
    return (user_id, username, kind, username, None, role, disabled, True, False, False, None, NOW, list(permissions))


def role_row(name="Custom", builtin=False, permissions=("files:Read",), users=0):
    return (RID, name, "", builtin, list(permissions), users)


# --- passwords -----------------------------------------------------------------------------------------------


def test_password_hash_verifies_only_the_right_password():
    assert HASH.startswith("$argon2id$")
    assert verify_password(HASH, PASSWORD)
    assert not verify_password(HASH, PASSWORD + "x")


def test_verify_password_without_a_hash_is_false_for_any_password():
    assert not verify_password(None, PASSWORD)
    assert not verify_password(None, "nemesis-no-such-user")  # the placeholder's own password doesn't sign anyone in
    assert not verify_password("not-a-hash", PASSWORD)


# --- login ---------------------------------------------------------------------------------------------------


def test_login_with_the_right_password_creates_a_session():
    conn, pool = conn_for([[(UID, HASH, False)], [], [], [], [], []])

    session = service.login(conn, "Bob", PASSWORD, ttl_hours=8, source="203.0.113.9")

    assert session is not None
    token, expires_at = session
    assert token_kind(token) is TokenKind.SESSION
    assert timedelta(hours=7, minutes=59) < expires_at - datetime.now(UTC) <= timedelta(hours=8)
    statements = sql_of(pool)
    assert "lower(u.username) = lower(%s) AND u.kind = 'user'" in statements[0]
    assert pool.executed[0][1] == ("203.0.113.9", "Bob")
    assert "failed_logins = 0, locked_until = NULL" in statements[1]
    # Only this address's failures are forgotten: another one guessing stays locked out
    assert "DELETE FROM auth.login_failures WHERE user_id = %s AND source = %s" in statements[2]
    assert pool.executed[2][1] == (UID, "203.0.113.9")
    insert_sql, insert_params = pool.executed[4]
    assert "INSERT INTO auth.sessions" in insert_sql
    # Only the hash is stored
    assert insert_params[0] == token_hash(token) and token not in insert_params
    assert insert_params[1] == UID


def test_login_with_a_wrong_password_counts_the_failure_for_that_address_and_the_account():
    conn, pool = conn_for([[(UID, HASH, False)], [], [], []])

    assert service.login(conn, "bob", "wrong password!", ttl_hours=8, source="203.0.113.9") is None

    statements = sql_of(pool)
    assert len(statements) == 4
    assert "DELETE FROM auth.login_failures WHERE last_failure_at" in statements[1]
    assert "INSERT INTO auth.login_failures" in statements[2] and "locked_until" in statements[2]
    assert pool.executed[2][1] == {"id": UID, "source": "203.0.113.9", "threshold": service.LOCKOUT_THRESHOLD}
    # The account-wide count starts again once its lock has run out
    assert "CASE WHEN locked_until <= now() THEN 1 ELSE failed_logins + 1 END" in statements[3]
    assert pool.executed[3][1]["threshold"] == service.ACCOUNT_LOCKOUT_THRESHOLD > service.LOCKOUT_THRESHOLD


def test_the_lock_is_looked_up_for_the_address_signing_in():
    """A lock another address earned doesn't apply: guessing someone's password doesn't keep them out."""
    conn, pool = conn_for([[(UID, HASH, False)], [], [], [], [], []])
    service.login(conn, "bob", PASSWORD, ttl_hours=8, source="198.51.100.7")
    first = sql_of(pool)[0]
    assert "LEFT JOIN auth.login_failures f ON f.user_id = u.id AND f.source = %s" in first
    assert "f.locked_until > now()" in first


def test_login_for_an_unknown_user_is_refused():
    conn, pool = conn_for([[]])
    assert service.login(conn, "nobody", PASSWORD, ttl_hours=8, source="203.0.113.9") is None
    assert len(pool.executed) == 1


def test_login_is_refused_for_a_locked_or_disabled_account_even_with_the_right_password():
    conn, pool = conn_for([[(UID, HASH, True)]])
    assert service.login(conn, "bob", PASSWORD, ttl_hours=8, source="203.0.113.9") is None
    # Not counted as a failure either: a lock can't be extended by retrying while it lasts
    assert len(pool.executed) == 1


def test_login_is_refused_for_an_account_without_a_password():
    conn, pool = conn_for([[(UID, None, False)]])
    assert service.login(conn, "sso-only", PASSWORD, ttl_hours=8, source="203.0.113.9") is None
    assert len(pool.executed) == 1


def test_logout_deletes_only_the_callers_session():
    conn, pool = conn_for([[]])
    service.logout(conn, make_principal(credential_id="f" * 64))
    assert pool.executed == [("DELETE FROM auth.sessions WHERE token_sha256 = %s", ("f" * 64,))]


def test_logout_with_an_api_token_leaves_the_token_alone():
    conn, pool = conn_for([])
    service.logout(conn, make_principal(credential=TokenKind.API, credential_id="token-id"))
    assert pool.executed == []


def test_change_own_password_checks_the_current_one():
    conn, pool = conn_for([[(HASH,)]])
    with pytest.raises(HTTPException) as e:
        service.change_own_password(conn, ADMIN, "not my password", "a brand new password")
    assert e.value.status_code == 403
    assert len(pool.executed) == 1


def test_change_own_password_signs_out_the_other_sessions():
    conn, pool = conn_for([[(HASH,)], [], [], []])
    service.change_own_password(conn, ADMIN, PASSWORD, "a brand new password")
    new_hash = pool.executed[1][1][0]
    assert verify_password(new_hash, "a brand new password")
    delete_sql, delete_params = pool.executed[2]
    assert "DELETE FROM auth.sessions" in delete_sql and "token_sha256 <> %s" in delete_sql
    assert delete_params == (ADMIN.user_id, ADMIN.credential_id)
    # and the command-line sign-ins
    assert "UPDATE auth.cli_logins SET revoked_at = now() WHERE user_id = %s" in pool.executed[3][0]


# --- startup -------------------------------------------------------------------------------------------------


def sync_results(created=False):
    """Scripted results for sync_builtin_roles: each role's upsert says whether it was CREATED."""
    results = [[]]
    for role in BUILTIN_ROLES:
        results += [[(RID, created)], [], *[[] for _ in role.permissions]]
        if created and role.name == AGENT:
            results.append([])  # the account's role assignment
    return results


def test_sync_builtin_roles_writes_each_role_with_exactly_its_permissions():
    conn, pool = conn_for(sync_results())

    service.sync_builtin_roles(conn)

    assert "pg_advisory_xact_lock" in pool.executed[0][0]
    upserts = [params for sql, params in pool.executed if "INSERT INTO auth.roles" in sql]
    assert [name for name, _ in upserts] == [role.name for role in BUILTIN_ROLES]
    granted = [params[1] for sql, params in pool.executed if "INSERT INTO auth.role_permissions" in sql]
    assert len(granted) == sum(len(role.permissions) for role in BUILTIN_ROLES)
    assert set(granted) == {p.value for p in Permission}
    # every role already existed: nobody's role is touched
    assert not [sql for sql in sql_of(pool) if "UPDATE auth.users" in sql]


def test_the_start_that_creates_the_agent_role_gives_it_to_the_agents_account_without_a_role():
    conn, pool = conn_for(sync_results(created=True))

    service.sync_builtin_roles(conn)

    assigned = [(sql, params) for sql, params in pool.executed if "UPDATE auth.users" in sql]
    assert len(assigned) == 1  # for the Agent role only, not for the other roles created in the same start
    sql, params = assigned[0]
    statement = " ".join(sql.split())
    assert statement == (
        "UPDATE auth.users SET role_id = %s WHERE lower(username) = lower(%s) AND kind = 'service' AND role_id IS NULL"
    )
    assert params == (RID, "triage-agent")
    # after the Agent role's upsert and permissions, under the seed lock taken first
    upsert = next(i for i, (q, p) in enumerate(pool.executed) if "INSERT INTO auth.roles" in q and p[0] == AGENT)
    assert pool.executed.index(assigned[0]) > upsert
    assert "pg_advisory_xact_lock" in pool.executed[0][0]


def test_the_role_upsert_tells_a_new_role_from_an_existing_one():
    conn, pool = conn_for(sync_results())
    service.sync_builtin_roles(conn)
    upsert = next(" ".join(q.split()) for q, _ in pool.executed if "INSERT INTO auth.roles" in q)
    assert upsert.endswith("RETURNING id, (xmax = 0) AS created")


def test_bootstrap_admin_is_created_as_an_enabled_admin():
    conn, pool = conn_for([[], [], []])

    service.ensure_bootstrap_admin(conn, "nemesis", PASSWORD)

    sql, params = pool.executed[2]
    statement = " ".join(sql.split())
    assert "ON CONFLICT (lower(username)) DO UPDATE" in statement
    assert "disabled = FALSE, failed_logins = 0, locked_until = NULL" in statement
    assert params[0] == "nemesis" and params[3] == "Admin"
    assert verify_password(params[2], PASSWORD)


def test_bootstrap_admin_keeps_a_hash_that_still_matches_and_replaces_one_that_does_not():
    conn, pool = conn_for([[], [(HASH, "user", False)], []])
    service.ensure_bootstrap_admin(conn, "nemesis", PASSWORD)
    assert pool.executed[2][1][2] == HASH

    conn, pool = conn_for([[], [(HASH, "user", False)], []])
    service.ensure_bootstrap_admin(conn, "nemesis", "a different password")
    replaced = pool.executed[2][1][2]
    assert replaced != HASH and verify_password(replaced, "a different password")


@pytest.mark.parametrize(
    "existing", [(None, "user", True), (None, "service", False)], ids=["single-sign-on-account", "service-account"]
)
def test_bootstrap_admin_leaves_an_account_that_is_not_a_local_user_alone(monkeypatch, existing):
    """NEMESIS_USER naming someone's SSO account (or a service account) must not hand it a password and Admin."""
    log = MagicMock()
    monkeypatch.setattr(service, "logger", log)
    conn, pool = conn_for([[], [existing]])

    service.ensure_bootstrap_admin(conn, "nemesis", PASSWORD)  # no exception: the start goes on

    assert len(pool.executed) == 2 and not any("INSERT" in sql for sql, _ in pool.executed)
    assert "NEMESIS_USER" in log.error.call_args.args[0]


def test_bootstrap_admin_upsert_never_takes_over_such_an_account_found_later():
    conn, pool = conn_for([[], [], []])
    service.ensure_bootstrap_admin(conn, "nemesis", PASSWORD)
    statement = " ".join(pool.executed[2][0].split())
    assert "WHERE auth.users.kind = 'user' AND auth.users.oidc_issuer IS NULL" in statement
    assert "kind = 'user'," not in statement  # a service account is not turned into a person


# --- roles ---------------------------------------------------------------------------------------------------


def test_create_role_stores_the_permissions():
    conn, pool = conn_for([[(RID,)], [], [], [], [role_row(permissions=("files:Read", "findings:Read"))]])

    role = service.create_role(conn, ADMIN, " Reviewer ", "reads", ["findings:Read", "files:Read"])

    assert pool.executed[0][1] == ("Reviewer", "reads")
    assert [p[1] for sql, p in pool.executed if "INSERT INTO auth.role_permissions" in sql] == [
        "files:Read",
        "findings:Read",
    ]
    assert role["permissions"] == ["files:Read", "findings:Read"]


def test_create_role_refuses_permissions_the_caller_does_not_hold():
    caller = make_principal(Permission.ROLES_MANAGE, Permission.FILES_READ)
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        service.create_role(conn, caller, "Escalated", "", ["files:Read", "settings:Manage"])
    assert e.value.status_code == 403 and "settings:Manage" in e.value.detail
    assert pool.executed == []


@pytest.mark.parametrize(
    "permissions",
    [
        ["files:Nope"],
        ["chatbot:Use"],
        # The chatbot's tools read files, findings and credentials: it needs all three
        ["chatbot:Use", "projects:AccessAll", "files:Read", "findings:Read"],
        # Reach every project, so only with projects:AccessAll
        ["system:Cleanup"],
        ["users:Manage"],
    ],
)
def test_create_role_refuses_invalid_permission_sets(permissions):
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        service.create_role(conn, ADMIN, "Bad", "", permissions)
    assert e.value.status_code == 422
    assert pool.executed == []


@pytest.mark.parametrize("change", [service.update_role, service.delete_role])
def test_builtin_roles_cannot_be_changed_or_deleted(change):
    conn, pool = conn_for([[role_row(name="Admin", builtin=True)]])
    with pytest.raises(HTTPException) as e:
        if change is service.update_role:
            change(conn, ADMIN, RID, None, ["files:Read"])
        else:
            change(conn, ADMIN, RID)
    assert e.value.status_code == 409
    assert len(pool.executed) == 1


def test_a_role_holding_more_than_the_caller_cannot_be_edited_by_them():
    caller = make_principal(Permission.ROLES_MANAGE, Permission.FILES_READ)
    conn, _ = conn_for([[role_row(permissions=("files:Read", "settings:Manage"))]])
    with pytest.raises(HTTPException) as e:
        service.update_role(conn, caller, RID, None, ["files:Read"])
    assert e.value.status_code == 403


def test_unknown_role_is_404():
    conn, _ = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        service.delete_role(conn, ADMIN, RID)
    assert e.value.status_code == 404


# --- users ---------------------------------------------------------------------------------------------------


def test_create_user_hashes_the_password_and_assigns_the_role():
    conn, pool = conn_for([[(RID, ["files:Read"])], [(UID,)], [user_row()]])

    user = service.create_user(
        conn, ADMIN, username=" bob ", kind="user", display_name="", email=None, role="Operator", password=PASSWORD
    )

    params = pool.executed[1][1]
    assert params[0] == "bob" and params[1] == "user" and params[2] == "bob" and params[5] == RID
    assert verify_password(params[4], PASSWORD)
    assert user["username"] == "bob" and "password_hash" not in user


def test_create_user_refuses_a_role_beyond_the_callers_permissions():
    caller = make_principal(Permission.USERS_MANAGE, Permission.FILES_READ)
    conn, pool = conn_for([[(RID, ["files:Read", "roles:Manage"])]])
    with pytest.raises(HTTPException) as e:
        service.create_user(
            conn, caller, username="eve", kind="user", display_name="", email=None, role="Admin", password=PASSWORD
        )
    assert e.value.status_code == 403
    assert len(pool.executed) == 1  # nothing was written


def test_create_user_refuses_an_unknown_role():
    conn, _ = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        service.create_user(
            conn, ADMIN, username="eve", kind="user", display_name="", email=None, role="Ghost", password=PASSWORD
        )
    assert e.value.status_code == 422


def test_a_service_account_cannot_be_given_a_password():
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        service.create_user(
            conn, ADMIN, username="bot", kind="service", display_name="", email=None, role=None, password=PASSWORD
        )
    assert e.value.status_code == 422
    assert pool.executed == []


def test_update_user_cannot_touch_an_account_with_more_access_than_the_caller():
    caller = make_principal(Permission.USERS_MANAGE)
    conn, pool = conn_for([[user_row(permissions=("users:Manage", "roles:Manage"))]])
    with pytest.raises(HTTPException) as e:
        service.update_user(conn, caller, UID, {"password": "a brand new password"})
    assert e.value.status_code == 403
    assert len(pool.executed) == 1


@pytest.mark.parametrize("changes", [{"disabled": True}, {"role": "Operator"}, {"role": None}])
def test_update_user_refuses_disabling_or_re_roling_yourself(changes):
    conn, pool = conn_for([[user_row(user_id=ADMIN.user_id, permissions=())]])
    with pytest.raises(HTTPException) as e:
        service.update_user(conn, ADMIN, ADMIN.user_id, changes)
    assert e.value.status_code == 409
    assert len(pool.executed) == 1


def test_disabling_a_user_ends_their_sessions_and_removes_their_connections_to_other_systems():
    conn, pool = conn_for([[user_row()], [], [], [], [], [user_row(disabled=True)]])

    user = service.update_user(conn, ADMIN, UID, {"disabled": True})

    assert user["disabled"] is True
    statements = sql_of(pool)
    assert "SET disabled = %s" in statements[1]
    assert statements[2].startswith("DELETE FROM auth.sessions WHERE user_id = %s")
    assert pool.executed[2][1] == (UID, "")
    assert statements[3].startswith("UPDATE auth.cli_logins SET revoked_at = now()")
    assert statements[4] == "DELETE FROM auth.user_connections WHERE user_id = %s" and pool.executed[4][1] == (UID,)


def test_enabling_a_user_or_resetting_a_password_leaves_their_connections():
    for changes, writes in (({"disabled": False}, 1), ({"password": "a brand new password"}, 4)):
        conn, pool = conn_for([[user_row()], *([[]] * writes), [user_row()]])
        service.update_user(conn, ADMIN, UID, changes)
        assert not [sql for sql in sql_of(pool) if "user_connections" in sql]


def test_resetting_a_password_clears_the_lock_and_ends_their_sessions():
    conn, pool = conn_for([[user_row()], [], [], [], [], [user_row()]])
    service.update_user(conn, ADMIN, UID, {"password": "a brand new password"})
    sql, params = pool.executed[1]
    assert "failed_logins = 0, locked_until = NULL" in " ".join(sql.split())
    assert verify_password(params[0], "a brand new password")
    assert pool.executed[2] == ("DELETE FROM auth.login_failures WHERE user_id = %s", (UID,))
    assert "DELETE FROM auth.sessions" in pool.executed[3][0]
    assert "UPDATE auth.cli_logins SET revoked_at" in pool.executed[4][0]


def test_removing_a_role_sets_it_to_null():
    conn, pool = conn_for([[user_row()], [], [user_row(role=None, permissions=())]])
    user = service.update_user(conn, ADMIN, UID, {"role": None})
    assert pool.executed[1][1] == (None, UID)
    assert user["role"] is None and user["permissions"] == []


def test_delete_user_refuses_yourself_and_unknown_users():
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        service.delete_user(conn, ADMIN, ADMIN.user_id)
    assert e.value.status_code == 409 and pool.executed == []

    conn, _ = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        service.delete_user(conn, ADMIN, UID)
    assert e.value.status_code == 404


def test_delete_user_deletes():
    conn, pool = conn_for([[user_row()], []])
    service.delete_user(conn, ADMIN, UID)
    assert pool.executed[1] == ("DELETE FROM auth.users WHERE id = %s", (UID,))


# --- API tokens ----------------------------------------------------------------------------------------------


# The lock and the agent-account check come first: no rows from either is an account no agent acts as
NOT_AN_AGENT_ACCOUNT = [[], []]


def test_create_token_returns_the_token_once_and_stores_its_hash():
    expires = NOW + timedelta(days=30)
    conn, pool = conn_for([*NOT_AN_AGENT_ACCOUNT, [("alpha",)], [(RID, "ci", ["alpha"], NOW, expires, None, None)]])

    created = service.create_token(conn, UID, " ci ", ["alpha"], expires)

    token = created["token"]
    assert token_kind(token) is TokenKind.API
    assert pool.executed[2][1] == (UID, ["alpha"])  # the owner's projects are checked first
    params = pool.executed[3][1]
    assert params == (token_hash(token), UID, "ci", ["alpha"], expires)
    assert created["projects"] == ["alpha"] and created["expires_at"] == expires


def test_create_token_without_a_project_list_checks_nothing():
    conn, pool = conn_for([*NOT_AN_AGENT_ACCOUNT, [(RID, "ci", None, NOW, None, None, None)]])
    assert service.create_token(conn, UID, "ci", None, None)["projects"] is None
    assert len(pool.executed) == 3


def test_create_token_rejects_a_project_its_owner_is_not_assigned_to():
    conn, pool = conn_for([*NOT_AN_AGENT_ACCOUNT, [("alpha",)]])
    with pytest.raises(HTTPException) as e:
        service.create_token(conn, UID, "ci", ["alpha", "beta", "typo"], None)
    assert e.value.status_code == 422 and "beta, typo" in e.value.detail
    assert len(pool.executed) == 3  # nothing was stored
    # Checked against the owner's projects (auth.project_access: every project for holders of projects:AccessAll)
    sql, params = pool.executed[2]
    assert "FROM auth.project_access WHERE user_id = %s" in sql and params == (UID, ["alpha", "beta", "typo"])


def test_create_token_refuses_an_account_an_agent_acts_as():
    conn, pool = conn_for([[], [("Triage-Agent",)]])
    with pytest.raises(HTTPException) as e:
        service.create_token(conn, UID, "ci", None, None)
    assert e.value.status_code == 409
    assert "Triage-Agent" in e.value.detail and "separate service account" in e.value.detail
    statements = sql_of(pool)
    assert len(statements) == 2  # nothing was stored
    # Serialized with the agents service's definition saves, then checked against every definition, case-insensitively
    assert "pg_advisory_xact_lock(hashtext('nemesis_agent_service_accounts'))" in statements[0]
    assert "lower(username) IN (" in statements[1] and "lower(service_account) FROM agent_definitions" in statements[1]
    assert pool.executed[1][1] == {"id": UID, "agent_account": "triage-agent"}


def test_list_tokens_never_includes_token_material():
    conn, pool = conn_for([[(RID, "ci", None, NOW, None, None, None)]])
    (listed,) = service.list_tokens(conn, UID)
    assert "token" not in listed and "token_sha256" not in pool.executed[0][0]
    assert listed["projects"] is None


def test_revoke_token_is_scoped_to_its_owner():
    conn, pool = conn_for([[("revoked",)]])
    service.revoke_token(conn, UID, RID)
    sql, params = pool.executed[0]
    assert "id = %s AND user_id = %s AND revoked_at IS NULL" in sql and params == (RID, UID)


def test_revoking_someone_elses_or_an_unknown_token_is_404():
    conn, _ = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        service.revoke_token(conn, UID, RID)
    assert e.value.status_code == 404


@pytest.mark.parametrize("error", [ForeignKeyViolation, RestrictViolation])
def test_a_role_assigned_to_users_cannot_be_deleted(error):
    """The database refuses (ON DELETE RESTRICT); which error it raises depends on the PostgreSQL version."""

    class Refusing:
        def __init__(self):
            self.calls = 0

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, sql, params=None):
            self.calls += 1
            if sql.startswith("DELETE FROM auth.roles"):
                raise error("role is referenced from table users")

        def fetchone(self):
            return role_row(users=2)

    class Conn:
        cur = Refusing()

        def cursor(self):
            return self.cur

    with pytest.raises(HTTPException) as e:
        service.delete_role(Conn(), ADMIN, RID)
    assert e.value.status_code == 409 and "assigned to users" in e.value.detail


# --- the web interface's active project ----------------------------------------------------------------------


def test_get_me_names_the_active_project_only_while_the_user_reaches_it():
    conn, pool = conn_for([[user_row()], [("alpha",)]])
    assert service.get_me(conn, UID)["active_project"] == "alpha"
    assert "JOIN auth.project_access pa ON pa.user_id = u.id AND pa.project = u.active_project" in sql_of(pool)[1]
    # Removed from the project, or a role without projects:AccessAll: no row, so the web interface asks again
    conn, _ = conn_for([[user_row()], []])
    assert service.get_me(conn, UID)["active_project"] is None


def test_set_active_project_checks_all_of_the_users_projects_not_the_requests():
    """The request still names the project being left: its header must not narrow the check."""
    caller = make_principal(active_project="alpha")
    conn, pool = conn_for([[(1,)], []])
    service.set_active_project(conn, caller, "beta")
    check, update = pool.executed
    assert "auth.project_access WHERE user_id = %s AND project = %s" in check[0]
    assert check[1] == (caller.user_id, "beta")
    assert update[1] == ("beta", caller.user_id)


def test_set_active_project_refuses_a_project_the_user_cannot_reach():
    conn, pool = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        service.set_active_project(conn, make_principal(), "secret")
    assert e.value.status_code == 404
    assert len(pool.executed) == 1  # nothing written


def test_set_active_project_none_forgets_the_choice():
    caller = make_principal()
    conn, pool = conn_for([[]])
    service.set_active_project(conn, caller, None)
    assert pool.executed[0][1] == (None, caller.user_id)
