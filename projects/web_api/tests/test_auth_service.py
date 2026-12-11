"""web_api.auth.service and passwords: signing in, lockout, and the rules for managing users, roles and tokens."""

import re
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from auth_helpers import ADMIN, make_principal
from common.auth.permissions import Permission
from common.auth.roles import SEEDED_ROLES
from common.auth.tokens import TokenKind, token_hash, token_kind
from common.workspaces import SWITCHES
from fake_db import FakePool
from fastapi import HTTPException
from psycopg.errors import ForeignKeyViolation, RestrictViolation
from web_api.auth import service
from web_api.auth.passwords import generate_password, hash_password, verify_password

UID = UUID("00000000-0000-0000-0000-0000000000bb")
ALPHA = UUID("00000000-0000-0000-0000-0000000000a1")
BETA = UUID("00000000-0000-0000-0000-0000000000b2")
TYPO = UUID("00000000-0000-0000-0000-0000000000f0")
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


def user_row(
    user_id=UID,
    username="bob",
    kind="user",
    role="Operator",
    permissions=("tokens:Manage",),
    disabled=False,
    sso_pending=False,
    must_change=False,
):
    return (
        user_id, username, kind, username, None, role, disabled, not sso_pending, False, False, None, NOW,
        list(permissions), sso_pending, must_change,
    )  # fmt: skip


def local_user_row(email=None, sso=False, sso_pending=False, kind="user", user_id=UID):
    row = list(user_row(user_id=user_id, kind=kind, sso_pending=sso_pending))
    row[4], row[7], row[8] = email, not (sso or sso_pending or kind == "service"), sso
    return tuple(row)


def role_row(name="Custom", builtin=False, permissions=("tokens:Manage",), users=0, kind="system", grants=0):
    return (RID, name, kind, "", builtin, list(permissions), users, grants)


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


def test_change_own_password_needs_another_password_than_the_current_one():
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        service.change_own_password(conn, ADMIN, PASSWORD, PASSWORD)
    assert e.value.status_code == 422 and pool.executed == []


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
    # A password an administrator generated is replaced: the rest of Nemesis opens to them
    assert "password_must_change = FALSE" in pool.executed[1][0]
    delete_sql, delete_params = pool.executed[2]
    assert "DELETE FROM auth.sessions" in delete_sql and "token_sha256 <> %s" in delete_sql
    assert delete_params == (ADMIN.user_id, ADMIN.credential_id)
    # and the command-line sign-ins
    assert "UPDATE auth.cli_logins SET revoked_at = now() WHERE user_id = %s" in pool.executed[3][0]


# --- startup -------------------------------------------------------------------------------------------------


def test_sync_builtin_roles_writes_the_missing_roles_with_their_permissions_and_every_tool_switch():
    results = [[]]
    for role in SEEDED_ROLES:
        results += [[(RID,)], [], *[[] for _ in role.permissions]]
    results += [[]] * (2 * len(SWITCHES))
    conn, pool = conn_for(results)

    service.sync_builtin_roles(conn)

    assert "pg_advisory_xact_lock" in pool.executed[0][0]
    created = [params for sql, params in pool.executed if "INSERT INTO auth.roles" in sql]
    assert [(name, kind) for name, kind, _ in created] == [(role.name, role.kind) for role in SEEDED_ROLES]
    granted = [params[1] for sql, params in pool.executed if "INSERT INTO auth.role_permissions" in sql]
    assert len(granted) == sum(len(role.permissions) for role in SEEDED_ROLES)
    assert set(granted) == {p.value for p in Permission}
    switched = [params[0] for sql, params in pool.executed if "INSERT INTO auth.tool_settings" in sql]
    assert switched == list(SWITCHES)  # the external integrations too
    per_project = [params for sql, params in pool.executed if "INSERT INTO auth.project_tools" in sql]
    assert per_project == [(name, tool.default_in_project) for name, tool in SWITCHES.items()]


def test_sync_builtin_roles_rewrites_every_seeded_role_as_the_code_defines_it():
    """Seeded roles can't be edited: each start writes them again, existing ones included."""
    results = [[]]
    for role in SEEDED_ROLES:
        results += [[(RID,)], [], *[[] for _ in role.permissions]]
    results += [[]] * (2 * len(SWITCHES))
    conn, pool = conn_for(results)

    service.sync_builtin_roles(conn)

    upserts = [" ".join(sql.split()) for sql, _ in pool.executed if "INSERT INTO auth.roles" in sql]
    assert len(upserts) == len(SEEDED_ROLES)
    assert all("ON CONFLICT (name, kind) DO UPDATE SET description = EXCLUDED.description" in sql for sql in upserts)
    rewritten = [sql for sql, _ in pool.executed if "DELETE FROM auth.role_permissions" in sql]
    assert len(rewritten) == len(SEEDED_ROLES)


def test_the_bootstrap_admin_gets_a_global_lead_grant_once():
    conn, pool = conn_for([[], [], [], []])
    service.ensure_bootstrap_admin(conn, "nemesis", PASSWORD)
    sql, params = pool.executed[3]
    statement = " ".join(sql.split())
    assert statement.startswith("INSERT INTO auth.grants (project_id, user_id, role_id, retention_access, changed_by)")
    assert "SELECT NULL, u.id, r.id, TRUE" in statement
    assert "NOT EXISTS (SELECT 1 FROM auth.grants g WHERE g.user_id = u.id AND g.project_id IS NULL)" in statement
    assert params == {"user": "nemesis", "role": "Lead", "kind": "project"}


def test_bootstrap_admin_is_created_as_an_enabled_admin():
    conn, pool = conn_for([[], [], [], []])

    service.ensure_bootstrap_admin(conn, "nemesis", PASSWORD)

    sql, params = pool.executed[2]
    statement = " ".join(sql.split())
    assert "ON CONFLICT (lower(username)) DO UPDATE" in statement
    assert "disabled = FALSE, failed_logins = 0, locked_until = NULL" in statement
    assert params[0] == "nemesis" and params[3] == "Admin"
    assert verify_password(params[2], PASSWORD)


def test_bootstrap_admin_keeps_a_hash_that_still_matches_and_replaces_one_that_does_not():
    conn, pool = conn_for([[], [(HASH, "user", False)], [], []])
    service.ensure_bootstrap_admin(conn, "nemesis", PASSWORD)
    assert pool.executed[2][1][2] == HASH

    conn, pool = conn_for([[], [(HASH, "user", False)], [], []])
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
    conn, pool = conn_for([[], [], [], []])
    service.ensure_bootstrap_admin(conn, "nemesis", PASSWORD)
    statement = " ".join(pool.executed[2][0].split())
    assert "WHERE auth.users.kind = 'user' AND auth.users.oidc_issuer IS NULL" in statement
    assert "kind = 'user'," not in statement  # a service account is not turned into a person


# --- roles ---------------------------------------------------------------------------------------------------


def test_create_role_stores_the_permissions():
    row = role_row(kind="project", permissions=("files:List", "findings:List"))
    conn, pool = conn_for([[(RID,)], [], [], [], [row]])

    role = service.create_role(conn, ADMIN, " Reviewer ", "project", "reads", ["findings:List", "files:List"])

    assert pool.executed[0][1] == ("Reviewer", "project", "reads")
    assert [p[1] for sql, p in pool.executed if "INSERT INTO auth.role_permissions" in sql] == [
        "files:List",
        "findings:List",
    ]
    assert role["permissions"] == ["files:List", "findings:List"] and role["kind"] == "project"


def test_create_system_role_refuses_permissions_the_caller_does_not_hold():
    caller = make_principal(Permission.ROLES_MANAGE, Permission.TOKENS_MANAGE)
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        service.create_role(conn, caller, "Escalated", "system", "", ["tokens:Manage", "settings:Manage"])
    assert e.value.status_code == 403 and "settings:Manage" in e.value.detail
    assert pool.executed == []


def test_project_roles_need_only_roles_manage():
    """A project role gives nothing until a grant gives it, and grants are checked where they are given."""
    caller = make_principal(Permission.ROLES_MANAGE, projects=())
    conn, _ = conn_for([[(RID,)], [], [], [role_row(kind="project", permissions=("files:List",))]])
    assert service.create_role(conn, caller, "Lister", "project", "", ["files:List"])["kind"] == "project"


@pytest.mark.parametrize(
    ("kind", "permissions"),
    [
        ("project", ["files:Nope"]),
        ("system", ["files:List"]),  # a system role holds no project or tool permission
        ("project", ["users:Manage"]),  # ... and a project role no system one
    ],
)
def test_create_role_refuses_invalid_permission_sets(kind, permissions):
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        service.create_role(conn, ADMIN, "Bad", kind, "", permissions)
    assert e.value.status_code == 422
    assert pool.executed == []


def test_the_system_role_admin_cannot_be_changed():
    conn, pool = conn_for([[role_row(name="Admin", builtin=True)]])
    with pytest.raises(HTTPException) as e:
        service.update_role(conn, ADMIN, RID, None, ["tokens:Manage"])
    assert e.value.status_code == 409
    assert len(pool.executed) == 1


def test_seeded_roles_cannot_be_changed():
    conn, pool = conn_for([[role_row(name="Operator", builtin=True, kind="project", permissions=("files:List",))]])
    with pytest.raises(HTTPException) as e:
        service.update_role(conn, ADMIN, RID, "mine now", ["files:List", "files:View"])
    assert e.value.status_code == 409
    assert len(pool.executed) == 1


def test_seeded_roles_cannot_be_deleted():
    conn, pool = conn_for([[role_row(name="Lead", builtin=True, kind="project")]])
    with pytest.raises(HTTPException) as e:
        service.delete_role(conn, ADMIN, RID)
    assert e.value.status_code == 409
    assert len(pool.executed) == 1


def test_a_project_role_held_through_grants_cannot_be_deleted():
    conn, _ = conn_for([[role_row(kind="project", permissions=("files:List",), grants=1)]])
    with pytest.raises(HTTPException) as e:
        service.delete_role(conn, ADMIN, RID)
    assert e.value.status_code == 409 and "grants" in e.value.detail


def test_deleting_a_project_role_removes_its_revoked_grants():
    conn, pool = conn_for([[role_row(kind="project", permissions=("files:List",))], [], []])
    service.delete_role(conn, ADMIN, RID)
    assert sql_of(pool)[1] == "DELETE FROM auth.grants WHERE role_id = %s AND revoked_at IS NOT NULL"


def test_a_role_holding_more_than_the_caller_cannot_be_edited_by_them():
    caller = make_principal(Permission.ROLES_MANAGE, Permission.TOKENS_MANAGE)
    conn, _ = conn_for([[role_row(permissions=("tokens:Manage", "settings:Manage"))]])
    with pytest.raises(HTTPException) as e:
        service.update_role(conn, caller, RID, None, ["tokens:Manage"])
    assert e.value.status_code == 403


def test_unknown_role_is_404():
    conn, _ = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        service.delete_role(conn, ADMIN, RID)
    assert e.value.status_code == 404


# --- users ---------------------------------------------------------------------------------------------------


def test_create_user_generates_a_password_its_user_must_change_and_assigns_the_role():
    conn, pool = conn_for([[(RID, ["tokens:Manage"])], [(UID,)], [user_row(must_change=True)]])

    user = service.create_user(conn, ADMIN, username=" bob ", kind="user", display_name="", email=None, role="Operator")

    params = pool.executed[1][1]
    assert params[0] == "bob" and params[1] == "user" and params[2] == "bob" and params[6] == RID
    assert re.fullmatch(r"([A-Za-z2-9]{5}-){3}[A-Za-z2-9]{5}", user["password"])
    assert verify_password(params[4], user["password"]) and params[5] is True
    assert user["username"] == "bob" and "password_hash" not in user and user["password_must_change"] is True


def test_generated_passwords_differ_and_avoid_lookalike_characters():
    passwords = {generate_password() for _ in range(200)}
    assert len(passwords) == 200
    assert not set("".join(passwords)) & set("0O1lI")


def test_create_user_for_single_sign_on_waits_for_the_persons_email_address():
    conn, pool = conn_for([[(RID, ["tokens:Manage"])], [(UID,)], [user_row(sso_pending=True)]])
    user = service.create_user(
        conn, ADMIN, username="bob", kind="user", display_name="", email=" Bob@Example.test ", role="Operator",
        sso_issuer="https://idp.example.test",
    )  # fmt: skip
    params = pool.executed[1][1]
    assert params[3] == "Bob@Example.test" and params[4] is None and params[5] is False
    assert params[7:] == (True, "https://idp.example.test")
    assert user["sso_pending"] is True and user["has_password"] is False and user["password"] is None


@pytest.mark.parametrize(
    "fields",
    [
        {"email": None},
        {"email": "  "},
        {"email": "not-an-address"},
        {"email": "two@signs@example.test"},
        {"email": "b\u00f6b@example.test"},
        {"email": "bob@\u0130bm.example"},
        {"email": "a" * 243 + "@example.test"},
        {"email": "bob@example.test", "kind": "service"},
    ],
)
def test_create_user_for_single_sign_on_needs_an_address_and_takes_no_password(fields):
    conn, pool = conn_for([])
    values = {"username": "bob", "kind": "user", "display_name": "", "email": None, "role": None}
    with pytest.raises(HTTPException) as e:
        service.create_user(conn, ADMIN, **{**values, **fields}, sso_issuer="https://idp.example.test")
    assert e.value.status_code == 422 and pool.executed == []


def test_a_password_reset_on_a_waiting_account_makes_it_local():
    """With a password someone can sign in to it: a single sign-on must no longer be able to take it."""
    conn, pool = conn_for([[user_row(sso_pending=True)], [], [], [], [], []])
    service.reset_password(conn, ADMIN, UID)
    sql = next(sql for sql, _ in pool.executed if "password_hash = %s" in sql)
    assert "sso_pending = FALSE, sso_pending_issuer = NULL" in sql


def test_moving_a_local_account_to_single_sign_on_removes_every_way_in():
    conn, pool = conn_for(
        [[local_user_row(email="bob@example.test")], [], [], [], [], [], [], [user_row(sso_pending=True)]]
    )
    service.update_user(conn, ADMIN, UID, {"sso_issuer": "https://idp.example.test"})
    done = sql_of(pool)
    assert any("password_hash = NULL, password_must_change = FALSE, sso_pending = TRUE" in sql for sql in done)
    assert any(sql.startswith("DELETE FROM auth.sessions WHERE user_id = %s") for sql in done)
    assert any(sql.startswith("UPDATE auth.api_tokens SET revoked_at = now() WHERE user_id = %s") for sql in done)
    assert any(sql.startswith("UPDATE auth.cli_logins SET revoked_at") for sql in done)
    assert any(sql.startswith("DELETE FROM auth.user_connections") for sql in done)


@pytest.mark.parametrize(
    ("row", "changes", "status"),
    [
        ({"email": None}, {}, 422),
        ({"email": "b\u00f6b@example.test"}, {}, 422),
        ({"email": "bob@example.test", "kind": "service"}, {}, 409),
        ({"email": "bob@example.test", "sso": True}, {}, 409),
        ({"email": "bob@example.test", "sso_pending": True}, {}, 409),
        ({"email": "bob@example.test", "user_id": ADMIN.user_id}, {}, 409),
    ],
)
def test_only_a_persons_local_account_with_an_address_moves_to_single_sign_on(row, changes, status):
    user_id = row.get("user_id", UID)
    conn, pool = conn_for([[local_user_row(**row)]])
    with pytest.raises(HTTPException) as e:
        service.update_user(conn, ADMIN, user_id, {"sso_issuer": "https://idp.example.test", **changes})
    assert e.value.status_code == status and not [sql for sql in sql_of(pool) if not sql.startswith("SELECT")]


def test_a_service_account_has_no_email_address():
    conn, pool = conn_for([])
    with pytest.raises(HTTPException) as e:
        service.create_user(
            conn,
            ADMIN,
            username="ci",
            kind="service",
            display_name="",
            email="ci@example.test",
            role=None,
        )
    assert e.value.status_code == 422 and pool.executed == []
    conn, pool = conn_for([[local_user_row(kind="service")]])
    with pytest.raises(HTTPException) as e:
        service.update_user(conn, ADMIN, UID, {"email": "ci@example.test"})
    assert e.value.status_code == 422 and not [sql for sql in sql_of(pool) if sql.startswith("UPDATE")]


@pytest.mark.parametrize("email", [None, "", "nope"])
def test_a_waiting_account_keeps_an_email_address(email):
    conn, pool = conn_for([[user_row(sso_pending=True)]])
    with pytest.raises(HTTPException) as e:
        service.update_user(conn, ADMIN, UID, {"email": email})
    assert e.value.status_code == 422 and not [sql for sql in sql_of(pool) if sql.startswith("UPDATE")]


def test_create_user_refuses_a_role_beyond_the_callers_permissions():
    caller = make_principal(Permission.USERS_MANAGE, Permission.TOKENS_MANAGE)
    conn, pool = conn_for([[(RID, ["tokens:Manage", "roles:Manage"])]])
    with pytest.raises(HTTPException) as e:
        service.create_user(conn, caller, username="eve", kind="user", display_name="", email=None, role="Admin")
    assert e.value.status_code == 403
    assert len(pool.executed) == 1  # nothing was written


def test_create_user_refuses_an_unknown_role():
    conn, _ = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        service.create_user(conn, ADMIN, username="eve", kind="user", display_name="", email=None, role="Ghost")
    assert e.value.status_code == 422


def test_a_service_account_gets_no_password():
    conn, pool = conn_for([[(UID,)], [user_row(kind="service")]])
    user = service.create_user(conn, ADMIN, username="bot", kind="service", display_name="", email=None, role=None)
    params = pool.executed[0][1]
    assert params[4] is None and params[5] is False and user["password"] is None
    conn, pool = conn_for([[local_user_row(kind="service")]])
    with pytest.raises(HTTPException) as e:
        service.reset_password(conn, ADMIN, UID)
    assert e.value.status_code == 422 and len(pool.executed) == 1


def test_update_user_cannot_touch_an_account_with_more_access_than_the_caller():
    caller = make_principal(Permission.USERS_MANAGE)
    for change in (
        lambda conn: service.update_user(conn, caller, UID, {"disabled": True}),
        lambda conn: service.reset_password(conn, caller, UID),
    ):
        conn, pool = conn_for([[user_row(permissions=("users:Manage", "roles:Manage"))]])
        with pytest.raises(HTTPException) as e:
            change(conn)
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
    assert pool.executed[2][1] == (UID,)
    assert statements[3].startswith("UPDATE auth.cli_logins SET revoked_at = now()")
    assert statements[4] == "DELETE FROM auth.user_connections WHERE user_id = %s" and pool.executed[4][1] == (UID,)


def test_enabling_a_user_or_resetting_a_password_leaves_their_connections():
    conn, pool = conn_for([[user_row()], [], [user_row()]])
    service.update_user(conn, ADMIN, UID, {"disabled": False})
    assert not [sql for sql in sql_of(pool) if "user_connections" in sql]
    conn, pool = conn_for([[user_row()], [], [], [], [], []])
    service.reset_password(conn, ADMIN, UID)
    assert not [sql for sql in sql_of(pool) if "user_connections" in sql]


def test_resetting_a_password_generates_one_to_change_clears_the_lock_and_ends_every_way_in():
    conn, pool = conn_for([[user_row()], [], [], [], [], []])
    password = service.reset_password(conn, ADMIN, UID)
    sql, params = pool.executed[1]
    assert "password_must_change = TRUE" in sql
    assert "failed_logins = 0, locked_until = NULL" in " ".join(sql.split())
    assert verify_password(params[0], password)
    assert pool.executed[2] == ("DELETE FROM auth.login_failures WHERE user_id = %s", (UID,))
    assert pool.executed[3] == ("DELETE FROM auth.sessions WHERE user_id = %s", (UID,))
    assert "UPDATE auth.cli_logins SET revoked_at" in pool.executed[4][0]
    # Whoever knew the old password may have made API tokens with it
    assert pool.executed[5][0].startswith("UPDATE auth.api_tokens SET revoked_at = now() WHERE user_id = %s")
    assert pool.executed[5][1] == (UID,)


def test_nobody_resets_their_own_password():
    conn, pool = conn_for([[user_row(user_id=ADMIN.user_id, permissions=())]])
    with pytest.raises(HTTPException) as e:
        service.reset_password(conn, ADMIN, ADMIN.user_id)
    assert e.value.status_code == 409 and len(pool.executed) == 1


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


def test_create_token_returns_the_token_once_and_stores_its_hash():
    expires = NOW + timedelta(days=30)
    conn, pool = conn_for([[(ALPHA,)], [(RID,)], [(RID, "ci", [ALPHA], ["alpha"], NOW, expires, None, None)]])

    created = service.create_token(conn, UID, " ci ", [ALPHA], expires)

    token = created["token"]
    assert token_kind(token) is TokenKind.API
    assert pool.executed[0][1] == (UID, [ALPHA])  # the owner's projects are checked first
    params = pool.executed[1][1]
    assert params == (token_hash(token), UID, "ci", [ALPHA], expires)
    assert pool.executed[2][1] == (RID,)  # read back with its project names
    assert created["project_ids"] == [ALPHA] and created["project_names"] == ["alpha"]
    assert created["expires_at"] == expires


def test_create_token_without_a_project_list_checks_nothing():
    conn, pool = conn_for([[(RID,)], [(RID, "ci", None, None, NOW, None, None, None)]])
    created = service.create_token(conn, UID, "ci", None, None)
    assert created["project_ids"] is None and created["project_names"] is None
    assert len(pool.executed) == 2


def test_create_token_rejects_a_project_its_owner_is_not_assigned_to():
    conn, pool = conn_for([[(ALPHA,)]])
    with pytest.raises(HTTPException) as e:
        service.create_token(conn, UID, "ci", [ALPHA, BETA, TYPO], None)
    assert e.value.status_code == 422 and f"{BETA}, {TYPO}" in e.value.detail
    assert len(pool.executed) == 1  # nothing was stored
    # Checked against the owner's projects (auth.project_access: where their grants give them access now)
    sql, params = pool.executed[0]
    assert "FROM auth.project_access WHERE user_id = %s" in sql and params == (UID, [ALPHA, BETA, TYPO])


def test_list_tokens_never_includes_token_material():
    conn, pool = conn_for([[(RID, "ci", None, None, NOW, None, None, None)]])
    (listed,) = service.list_tokens(conn, UID)
    assert "token" not in listed and "token_sha256" not in pool.executed[0][0]
    assert listed["project_ids"] is None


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
    ends = NOW + timedelta(days=30)
    mine = [(ALPHA, "alpha", "active", ends, ends, ends, ["files:List", "assistants:Chat"])]
    conn, pool = conn_for([[user_row()], mine, [(ALPHA,)]])
    me = service.get_me(conn, make_principal())
    assert me["active_project_id"] == ALPHA
    (alpha,) = me["projects"]
    assert (alpha["id"], alpha["name"], alpha["phase"], alpha["access_ends_at"]) == (ALPHA, "alpha", "active", ends)
    # The chatbot reads what the caller may read: it says which reads they miss there
    assert "files:List" not in alpha["assistants_missing"] and "findings:List" in alpha["assistants_missing"]
    assert "auth.project_access" in sql_of(pool)[1]
    # Their grant ended, or was revoked: not among their projects, so the web interface asks again
    conn, _ = conn_for([[user_row()], [], [(ALPHA,)]])
    assert service.get_me(conn, make_principal())["active_project_id"] is None


def test_get_me_keeps_to_the_tokens_projects():
    conn, pool = conn_for([[user_row()], [], [(None,)]])
    service.get_me(conn, make_principal(credential=TokenKind.API, token_project_ids=(ALPHA,)))
    assert pool.executed[1][1]["limit"] == [ALPHA]


def test_set_active_project_checks_all_of_the_users_projects_not_the_requests():
    """The request still names the project being left: its header must not narrow the check."""
    caller = make_principal(active_project_id=ALPHA)
    conn, pool = conn_for([[(1,)], []])
    service.set_active_project(conn, caller, BETA)
    check, update = pool.executed
    assert "auth.project_access WHERE user_id = %s AND project_id = %s" in check[0]
    assert check[1] == (caller.user_id, BETA)
    assert "SET active_project_id = %s" in update[0] and update[1] == (BETA, caller.user_id)


def test_set_active_project_refuses_a_project_the_user_cannot_reach():
    conn, pool = conn_for([[]])
    with pytest.raises(HTTPException) as e:
        service.set_active_project(conn, make_principal(), TYPO)
    assert e.value.status_code == 404
    assert len(pool.executed) == 1  # nothing written


def test_set_active_project_none_forgets_the_choice():
    caller = make_principal()
    conn, pool = conn_for([[]])
    service.set_active_project(conn, caller, None)
    assert pool.executed[0][1] == (None, caller.user_id)


def test_an_accounts_projects_are_those_the_caller_reaches_too():
    """The choices for a token's projects: an account's projects the caller also reaches (a token for it can't reach
    more than its creator does)."""
    rows = [(ALPHA, "alpha", ["files:List"]), (TYPO, "secret", ["files:List", "files:View"])]
    caller = make_principal(Permission.USERS_MANAGE, Permission.FILES_LIST, projects=(ALPHA,))
    conn, pool = conn_for([rows])
    assert service.account_projects(conn, UID, caller) == [
        {"id": ALPHA, "name": "alpha", "permissions": ["files:List"]}
    ]
    assert "auth.project_access" in sql_of(pool)[0]
