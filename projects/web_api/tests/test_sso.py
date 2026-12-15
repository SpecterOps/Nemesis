"""Single sign-on (web_api.auth.sso and its routes): what a sign-in stores, whom it accepts, and what it creates."""

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock
from urllib.parse import urlsplit
from uuid import UUID

import pytest
from auth_helpers import signed_in_as
from common.auth.oidc import OidcError
from common.auth.tokens import token_hash
from psycopg.errors import UniqueViolation
from structlog.testing import capture_logs
from web_api.auth import routes, sso

UID = UUID("00000000-0000-0000-0000-0000000000bb")
RID = UUID("00000000-0000-0000-0000-0000000000cc")
ISSUER = "https://idp.example.test/realms/dev"
NEMESIS = "https://nemesis.example.test/"
REDIRECT = "https://nemesis.example.test/api/auth/oidc/callback"
NOW = datetime(2026, 1, 1, tzinfo=UTC)
FOLLOWED_GROUPS = sso.followed_groups  # the real one: a fixture stands in for it in every test


def config(**overrides) -> sso.SsoConfig:
    values = {
        "scopes": "openid profile email",
        "groups_claim": "groups",
        "required_group": "",
        "auto_provision": True,
        "redirect_uri": REDIRECT,
    }
    return sso.SsoConfig(**{**values, **overrides})


class Duplicate(UniqueViolation):
    """A unique violation naming the index it broke."""

    def __init__(self, constraint):
        super().__init__("duplicate key")
        self._constraint = constraint

    @property
    def diag(self):
        return SimpleNamespace(constraint_name=self._constraint)


@pytest.fixture(autouse=True)
def left():
    """The names of the groups the next sync takes the user out of: none unless a test adds some."""
    return []


@pytest.fixture(autouse=True)
def synced(monkeypatch, left):
    """The groups each sign-in set the user's identity-provider groups to: (user_id, groups)."""
    calls = []

    def sync(cur, user_id, groups):
        calls.append((user_id, groups))
        return list(left)

    monkeypatch.setattr(sso, "sync_oidc_groups", sync)
    return calls


@pytest.fixture(autouse=True)
def followed(monkeypatch):
    """The provider groups that Nemesis groups follow: none unless a test adds some."""
    groups = set()
    monkeypatch.setattr(sso, "followed_groups", lambda cur: groups)
    return groups


class Db:
    """A connection whose statements answer from a script: rows, or an exception to raise."""

    def __init__(self, *results):
        self.results, self.executed, self.commits = list(results), [], 0
        self.connection = self
        self.open = False  # whether a transaction taken through connect() is open

    @contextmanager
    def connect(self):
        """As get_db_pool().connection: commits when the block ends, rolls back on an exception."""
        assert not self.open, "a second connection while one is held"
        self.open = True
        try:
            yield self
        finally:
            self.open = False
        self.commits += 1

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    @contextmanager
    def transaction(self):
        yield

    def commit(self):
        self.commits += 1

    def execute(self, sql, params=None):
        self.executed.append((" ".join(sql.split()), params))
        assert self.results, f"Unexpected query: {sql}"
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        self.current = list(result)

    def fetchone(self):
        return self.current.pop(0) if self.current else None

    def fetchall(self):
        rows, self.current = self.current, []
        return rows

    def statements(self, start):
        return [(sql, params) for sql, params in self.executed if sql.startswith(start)]


def provider(db=None, **overrides):
    """The identity provider. Given DB, every call to it checks that no connection of DB is held meanwhile."""
    fake = MagicMock()
    fake.issuer = ISSUER
    fake.authorization_url.return_value = f"{ISSUER}/auth?state=x"
    fake.exchange_code.return_value = "the-id-token"
    fake.verify_id_token.return_value = {"sub": "subject-1", "preferred_username": "alice"}
    for name, value in overrides.items():
        setattr(fake, name, value)
    if db is not None:
        for name in ("authorization_url", "exchange_code", "verify_id_token"):
            method = getattr(fake, name)
            method.side_effect = _not_while_held(db, method.side_effect, method.return_value)
    return fake


def _not_while_held(db, side_effect, return_value):
    def call(*args, **kwargs):
        assert not db.open, "the provider was asked while a database connection was held"
        if isinstance(side_effect, Exception):
            raise side_effect
        return return_value

    return call


# --- start ---------------------------------------------------------------------------------------------------


def test_start_stores_the_state_hashed_with_the_verifier_and_nonce():
    db = Db([], [])
    idp = provider(db)
    url, state = sso.start(db.connect, idp, config())

    assert url == f"{ISSUER}/auth?state=x"
    redirect, sent_state, nonce, challenge, scopes = idp.authorization_url.call_args.args
    assert (redirect, sent_state, scopes) == (REDIRECT, state, "openid profile email")
    assert db.executed[0][0] == "DELETE FROM auth.oidc_logins WHERE expires_at < now()"
    stored_state, verifier, stored_nonce, expires = db.executed[1][1]
    assert stored_state == token_hash(state) and state not in db.executed[1][1]
    assert stored_nonce == nonce and verifier != challenge and len(state) >= 43
    assert timedelta(minutes=9) < expires - datetime.now(UTC) <= timedelta(minutes=10)
    assert db.commits == 1


def test_each_sign_in_gets_its_own_state_and_nonce():
    idp = provider()
    first, second = sso.start(Db([], []).connect, idp, config()), sso.start(Db([], []).connect, idp, config())
    assert first[1] != second[1]
    assert idp.authorization_url.call_args_list[0].args[2] != idp.authorization_url.call_args_list[1].args[2]


def test_a_state_is_spent_when_it_is_looked_up():
    db = Db([("verifier", "nonce", True)])
    assert sso.take_login(db, "the-state") == ("verifier", "nonce")
    assert db.executed[0][0].startswith("DELETE FROM auth.oidc_logins WHERE state_sha256 = %s RETURNING")
    assert db.executed[0][1] == (token_hash("the-state"),)


@pytest.mark.parametrize("rows", [[], [("verifier", "nonce", False)]], ids=["unknown", "expired"])
def test_an_unknown_or_expired_state_gives_nothing(rows):
    assert sso.take_login(Db(rows), "the-state") is None


# --- who a token stands for ----------------------------------------------------------------------------------


def claims(**overrides):
    return {
        "sub": "subject-1",
        "preferred_username": "alice",
        "name": "Alice A",
        "email": "a@example.test",
        **overrides,
    }


def test_a_known_user_is_found_by_issuer_and_subject_and_left_as_they_are():
    db = Db([(UID, False)])
    assert sso.resolve_user(db, ISSUER, claims(preferred_username="renamed"), config()) == UID
    sql, params = db.executed[0]
    assert "WHERE oidc_issuer = %s AND oidc_subject = %s" in sql and params == (ISSUER, "subject-1")
    assert len(db.executed) == 1  # nothing about the user is taken from the token (its groups aside)


def test_a_disabled_user_is_refused():
    with pytest.raises(sso.SsoDenied) as e:
        sso.resolve_user(Db([(UID, True)]), ISSUER, claims(), config())
    assert e.value.reason == "not_allowed"


def test_the_first_sign_in_creates_the_user_without_a_role_or_a_password():
    db = Db([], [(UID,)])
    assert sso.resolve_user(db, ISSUER, claims(), config()) == UID
    sql, params = db.executed[1]
    assert sql.startswith("INSERT INTO auth.users (username, display_name, email, oidc_issuer, oidc_subject)")
    assert params == ("alice", "Alice A", "a@example.test", ISSUER, "subject-1")
    assert "password" not in sql and not db.statements("INSERT INTO auth.grants")


# --- an account made beforehand for someone's first sign-in ---------------------------------------------------


def test_a_verified_address_takes_the_account_waiting_for_it_once(synced):
    db = Db([], [(UID, False)], [(UID,)])
    token = claims(email=" A@Example.test ", email_verified=True, groups=["g"])
    assert sso.resolve_user(db, ISSUER, token, config()) == UID
    lookup, take = db.executed[1], db.executed[2]
    assert lookup[0] == (
        "SELECT id, disabled FROM auth.users "
        "WHERE sso_pending AND sso_pending_issuer = %s AND lower(btrim(email)) = lower(%s) FOR UPDATE"
    )
    assert lookup[1] == (ISSUER, "A@Example.test")
    assert take[0].startswith(
        "UPDATE auth.users SET oidc_issuer = %s, oidc_subject = %s, sso_pending = FALSE, sso_pending_issuer = NULL"
    )
    assert take[0].endswith("WHERE id = %s AND sso_pending RETURNING id") and take[1] == (ISSUER, "subject-1", UID)
    assert not db.statements("INSERT") and synced == [(UID, ["g"])]


@pytest.mark.parametrize("verified", [None, False, "true", "True", 1, "yes", [True], {"v": True}])
def test_an_address_the_provider_does_not_vouch_for_takes_nothing(verified):
    """Only the boolean true: an address someone typed in at the provider would hand them another person's account."""
    token = claims() if verified is None else claims(email_verified=verified)
    db = Db([], [(UID,)])
    sso.resolve_user(db, ISSUER, token, config())
    assert not [sql for sql, _ in db.executed if "sso_pending" in sql]
    assert len(db.statements("INSERT INTO auth.users")) == 1  # they get an account of their own


@pytest.mark.parametrize("email", [None, "", "   ", 7, ["a@example.test"]])
def test_a_token_without_an_address_takes_nothing(email):
    token = claims(email_verified=True)
    token["email"] = email
    db = Db([], [(UID,)])
    sso.resolve_user(db, ISSUER, token, config())
    assert not [sql for sql, _ in db.executed if "sso_pending" in sql]


@pytest.mark.parametrize(
    "email",
    ["bob@\u0130bm.example", "\u212aate@example.test", "b\u00f6b@example.test", "a" * 243 + "@example.test"],
)
def test_an_address_that_only_folds_or_cuts_down_to_the_accounts_takes_nothing(email):
    """A letter of another script that lowercases to an ASCII one, or an address too long to be one, is not that
    address: the waiting accounts are not even asked."""
    db = Db([], [(UID,)])
    sso.resolve_user(db, ISSUER, claims(email=email, email_verified=True), config())
    assert not [sql for sql, _ in db.executed if "sso_pending" in sql]


def test_an_account_that_stopped_waiting_meanwhile_is_not_taken():
    db = Db([], [(UID, False)], [], [(RID,)])
    assert sso.resolve_user(db, ISSUER, claims(email_verified=True), config()) == RID  # an account of their own
    db = Db(
        [],
        [(UID, False)],
        Duplicate("users_oidc_issuer_oidc_subject_key"),
        Duplicate("users_oidc_issuer_oidc_subject_key"),
        [(RID,)],
    )
    assert sso.resolve_user(db, ISSUER, claims(email_verified=True), config()) == RID


def test_a_new_user_gets_a_grant_of_the_default_role(synced):
    db = Db([], [(RID, False)], [(UID,)], [])
    sso.resolve_user(db, ISSUER, claims(groups=["admins"]), config(default_role="Operator"))
    assert db.executed[1][1] == (list(sso.BY_DEFAULT), "Operator")
    ((sql, params),) = db.statements("INSERT INTO auth.grants")
    assert "'system'" in sql and params == (UID, RID)
    # The provider's groups still give what the groups following them hold
    assert synced == [(UID, ["admins"])]


def test_a_new_user_made_by_another_sign_in_at_the_same_time_gets_no_second_default_grant():
    db = Db([], [(RID, False)], Duplicate("users_oidc_issuer_oidc_subject_key"), [(UID,)])
    assert sso.resolve_user(db, ISSUER, claims(), config(default_role="Operator")) == UID
    assert not db.statements("INSERT INTO auth.grants")


def test_a_default_role_may_hold_only_what_an_operator_holds_and_creating_projects():
    """An allowlist: seeing every project, the operations tools, resetting the data, settings and access
    administration are given to people, and so is any permission added later."""
    assert set(sso.BY_DEFAULT) == {"tokens:Manage", "connectors:Manage", "projects:Create"}
    from common.auth.roles import SYSTEM_ROLES

    seeded = {r.name: {p.value for p in r.permissions} for r in SYSTEM_ROLES}
    assert seeded["Operator"] <= set(sso.BY_DEFAULT)
    # The others see every project's details at least: not for everyone the provider signs in
    for name in ("Pm", "Manager", "Support", "Admin"):
        assert "projects:ViewAll" in seeded[name] - set(sso.BY_DEFAULT), name


def test_a_default_role_that_does_not_exist_refuses_the_sign_in():
    db = Db([], [])
    with pytest.raises(sso.SsoDenied) as e:
        sso.resolve_user(db, ISSUER, claims(), config(default_role="Membr"))
    assert e.value.reason == "config" and not db.statements("INSERT")


def test_a_default_role_that_manages_accounts_or_access_refuses_the_sign_in():
    """Everyone the provider signs in would be an administrator."""
    db = Db([], [(RID, True)])
    with pytest.raises(sso.SsoDenied) as e:
        sso.resolve_user(db, ISSUER, claims(), config(default_role="Admin"))
    assert e.value.reason == "config" and not db.statements("INSERT")


def test_the_default_role_is_not_given_to_an_account_that_exists():
    db = Db([(UID, False)])
    sso.resolve_user(db, ISSUER, claims(), config(default_role="Admin"))
    assert len(db.executed) == 1
    db = Db([], [(UID, False)], [(UID,)])
    sso.resolve_user(db, ISSUER, claims(email_verified=True), config(default_role="Admin"))
    assert not [sql for sql, _ in db.executed if "auth.roles" in sql]  # a taken account keeps the role it was given


def test_no_account_waiting_means_an_account_of_their_own():
    """Accounts someone can already sign in to are never looked at: only the waiting ones are."""
    db = Db([], [], [(UID,)])
    assert sso.resolve_user(db, ISSUER, claims(email_verified=True), config()) == UID
    assert not db.statements("UPDATE") and len(db.statements("INSERT INTO auth.users")) == 1


def test_a_waiting_account_admits_its_person_where_no_accounts_are_created():
    db = Db([], [(UID, False)], [(UID,)])
    assert sso.resolve_user(db, ISSUER, claims(email_verified=True), config(auto_provision=False)) == UID
    db = Db([], [])
    with pytest.raises(sso.SsoDenied):
        sso.resolve_user(db, ISSUER, claims(email_verified=True), config(auto_provision=False))


def test_a_disabled_waiting_account_refuses_the_sign_in_and_makes_no_other():
    db = Db([], [(UID, True)])
    with pytest.raises(sso.SsoDenied) as e:
        sso.resolve_user(db, ISSUER, claims(email_verified=True), config())
    assert e.value.reason == "not_allowed" and not db.statements("UPDATE") and not db.statements("INSERT")


def test_the_required_group_is_checked_before_a_waiting_account_is_looked_for():
    db = Db()
    with pytest.raises(sso.SsoDenied):
        sso.resolve_user(db, ISSUER, claims(email_verified=True, groups=[]), config(required_group="nemesis-users"))
    assert db.executed == []


def test_the_providers_groups_are_applied_to_a_taken_account_too(synced):
    db = Db([], [(UID, False)], [(UID,)])
    token = claims(email_verified=True, groups=["admins"])
    sso.resolve_user(db, ISSUER, token, config())
    assert synced == [(UID, ["admins"])] and not db.statements("INSERT INTO auth.grants")


def test_an_account_that_was_taken_is_found_by_its_subject_afterwards():
    """The address no longer matters: a changed or unverified one signs in to the same account."""
    db = Db([(UID, False)])
    assert sso.resolve_user(db, ISSUER, claims(email="other@example.test"), config()) == UID
    assert len(db.executed) == 1


def test_the_username_falls_back_to_the_email_then_the_subject():
    db = Db([], [(UID,)])
    sso.resolve_user(db, ISSUER, {"sub": "subject-1", "email": "a@example.test"}, config())
    assert db.executed[1][1][0] == "a@example.test"
    db = Db([], [(UID,)])
    sso.resolve_user(db, ISSUER, {"sub": "subject-1", "preferred_username": 7}, config())
    assert db.executed[1][1][0] == "sso-subject-1"


def test_a_taken_username_is_never_linked_to_the_new_user_gets_another_name():
    """A local account called alice stays its owner's: the provider's alice becomes a separate user."""
    db = Db([], Duplicate(sso.USERNAME_INDEX), [(UID,)])
    assert sso.resolve_user(db, ISSUER, claims(), config()) == UID
    inserts = db.statements("INSERT INTO auth.users")
    assert [params[0] for _, params in inserts] == ["alice", "alice (subject-)"]
    assert not db.statements("UPDATE")  # nothing of the existing account was touched


def test_two_first_sign_ins_at_once_end_up_as_one_user():
    db = Db([], Duplicate("users_oidc_issuer_oidc_subject_key"), [(UID,)])
    assert sso.resolve_user(db, ISSUER, claims(), config()) == UID
    assert db.executed[-1][0].startswith("SELECT id FROM auth.users WHERE oidc_issuer = %s AND oidc_subject = %s")


def test_no_account_is_created_when_provisioning_is_off():
    db = Db([])
    with pytest.raises(sso.SsoDenied) as e:
        sso.resolve_user(db, ISSUER, claims(), config(auto_provision=False))
    assert e.value.reason == "not_allowed" and not db.statements("INSERT")


@pytest.mark.parametrize("groups", [None, [], ["other"], "other", [["nemesis-users"]], {"nemesis-users": True}])
def test_someone_outside_the_required_group_is_refused_before_anything_is_read(groups):
    db = Db()
    with pytest.raises(sso.SsoDenied) as e:
        sso.resolve_user(db, ISSUER, claims(groups=groups), config(required_group="nemesis-users"))
    assert e.value.reason == "not_allowed" and db.executed == []


def test_a_member_of_the_required_group_is_accepted():
    db = Db([(UID, False)])
    assert sso.resolve_user(db, ISSUER, claims(groups=["nemesis-users"]), config(required_group="nemesis-users"))
    db = Db([(UID, False)])
    assert sso.resolve_user(db, ISSUER, claims(roles="nemesis-users"), config(required_group="nemesis-users", groups_claim="roles"))  # fmt: skip


def test_each_sign_in_sets_the_groups_that_follow_the_identity_provider(synced):
    db = Db([(UID, False)])
    assert sso.resolve_user(db, ISSUER, claims(groups=["red-team", "blue"]), config()) == UID
    assert synced == [(UID, ["red-team", "blue"])]


def test_a_sign_in_without_the_groups_claim_counts_as_listing_no_groups(synced):
    """Providers leave the claim out for a user in no group: one removed from their last group leaves ours too."""
    db = Db([(UID, False)])
    assert sso.resolve_user(db, ISSUER, claims(), config()) == UID
    assert synced == [(UID, [])]


def test_a_first_sign_in_without_the_groups_claim_joins_no_groups(synced):
    db = Db([], [(UID,)])
    assert sso.resolve_user(db, ISSUER, claims(), config()) == UID
    assert synced == [(UID, [])]


def test_an_empty_groups_claim_leaves_every_group_that_follows_the_identity_provider(synced):
    db = Db([(UID, False)])
    assert sso.resolve_user(db, ISSUER, claims(groups=[]), config()) == UID
    assert synced == [(UID, [])]


def test_a_groups_claim_of_the_wrong_type_counts_as_listing_no_groups(synced):
    db = Db([(UID, False)])
    assert sso.resolve_user(db, ISSUER, claims(groups={"admins": True}), config()) == UID
    assert synced == [(UID, [])]


def logged(event):
    return lambda logs: [entry for entry in logs if entry["event"].startswith(event)]


unmatched_logs = logged("Single sign-on groups that no Nemesis group follows")
left_logs = logged("Single sign-on took the user out of groups that follow the provider")


def test_a_sign_in_logs_the_provider_groups_no_nemesis_group_follows(followed):
    followed.add("red-team")
    with capture_logs() as logs:
        sso.resolve_user(Db([(UID, False)]), ISSUER, claims(groups=["red-team", "b81c-id", "3f2a-id"]), config())
    (entry,) = unmatched_logs(logs)
    assert entry["log_level"] == "info" and entry["user_id"] == str(UID) and entry["groups_claim"] == "groups"
    assert entry["unmatched"] == ["3f2a-id", "b81c-id"] and entry["count"] == 2


def test_a_first_sign_in_logs_the_unfollowed_groups_too():
    with capture_logs() as logs:
        sso.resolve_user(Db([], [(UID,)]), ISSUER, claims(groups=["admins"]), config())
    (entry,) = unmatched_logs(logs)
    assert entry["unmatched"] == ["admins"]


def test_the_logged_unfollowed_groups_are_capped_but_counted():
    groups = [f"group-{i:03}" for i in range(sso.MAX_LOGGED_GROUPS + 5)]
    with capture_logs() as logs:
        sso.resolve_user(Db([(UID, False)]), ISSUER, claims(groups=groups), config())
    (entry,) = unmatched_logs(logs)
    assert entry["unmatched"] == groups[: sso.MAX_LOGGED_GROUPS] and entry["count"] == len(groups)


@pytest.mark.parametrize("groups", [["red-team"], []])
def test_nothing_is_logged_when_every_provider_group_is_followed(followed, groups):
    followed.add("red-team")
    with capture_logs() as logs:
        sso.resolve_user(Db([(UID, False)]), ISSUER, claims(groups=groups), config())
    assert not unmatched_logs(logs) and not left_logs(logs)


def test_leaving_groups_is_logged_with_their_names(left):
    left.extend(["Admins", "Managers"])
    with capture_logs() as logs:
        sso.resolve_user(Db([(UID, False)]), ISSUER, claims(groups=["other"]), config())
    (entry,) = left_logs(logs)
    assert entry["log_level"] == "info" and entry["event"].endswith("follow the provider")
    assert entry["groups"] == ["Admins", "Managers"] and entry["user_id"] == str(UID)


def test_leaving_groups_without_the_groups_claim_is_a_warning_naming_the_settings(left):
    left.append("Admins")
    with capture_logs() as logs:
        sso.resolve_user(Db([(UID, False)]), ISSUER, claims(), config(groups_claim="roles"))
    (entry,) = left_logs(logs)
    assert entry["log_level"] == "warning" and "no groups claim" in entry["event"] and "OIDC_SCOPES" in entry["event"]
    assert entry["groups"] == ["Admins"] and entry["groups_claim"] == "roles"
    assert not unmatched_logs(logs)


@pytest.mark.parametrize("token", [claims(), claims(groups=[]), claims(groups=["red-team"])])
def test_nothing_is_logged_about_leaving_when_no_group_was_left(followed, token):
    followed.add("red-team")
    with capture_logs() as logs:
        sso.resolve_user(Db([(UID, False)]), ISSUER, token, config())
    assert not left_logs(logs)


def test_followed_groups_reads_the_groups_that_follow_the_provider():
    db = Db([("red-team",), ("3f2a-id",)])
    assert FOLLOWED_GROUPS(db) == {"red-team", "3f2a-id"}
    ((sql, _),) = db.executed
    assert sql == "SELECT oidc_group FROM auth.groups WHERE oidc_group IS NOT NULL"


# --- complete and redeem -------------------------------------------------------------------------------------


def test_complete_redeems_the_code_checks_the_token_and_returns_a_one_time_code():
    db = Db([("verifier", "nonce", True)], [(UID, False)], [], [])
    idp = provider(db)
    one_time = sso.complete(db.connect, idp, config(), state="the-state", code="the-code")

    idp.exchange_code.assert_called_once_with("the-code", REDIRECT, "verifier")
    idp.verify_id_token.assert_called_once_with("the-id-token", "nonce")
    insert = db.statements("INSERT INTO auth.sso_codes")[0][1]
    assert insert[0] == token_hash(one_time) and insert[1] == UID and one_time not in insert
    assert timedelta(seconds=50) < insert[2] - datetime.now(UTC) <= timedelta(seconds=60)
    # The state was spent for good before the provider was asked anything; the user and the code come after
    assert db.commits == 2


@pytest.mark.parametrize("rows", [[], [("verifier", "nonce", False)]], ids=["unknown-or-replayed", "expired"])
def test_complete_with_a_spent_or_expired_state_never_reaches_the_provider(rows):
    idp = provider()
    with pytest.raises(sso.SsoDenied) as e:
        sso.complete(Db(rows).connect, idp, config(), state="the-state", code="the-code")
    assert e.value.reason == "expired"
    idp.exchange_code.assert_not_called()


@pytest.mark.parametrize("failing", ["exchange_code", "verify_id_token"])
def test_complete_refuses_when_the_code_or_the_token_is_not_accepted(failing):
    db = Db([("verifier", "nonce", True)])
    idp = provider(db, **{failing: MagicMock(side_effect=OidcError("nonce mismatch"))})
    with pytest.raises(sso.SsoDenied) as e:
        sso.complete(db.connect, idp, config(), state="the-state", code="the-code")
    assert e.value.reason == "failed"
    assert db.commits == 1 and not db.statements("INSERT")


def test_redeem_spends_the_code_and_opens_a_session(monkeypatch):
    create = MagicMock(return_value=("nms_token", NOW))
    monkeypatch.setattr(sso.service, "create_session", create)
    db = Db([(UID, True)])
    assert sso.redeem(db, "one-time", 8) == ("nms_token", NOW)
    assert db.executed[0][0].startswith("DELETE FROM auth.sso_codes c USING auth.users u")
    assert db.executed[0][1] == (token_hash("one-time"),)
    create.assert_called_once_with(db, UID, 8)


@pytest.mark.parametrize("rows", [[], [(UID, False)]], ids=["unknown-or-used", "expired-or-disabled"])
def test_redeem_gives_nothing_for_a_code_that_is_not_good(monkeypatch, rows):
    create = MagicMock()
    monkeypatch.setattr(sso.service, "create_session", create)
    assert sso.redeem(Db(rows), "one-time", 8) is None
    create.assert_not_called()


# --- the routes ----------------------------------------------------------------------------------------------


@pytest.fixture
def flow(monkeypatch):
    """Single sign-on switched on, with the steps behind the routes replaced."""
    settings = SimpleNamespace(
        nemesis_local_login=True,
        nemesis_session_ttl_hours=8,
        nemesis_url=NEMESIS,
        sso_enabled=True,
        oidc_issuer_url=ISSUER,
        oidc_client_id="nemesis",
        oidc_client_secret="",
        oidc_display_name="Example ID",
        oidc_scopes="openid profile email",
        oidc_groups_claim="groups",
        oidc_required_group="",
        oidc_auto_provision=True,
        oidc_default_role="",
    )
    steps = MagicMock()
    steps.LOGIN_TTL, steps.SsoDenied, steps.SsoConfig = sso.LOGIN_TTL, sso.SsoDenied, sso.SsoConfig
    steps.redirect_uri = sso.redirect_uri
    steps.start.return_value = (f"{ISSUER}/auth?state=the-state", "the-state")
    steps.complete.return_value = "one-time-code"
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    monkeypatch.setattr(routes, "sso", steps)
    monkeypatch.setattr(routes, "get_db_pool", MagicMock())
    monkeypatch.setattr(routes, "sso_provider", lambda: (routes._sso_enabled_or_404(), MagicMock(issuer=ISSUER))[1])
    return SimpleNamespace(settings=settings, steps=steps)


def get(test_client, url, cookie=None):
    test_client.cookies.clear()
    headers = {"Cookie": f"{routes.STATE_COOKIE}={cookie}"} if cookie else {}
    with signed_in_as(None):
        return test_client.get(url, headers=headers, follow_redirects=False)


def test_config_says_single_sign_on_is_offered(test_client, flow):
    assert get(test_client, "/auth/config").json() == {"local_login": True, "sso": True, "sso_name": "Example ID"}


@pytest.mark.parametrize("url", ["/auth/oidc/login", "/auth/oidc/callback?state=s&code=c"])
def test_the_routes_do_not_exist_while_single_sign_on_is_off(test_client, flow, url):
    flow.settings.sso_enabled = False
    assert get(test_client, url, cookie="s").status_code == 404
    assert flow.steps.start.call_count == 0 and flow.steps.complete.call_count == 0


def test_login_sends_the_browser_to_the_provider_and_remembers_the_state_in_a_cookie(test_client, flow):
    response = get(test_client, "/auth/oidc/login")
    assert response.status_code == 302 and response.headers["location"] == f"{ISSUER}/auth?state=the-state"
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"{routes.STATE_COOKIE}=the-state;")
    for attribute in ("HttpOnly", "Secure", "SameSite=lax", "Path=/api/auth/oidc", "Max-Age=600"):
        assert attribute in cookie, attribute
    assert flow.steps.start.call_args.args[2].redirect_uri == REDIRECT


def test_login_with_the_provider_down_returns_to_the_sign_in_page(test_client, flow):
    flow.steps.start.side_effect = OidcError("connection refused")
    response = get(test_client, "/auth/oidc/login")
    assert response.status_code == 302 and response.headers["location"] == f"{NEMESIS}login#sso_error=unavailable"
    assert "set-cookie" not in response.headers


def test_callback_hands_the_browser_a_one_time_code_in_a_cookie(test_client, flow):
    response = get(test_client, "/auth/oidc/callback?state=the-state&code=the-code", cookie="the-state")
    assert response.status_code == 302 and response.headers["location"] == f"{NEMESIS}login#sso=done"
    assert flow.steps.complete.call_args.kwargs == {"state": "the-state", "code": "the-code"}
    assert response.headers["cache-control"] == "no-store" and response.headers["referrer-policy"] == "no-referrer"
    cookies = response.headers.get_list("set-cookie")
    assert any(c.startswith(f'{routes.STATE_COOKIE}=""') for c in cookies)  # the state cookie is removed
    # The code goes only to this browser, where no page can read it and no other site can plant one: never in the URL
    (code_cookie,) = [c for c in cookies if c.startswith("__Host-nemesis_sso=")]
    assert code_cookie.startswith("__Host-nemesis_sso=one-time-code;")
    for attribute in ("HttpOnly", "Secure", "SameSite=lax", "Path=/;", "Max-Age="):
        assert attribute in code_cookie, attribute
    assert "one-time-code" not in response.headers["location"]
    assert not urlsplit(response.headers["location"]).query  # nothing the server would log or forward


@pytest.mark.parametrize("cookie", [None, "another-browsers-state"])
def test_callback_in_a_browser_that_did_not_start_the_sign_in_is_refused(test_client, flow, cookie):
    """A callback link opened by someone else (to sign them in as its sender) has no matching cookie."""
    response = get(test_client, "/auth/oidc/callback?state=the-state&code=the-code", cookie=cookie)
    assert response.headers["location"] == f"{NEMESIS}login#sso_error=expired"
    assert flow.steps.complete.call_count == 0 and flow.steps.take_login.call_count == 0


def test_callback_without_a_state_is_refused(test_client, flow):
    response = get(test_client, "/auth/oidc/callback?code=the-code", cookie="the-state")
    assert response.headers["location"] == f"{NEMESIS}login#sso_error=expired"
    assert flow.steps.complete.call_count == 0


@pytest.mark.parametrize("query", ["state=the-state&error=access_denied", "state=the-state"])
def test_callback_with_an_error_from_the_provider_spends_the_state(test_client, flow, query):
    response = get(test_client, f"/auth/oidc/callback?{query}", cookie="the-state")
    assert response.headers["location"] == f"{NEMESIS}login#sso_error=denied"
    assert flow.steps.take_login.call_args.args[1] == "the-state"
    assert flow.steps.complete.call_count == 0


def test_callback_with_an_error_commits_the_spent_state_before_refusing(test_client, flow, monkeypatch):
    """The refusal must not roll back the DELETE that spends the state."""
    outcomes = []

    @contextmanager
    def connection():
        try:
            yield MagicMock()
        except BaseException:
            outcomes.append("rolled back")
            raise
        outcomes.append("committed")

    monkeypatch.setattr(routes, "get_db_pool", lambda: SimpleNamespace(connection=connection))
    response = get(test_client, "/auth/oidc/callback?state=the-state&error=access_denied", cookie="the-state")
    assert response.headers["location"] == f"{NEMESIS}login#sso_error=denied"
    assert flow.steps.take_login.call_count == 1 and outcomes == ["committed"]


def test_callback_hands_complete_a_way_to_take_connections_not_a_held_one(test_client, flow):
    get(test_client, "/auth/oidc/callback?state=the-state&code=the-code", cookie="the-state")
    connect = flow.steps.complete.call_args.args[0]
    assert connect is routes.get_db_pool().connection


@pytest.mark.parametrize("query", ["state=the-state&code=the-code", "state=the-state&error=x"])
def test_callback_removes_the_state_cookie_with_the_attributes_it_was_set_with(test_client, flow, query):
    response = get(test_client, f"/auth/oidc/callback?{query}", cookie="the-state")
    (removal,) = [c for c in response.headers.get_list("set-cookie") if c.startswith(f'{routes.STATE_COOKIE}=""')]
    for attribute in ("Secure", "HttpOnly", "Path=/api/auth/oidc", "SameSite=lax", "Max-Age=0"):
        assert attribute in removal, attribute


def test_callback_reports_a_refusal_as_a_short_code_without_details(test_client, flow):
    flow.steps.complete.side_effect = sso.SsoDenied("not_allowed", "User 123 is disabled")
    response = get(test_client, "/auth/oidc/callback?state=the-state&code=the-code", cookie="the-state")
    assert response.headers["location"] == f"{NEMESIS}login#sso_error=not_allowed"
    assert "disabled" not in response.headers["location"]


def test_sso_token_exchanges_the_code_in_the_cookie_for_a_session(test_client, flow):
    flow.steps.redeem.return_value = ("nms_token", NOW)
    with signed_in_as(None):
        response = test_client.post("/auth/sso/token", headers={"Cookie": "__Host-nemesis_sso=one-time-code"})
    assert response.status_code == 200
    assert response.json() == {"token": "nms_token", "expires_at": "2026-01-01T00:00:00Z"}
    assert flow.steps.redeem.call_args.args[1:] == ("one-time-code", 8)
    removal = response.headers["set-cookie"]
    assert removal.startswith('__Host-nemesis_sso="";')  # spent: the cookie goes too
    # Browsers ignore a removal of a __Host- cookie that isn't Secure itself
    for attribute in ("Secure", "Path=/", "HttpOnly", "SameSite=lax", "Max-Age=0"):
        assert attribute in removal, attribute


def test_sso_token_over_plain_http_uses_the_cookie_without_the_prefix(test_client, flow):
    flow.settings.nemesis_url = "http://localhost:7443/"
    flow.steps.redeem.return_value = ("nms_token", NOW)
    with signed_in_as(None):
        response = test_client.post("/auth/sso/token", headers={"Cookie": "nemesis_sso=one-time-code"})
    assert response.status_code == 200
    removal = response.headers["set-cookie"]
    assert removal.startswith('nemesis_sso="";') and "Secure" not in removal


def test_sso_token_refuses_a_code_that_is_not_good(test_client, flow):
    flow.steps.redeem.return_value = None
    with signed_in_as(None):
        assert test_client.post("/auth/sso/token", headers={"Cookie": "__Host-nemesis_sso=used"}).status_code == 401


def test_sso_token_ignores_a_code_in_the_body(test_client, flow):
    """A code another site gets a victim's page to send (the attacker's own sign-in) is not taken: only the cookie
    the callback set in this browser counts."""
    flow.steps.redeem.return_value = ("nms_token", NOW)
    with signed_in_as(None):
        assert test_client.post("/auth/sso/token", json={"code": "attackers-code"}).status_code == 401
    assert flow.steps.redeem.call_count == 0


# --- the check at startup ------------------------------------------------------------------------------------


def test_startup_check_is_skipped_when_single_sign_on_is_off(monkeypatch):
    provider = MagicMock()
    monkeypatch.setattr(routes, "get_settings", lambda: SimpleNamespace(sso_enabled=False))
    monkeypatch.setattr(routes, "sso_provider", provider)
    assert routes.check_sso_at_startup() is None
    provider.assert_not_called()


def test_startup_check_reads_the_providers_metadata(monkeypatch):
    provider = MagicMock()
    provider.metadata.return_value = SimpleNamespace(issuer=ISSUER)
    monkeypatch.setattr(routes, "get_settings", lambda: SimpleNamespace(sso_enabled=True))
    monkeypatch.setattr(routes, "sso_provider", lambda: provider)
    assert routes.check_sso_at_startup() is True
    provider.metadata.assert_called_once_with()


def test_an_unusable_provider_is_logged_and_does_not_stop_the_start(monkeypatch):
    provider = MagicMock()
    provider.metadata.side_effect = OidcError("Could not read https://idp.example.test/...: refused")
    log = MagicMock()
    monkeypatch.setattr(routes, "get_settings", lambda: SimpleNamespace(sso_enabled=True))
    monkeypatch.setattr(routes, "sso_provider", lambda: provider)
    monkeypatch.setattr(routes, "logger", log)
    assert routes.check_sso_at_startup() is False
    assert "OIDC_ISSUER_URL" in log.exception.call_args.args[0]


def test_config_problems_name_a_default_role_a_sign_in_would_be_refused_for():
    assert sso.config_problems(Db(), config()) == []
    assert "doesn't exist" in sso.config_problems(Db([]), config(default_role="Nope"))[0]
    # Checked as a sign-in checks it
    db = Db([(RID, True)])
    (problem,) = sso.config_problems(db, config(default_role="Admin"))
    assert "OIDC_DEFAULT_ROLE" in problem
    assert sso.config_problems(Db([(RID, False)]), config(default_role="Operator")) == []


def test_the_development_identity_providers_default_role_is_a_seeded_role_a_default_may_be():
    """compose.dev-idp.yaml must keep working as the seeded roles change."""
    from pathlib import Path

    import yaml
    from common.auth.roles import SYSTEM_ROLES

    overlay = yaml.safe_load((Path(__file__).parents[3] / "compose.dev-idp.yaml").read_text())
    environment = overlay["services"]["web-api"]["environment"]
    assert not [e for e in environment if e.startswith("OIDC_GROUP_ROLE_MAP=")]
    role = next(e for e in environment if e.startswith("OIDC_DEFAULT_ROLE=")).split("=", 1)[1]
    seeded = {r.name: {p.value for p in r.permissions} for r in SYSTEM_ROLES}
    assert seeded[role] <= set(sso.BY_DEFAULT)
