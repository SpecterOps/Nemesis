"""Connectors (web_api.connectors): sealing of stored credentials, what connecting stores, and the routes."""

import time
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import UUID

import pytest
from auth_helpers import ADMIN, make_principal, signed_in_as
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind, token_hash
from fastapi import HTTPException
from psycopg.errors import UniqueViolation
from test_sso import Db as ScriptedDb
from web_api.connectors import oauth, routes, sealing, service

UID = UUID("00000000-0000-0000-0000-0000000000aa")
CID = UUID("00000000-0000-0000-0000-0000000000c1")
URL = "https://mcp.example.test/mcp"
NEMESIS = "https://nemesis.example.test/"
CALLBACK = "https://nemesis.example.test/api/connectors/oauth/callback/graph"
NOW = datetime(2026, 1, 1, tzinfo=UTC)
KEY = "k" * 40
SERVER = oauth.ServerMetadata(
    resource=URL,
    issuer="https://auth.example.test",
    authorization_endpoint="https://auth.example.test/authorize",
    token_endpoint="https://auth.example.test/token",
    registration_endpoint="https://auth.example.test/register",
)
CLIENT = {"server": SERVER.as_dict(), "client_id": "client-1", "redirect_uri": CALLBACK, "registered": True}


class Db(ScriptedDb):
    def execute(self, sql, params=None):
        super().execute(sql, params)
        self.rowcount = len(self.current)  # for a write: script as many rows as it should report affected

    def fetchall(self):
        rows, self.current = self.current, []
        return rows


def while_closed(db, value=None, error=None):
    """A server's answer that checks no database connection of DB is held while the server is asked."""

    def answer(*args, **kwargs):
        assert not db.open, "a database connection was held while a server was asked"
        if error is not None:
            raise error
        return value

    return answer


@pytest.fixture(autouse=True)
def secrets_key(monkeypatch):
    settings = SimpleNamespace(
        nemesis_secrets_key=KEY, nemesis_url=NEMESIS, connectors_proxy_url="", nemesis_allow_http_auth=False
    )
    monkeypatch.setattr(sealing, "get_settings", lambda: settings)
    monkeypatch.setattr(routes, "get_settings", lambda: settings)
    monkeypatch.setattr(service, "get_settings", lambda: settings)
    return settings


def connector_row(kind="mcp_oauth", enabled=True, connected_at=None):
    return (CID, "graph", kind, URL, "The graph", enabled, connected_at)


# --- sealing -------------------------------------------------------------------------------------------------


def test_a_sealed_value_opens_again_and_does_not_show_its_content():
    blob = sealing.seal({"token": "user-token"})
    assert b"user-token" not in blob
    assert sealing.unseal(blob) == {"token": "user-token"}
    assert sealing.unseal(memoryview(blob)) == {"token": "user-token"}  # as psycopg returns bytea


def test_a_value_sealed_with_another_key_or_changed_since_does_not_open(secrets_key):
    blob = sealing.seal({"token": "user-token"})
    with pytest.raises(sealing.SealError):
        sealing.unseal(blob[:-2] + b"AA")
    secrets_key.nemesis_secrets_key = "z" * 40
    with pytest.raises(sealing.SealError):
        sealing.unseal(blob)


@pytest.mark.parametrize("key", ["", "short", "k" * 31])
def test_nothing_is_sealed_without_a_long_enough_key(secrets_key, key):
    secrets_key.nemesis_secrets_key = key
    with pytest.raises(sealing.SealError, match="NEMESIS_SECRETS_KEY"):
        sealing.seal({"token": "t"})


# --- connectors ----------------------------------------------------------------------------------------------


def test_the_list_says_which_connectors_the_caller_has_connected():
    db = Db([connector_row(connected_at=NOW), (UUID(int=2), "wiki", "static_bearer", URL, "", True, None)])
    listed = service.list_connectors(db, UID, include_disabled=False)
    assert [(c["name"], c["connected"]) for c in listed] == [("graph", True), ("wiki", False)]
    assert db.executed[0][1] == (UID, False)
    assert "WHERE c.enabled OR %s" in db.executed[0][0]


def test_creating_a_connector_seals_a_client_secret():
    db = Db([(CID,)], [connector_row()])
    service.create_connector(
        db, UID, name="graph", kind="mcp_oauth", url=URL, description="", enabled=True,
        client_id="by-hand", client_secret="s3cret", issuer="https://auth.example.test/",
    )  # fmt: skip
    params = db.executed[0][1]
    assert params[5].obj == {"client_id": "by-hand", "issuer": "https://auth.example.test"}
    assert b"s3cret" not in params[6] and sealing.unseal(params[6]) == {"client_secret": "s3cret"}


@pytest.mark.parametrize(
    "kind, client_id, client_secret, issuer",
    [
        ("static_bearer", "x", None, None),
        ("static_bearer", None, "s", None),
        ("static_bearer", None, None, "https://auth.example.test"),
        ("mcp_oauth", None, "s", None),
        # A client registered by hand names where: otherwise the MCP server's metadata would decide
        ("mcp_oauth", "x", "s", None),
        ("mcp_oauth", None, None, "https://auth.example.test"),
        # Its secret and the users' codes would cross the network in the clear
        ("mcp_oauth", "x", "s", "http://auth.example.test"),
    ],
)
def test_client_details_must_make_sense(kind, client_id, client_secret, issuer):
    with pytest.raises(HTTPException) as raised:
        service.create_connector(
            Db(), UID, name="graph", kind=kind, url=URL, description="", enabled=True,
            client_id=client_id, client_secret=client_secret, issuer=issuer,
        )  # fmt: skip
    assert raised.value.status_code == 422


@pytest.mark.parametrize("kind", ["mcp_oauth", "static_bearer"])
def test_a_connector_at_an_http_url_is_refused(kind, secrets_key):
    def create():
        service.create_connector(
            Db([(CID,)], [connector_row(kind)]), UID, name="graph", kind=kind, url="http://mcp.example.test/mcp",
            description="", enabled=True, client_id=None, client_secret=None, issuer=None,
        )  # fmt: skip

    with pytest.raises(HTTPException) as raised:
        create()
    assert raised.value.status_code == 422 and "https" in raised.value.detail
    secrets_key.nemesis_allow_http_auth = True  # development
    create()


def test_a_connector_whose_issuer_is_at_an_http_url_is_refused(secrets_key):
    def create():
        service.create_connector(
            Db([(CID,)], [connector_row()]), UID, name="graph", kind="mcp_oauth", url=URL, description="",
            enabled=True, client_id="by-hand", client_secret=None, issuer="http://auth.example.test",
        )  # fmt: skip

    with pytest.raises(HTTPException) as raised:
        create()
    assert raised.value.status_code == 422 and "issuer must be https" in raised.value.detail
    secrets_key.nemesis_allow_http_auth = True  # development
    create()


def test_a_taken_name_is_a_conflict():
    with pytest.raises(HTTPException) as raised:
        service.create_connector(
            Db(UniqueViolation("dup")), UID, name="graph", kind="static_bearer", url=URL, description="",
            enabled=True, client_id=None, client_secret=None, issuer=None,
        )  # fmt: skip
    assert raised.value.status_code == 409


def test_deleting_an_unknown_connector_is_not_found():
    with pytest.raises(HTTPException) as raised:
        service.delete_connector(Db([]), CID)
    assert raised.value.status_code == 404


# --- connecting with a token ---------------------------------------------------------------------------------


def test_a_pasted_token_is_stored_sealed():
    db = Db([connector_row("static_bearer")], [])
    service.connect_with_token(db, UID, CID, "user-token")
    user_id, connector_id, blob = db.executed[1][1]
    assert (user_id, connector_id) == (UID, CID)
    assert sealing.unseal(blob) == {"token": "user-token"}
    assert "user-token" not in str(db.executed)


@pytest.mark.parametrize(
    "row, status",
    [(None, 404), (connector_row("static_bearer", enabled=False), 409), (connector_row("mcp_oauth"), 422)],
)
def test_a_token_is_only_taken_for_an_enabled_connector_of_that_kind(row, status):
    with pytest.raises(HTTPException) as raised:
        service.connect_with_token(Db([row] if row else []), UID, CID, "user-token")
    assert raised.value.status_code == status


# --- connecting with OAuth -----------------------------------------------------------------------------------


@pytest.fixture
def server(monkeypatch):
    """The OAuth steps, replaced: what the server would answer."""
    steps = MagicMock()
    steps.discover.return_value = SERVER
    steps.register.return_value = "client-1"
    for name in ("ServerMetadata", "TokenSet", "OAuthError", "ReauthorizationRequired", "authorization_url"):
        setattr(steps, name, getattr(oauth, name))
    monkeypatch.setattr(service, "oauth", steps)
    return steps


def test_the_first_connection_discovers_the_server_and_registers_once(server):
    db = Db([connector_row()], [(None,)], [(None,)], [], [], [])
    server.discover.side_effect = while_closed(db, SERVER)
    server.register.side_effect = while_closed(db, "client-1")
    url, state = service.start_oauth(db.connect, "http", UID, CID, NEMESIS)

    server.discover.assert_called_once_with("http", URL)
    server.register.assert_called_once_with("http", SERVER, CALLBACK, "Nemesis")
    # Kept under the row's lock, after checking nobody registered one meanwhile
    assert db.executed[2][0].endswith("FOR UPDATE")
    assert db.executed[3][1][0].obj == CLIENT
    stored_state, user_id, connector_id, verifier, _ = db.executed[5][1]
    assert (stored_state, user_id, connector_id) == (token_hash(state), UID, CID)
    assert state not in str(db.executed[5][1])
    assert f"state={state}" in url and "code_challenge_method=S256" in url and verifier not in url
    assert db.commits == 2


def test_later_connections_reuse_the_registered_client(server):
    db = Db([connector_row()], [(CLIENT,)], [], [])
    url, _ = service.start_oauth(db.connect, "http", UID, CID, NEMESIS)
    server.discover.assert_not_called()
    server.register.assert_not_called()
    assert "client_id=client-1" in url and db.commits == 1


def test_a_client_another_connection_registered_meanwhile_is_used_instead(server):
    """Two first connections at once: the second to finish uses the first's client, and stores nothing of its own."""
    server.register.return_value = "client-2"
    db = Db([connector_row()], [(None,)], [(CLIENT,)], [], [])
    url, _ = service.start_oauth(db.connect, "http", UID, CID, NEMESIS)
    assert "client_id=client-1" in url
    assert not db.statements("UPDATE auth.connectors")


def test_a_connector_changed_otherwise_while_registering_is_a_conflict(server):
    db = Db([connector_row()], [(None,)], [({"client_id": "by-hand", "issuer": SERVER.issuer},)])
    with pytest.raises(HTTPException) as raised:
        service.start_oauth(db.connect, "http", UID, CID, NEMESIS)
    assert raised.value.status_code == 409
    assert not db.statements("UPDATE") and not db.statements("INSERT")


def test_a_connector_deleted_while_registering_is_not_found(server):
    db = Db([connector_row()], [(None,)], [])
    with pytest.raises(HTTPException) as raised:
        service.start_oauth(db.connect, "http", UID, CID, NEMESIS)
    assert raised.value.status_code == 404 and not db.statements("INSERT")


def test_a_client_registered_for_another_address_of_nemesis_is_registered_again(server):
    old = {**CLIENT, "redirect_uri": "https://old.example.test/cb"}
    db = Db([connector_row()], [(old,)], [(old,)], [], [], [])
    service.start_oauth(db.connect, "http", UID, CID, NEMESIS)
    server.register.assert_called_once()


def test_a_client_id_set_by_the_administrator_is_used_without_registering(server):
    by_hand = {"client_id": "by-hand", "issuer": SERVER.issuer}
    db = Db([connector_row()], [(by_hand,)], [(by_hand,)], [], [], [])
    url, _ = service.start_oauth(db.connect, "http", UID, CID, NEMESIS)
    server.register.assert_not_called()
    assert "client_id=by-hand" in url
    assert db.executed[3][1][0].obj["registered"] is False
    assert db.executed[3][1][0].obj["issuer"] == SERVER.issuer


def test_a_server_naming_another_authorization_server_than_the_hand_registered_client_is_refused(server):
    """The MCP server's metadata must not send the administrator's client secret (and users' codes) elsewhere."""
    db = Db([connector_row()], [({"client_id": "by-hand", "issuer": "https://login.example.test"},)])
    with pytest.raises(HTTPException) as raised:
        service.start_oauth(db.connect, "http", UID, CID, NEMESIS)
    assert raised.value.status_code == 502 and "login.example.test" in raised.value.detail
    assert len(db.executed) == 2  # nothing stored


def test_each_connector_has_its_own_callback(server):
    db = Db([connector_row()], [(None,)], [(None,)], [], [], [])
    service.start_oauth(db.connect, "http", UID, CID, NEMESIS)
    server.register.assert_called_once_with("http", SERVER, CALLBACK, "Nemesis")
    assert service.redirect_uri(NEMESIS, "other") != CALLBACK


def test_a_server_that_cannot_be_used_is_a_bad_gateway_and_stores_nothing(server):
    db = Db([connector_row()], [(None,)])
    server.discover.side_effect = while_closed(db, error=oauth.OAuthError("No authorization server metadata was found"))
    with pytest.raises(HTTPException) as raised:
        service.start_oauth(db.connect, "http", UID, CID, NEMESIS)
    assert raised.value.status_code == 502 and len(db.executed) == 2


def test_connecting_is_refused_before_the_user_is_sent_away_when_nothing_could_be_stored(server, secrets_key):
    secrets_key.nemesis_secrets_key = ""
    with pytest.raises(HTTPException) as raised:
        service.start_oauth(Db([connector_row()]).connect, "http", UID, CID, NEMESIS)
    assert raised.value.status_code == 503
    server.discover.assert_not_called()


def test_a_state_is_spent_when_it_is_looked_up():
    db = Db([(UID, CID, "the-verifier", True)])
    assert service.take_login(db, "the-state") == (UID, CID, "the-verifier")
    sql, params = db.executed[0]
    assert sql.startswith("DELETE FROM auth.connector_logins") and params == (token_hash("the-state"),)


@pytest.mark.parametrize("rows", [[], [(UID, CID, "v", False)]])
def test_an_unknown_or_expired_state_gives_nothing(rows):
    assert service.take_login(Db(rows), "the-state") is None


def complete(db, name="graph", iss=None, login=(UID, CID, "the-verifier")):
    return service.complete_oauth(
        db.connect, "http", login, code="the-code", iss=iss, connector_name=name, nemesis_url=NEMESIS
    )


def test_completing_redeems_the_code_and_stores_the_tokens_sealed(server):
    db = Db([("graph", CLIENT, None)], [("graph", CLIENT, None)], [])
    server.exchange_code.side_effect = while_closed(db, oauth.TokenSet("at-1", "rt-1", 2_000_000_000.0))
    assert complete(db) == "graph"

    server.exchange_code.assert_called_once_with("http", SERVER, "client-1", "the-code", CALLBACK, "the-verifier", None)
    user_id, connector_id, blob = db.executed[2][1]
    assert (user_id, connector_id) == (UID, CID)
    assert sealing.unseal(blob) == {"access_token": "at-1", "refresh_token": "rt-1", "expires_at": 2_000_000_000.0}
    for sql, _ in db.executed[:2]:  # checked before the code is redeemed, and again before the tokens are stored
        assert "NOT u.disabled" in sql and "c.enabled" in sql
    assert db.commits == 2


def test_completing_fails_when_the_connector_or_user_is_gone(server):
    with pytest.raises(service.ConnectFailed) as raised:
        complete(Db([]), login=(UID, CID, "v"))
    assert raised.value.reason == "unavailable"
    server.exchange_code.assert_not_called()


def test_completing_stores_nothing_when_the_user_or_connector_went_away_during_the_exchange(server):
    server.exchange_code.return_value = oauth.TokenSet("at-1", "rt-1", 2_000_000_000.0)
    db = Db([("graph", CLIENT, None)], [])
    with pytest.raises(service.ConnectFailed) as raised:
        complete(db)
    assert raised.value.reason == "unavailable" and not db.statements("INSERT")


def test_a_code_that_came_back_to_another_connectors_callback_is_not_redeemed(server):
    """The state was issued for "graph": a code arriving at "evil"'s callback is not taken to graph's token endpoint."""
    with pytest.raises(service.ConnectFailed) as raised:
        complete(Db([("graph", CLIENT, None)]), name="evil")
    assert raised.value.reason == "expired"
    server.exchange_code.assert_not_called()


def test_a_code_from_another_authorization_server_is_not_redeemed(server):
    server.check_callback_issuer.side_effect = oauth.check_callback_issuer
    with pytest.raises(service.ConnectFailed) as raised:
        complete(Db([("graph", CLIENT, None)]), iss="https://evil.example.test")
    assert raised.value.reason == "failed"
    server.exchange_code.assert_not_called()


def test_completing_fails_when_the_server_refuses_the_code(server):
    server.exchange_code.side_effect = oauth.OAuthError("invalid_grant")
    db = Db([("graph", CLIENT, None)])
    with pytest.raises(service.ConnectFailed) as raised:
        complete(db)
    assert raised.value.reason == "failed" and len(db.executed) == 1


# --- using a connection --------------------------------------------------------------------------------------


def stored(kind="mcp_oauth", claimed=False, **secret):
    values = {"access_token": "at-1", "refresh_token": "rt-1", "expires_at": time.time() + 3600}
    blob = sealing.seal(secret if kind == "static_bearer" else {**values, **secret})
    return ("graph", kind, URL, CLIENT if kind == "mcp_oauth" else None, None, blob, claimed)


@pytest.fixture
def no_waiting(monkeypatch):
    sleeps = []
    monkeypatch.setattr(service.time, "sleep", sleeps.append)
    return sleeps


def use(db):
    return service.usable_connection(db.connect, "http", UID, CID)


def test_a_pasted_token_is_used_as_it_is(server):
    db = Db([stored("static_bearer", token="user-token")])
    assert use(db) == {"name": "graph", "url": URL, "token": "user-token"}


def test_an_access_token_that_is_still_good_is_used_without_asking_the_server(server):
    db = Db([stored()])
    assert use(db)["token"] == "at-1"
    server.refresh.assert_not_called()
    sql, params = db.executed[0]
    assert params == (UID, CID) and "c.enabled" in sql and "FOR UPDATE" not in sql
    assert len(db.executed) == 1  # nothing written


def test_an_expired_access_token_is_renewed_and_the_rotated_refresh_token_kept(server):
    row = stored(expires_at=time.time() - 5)
    db = Db([row], [()], [()])
    server.refresh.side_effect = while_closed(db, oauth.TokenSet("at-2", "rt-2", 2_000_000_000.0))
    assert use(db)["token"] == "at-2"

    server.refresh.assert_called_once_with("http", SERVER, "client-1", "rt-1", None)
    claim_sql, claim_params = db.executed[1]
    assert claim_sql.startswith("UPDATE auth.user_connections SET refresh_claimed_until = now() + %s")
    assert "secret = %s" in claim_sql and "refresh_claimed_until <= now()" in claim_sql
    assert claim_params == (service.REFRESH_LEASE, UID, CID, row[5])
    sql, (blob, user_id, connector_id, replaced) = db.executed[2]
    assert sql.startswith("UPDATE auth.user_connections SET secret = %s, refresh_claimed_until = NULL")
    assert (user_id, connector_id, replaced) == (UID, CID, row[5])  # only over the tokens that were renewed
    assert sealing.unseal(blob) == {"access_token": "at-2", "refresh_token": "rt-2", "expires_at": 2_000_000_000.0}
    assert db.commits == 2  # the read and the claim, then the new tokens


def test_a_renewal_another_request_claimed_first_is_waited_for_not_repeated(server, no_waiting):
    """Its claim lost to another request's: the refresh token is not used a second time; the result is read."""
    db = Db([stored(expires_at=0)], [], [stored(access_token="at-2")])
    assert use(db)["token"] == "at-2"
    server.refresh.assert_not_called()
    assert no_waiting == [service.REFRESH_POLL_SECONDS]


def test_a_renewal_in_progress_elsewhere_is_waited_for(server, no_waiting):
    db = Db([stored(expires_at=0, claimed=True)], [stored(access_token="at-2")])
    assert use(db)["token"] == "at-2"
    server.refresh.assert_not_called()
    assert not db.statements("UPDATE")


def test_a_renewal_that_takes_too_long_elsewhere_gives_up_without_renewing(server, no_waiting, monkeypatch):
    monkeypatch.setattr(service, "REFRESH_WAIT_SECONDS", 0.0)
    db = Db([stored(expires_at=0, claimed=True)])
    assert use(db) is None
    server.refresh.assert_not_called()
    assert no_waiting == []


def test_a_renewed_grant_replaced_meanwhile_is_not_stored_over_the_new_one(server):
    """The user disconnected or connected again while the server was asked."""
    server.refresh.return_value = oauth.TokenSet("at-2", "rt-2", 2_000_000_000.0)
    db = Db([stored(expires_at=0)], [()], [])
    assert use(db) is None


def test_a_grant_the_server_no_longer_accepts_is_removed(server):
    row = stored(expires_at=0)
    db = Db([row], [()], [])
    server.refresh.side_effect = while_closed(db, error=oauth.ReauthorizationRequired("invalid_grant"))
    assert use(db) is None
    sql, params = db.executed[2]
    assert sql.startswith("DELETE FROM auth.user_connections") and params == (UID, CID, row[5])


def test_an_expired_token_that_cannot_be_renewed_is_removed(server):
    db = Db([stored(expires_at=0, refresh_token=None)], [])
    assert use(db) is None
    assert db.executed[1][0].startswith("DELETE FROM auth.user_connections")
    server.refresh.assert_not_called()


def test_a_server_that_is_down_leaves_the_connection_in_place_for_the_next_try(server):
    row = stored(expires_at=0)
    server.refresh.side_effect = oauth.OAuthError("HTTP 503")
    db = Db([row], [()], [()])
    assert use(db) is None
    sql, params = db.executed[2]
    assert sql.startswith("UPDATE auth.user_connections SET refresh_claimed_until = NULL")  # the claim is released
    assert params == (UID, CID, row[5]) and not db.statements("DELETE")


def test_a_credential_sealed_with_another_key_is_not_used(server, secrets_key):
    row = stored()
    secrets_key.nemesis_secrets_key = "z" * 40
    assert use(Db([row])) is None


def test_nothing_is_used_for_a_connection_that_is_not_there(server):
    assert use(Db([])) is None


# --- routes --------------------------------------------------------------------------------------------------


@pytest.fixture
def steps(monkeypatch):
    """The service behind the routes, replaced."""
    fake = MagicMock()
    fake.LOGIN_TTL, fake.ConnectFailed, fake.redirect_uri, fake.CALLBACK_PATH = (
        service.LOGIN_TTL,
        service.ConnectFailed,
        service.redirect_uri,
        service.CALLBACK_PATH,
    )
    connector = {
        "id": CID, "name": "graph", "kind": "mcp_oauth", "url": URL, "description": "", "enabled": True,
        "connected": False, "connected_at": None,
    }  # fmt: skip
    fake.list_connectors.return_value = [connector]
    fake.create_connector.return_value = fake.update_connector.return_value = connector
    fake.start_oauth.return_value = ("https://auth.example.test/authorize?state=the-state", "the-state")
    fake.take_login.return_value = (UID, CID, "the-verifier")
    fake.complete_oauth.return_value = "graph"
    monkeypatch.setattr(routes, "service", fake)
    monkeypatch.setattr(routes, "get_db_pool", MagicMock())
    return fake


OPERATOR = make_principal(Permission.FILES_LIST)
# Connects their own account to connectors (connectors:Manage); setting connectors up is settings:Manage
MANAGER = make_principal(Permission.CONNECTORS_MANAGE)
NEW = {"name": "graph", "kind": "mcp_oauth", "url": URL}


def test_anyone_signed_in_lists_connectors_but_only_managers_see_switched_off_ones(test_client, steps):
    with signed_in_as(OPERATOR):
        assert test_client.get("/connectors").json()[0]["name"] == "graph"
    assert steps.list_connectors.call_args.kwargs == {"include_disabled": False}
    with signed_in_as(ADMIN):
        test_client.get("/connectors")
    assert steps.list_connectors.call_args.kwargs == {"include_disabled": True}


def test_only_holders_of_connectors_manage_add_change_or_delete(test_client, steps):
    with signed_in_as(OPERATOR):
        assert test_client.post("/connectors", json=NEW).status_code == 403
        assert test_client.patch(f"/connectors/{CID}", json={"enabled": False}).status_code == 403
        assert test_client.delete(f"/connectors/{CID}").status_code == 403
    with signed_in_as(ADMIN):
        assert test_client.post("/connectors", json=NEW).status_code == 201
        assert test_client.patch(f"/connectors/{CID}", json={"enabled": False}).status_code == 200
        assert test_client.delete(f"/connectors/{CID}").status_code == 204
    assert steps.update_connector.call_args.args[-1] == {"enabled": False}


def test_an_api_token_cannot_manage_connectors_or_connect(test_client, steps):
    with signed_in_as(make_principal(*Permission, credential=TokenKind.API)):
        assert test_client.post("/connectors", json=NEW).status_code == 403
        assert test_client.delete(f"/connectors/{CID}").status_code == 403
        assert test_client.post(f"/connectors/{CID}/connect", json={"token": "t"}).status_code == 403
    steps.create_connector.assert_not_called()
    steps.connect_with_token.assert_not_called()


@pytest.mark.parametrize(
    "body",
    [
        {**NEW, "name": "Graph"},
        {**NEW, "name": "a b"},
        {**NEW, "kind": "basic"},
        {**NEW, "url": "ftp://mcp.example.test"},
        {**NEW, "url": "https://user:pw@mcp.example.test/mcp"},
        {**NEW, "url": "https://mcp.example.test/mcp#x"},
        {**NEW, "url": "https:///mcp"},
        {**NEW, "url": " https://mcp.example.test/mcp"},
        {**NEW, "url": "https://mcp.example.test/m\tcp"},
        {**NEW, "extra": 1},
        {**NEW, "client_id": "c", "issuer": "ftp://auth.example.test"},
        {**NEW, "client_id": "c", "issuer": "auth.example.test"},
        {**NEW, "client_id": "c", "issuer": "https://user:pw@auth.example.test"},
        {**NEW, "client_id": "c", "issuer": "https://auth.example.test/#x"},
        {**NEW, "client_id": "c", "issuer": "https://auth.example.test/?tenant=a"},
    ],
)
def test_a_connector_must_have_a_plain_name_a_known_kind_and_a_usable_url(test_client, steps, body):
    with signed_in_as(ADMIN):
        assert test_client.post("/connectors", json=body).status_code == 422
    steps.create_connector.assert_not_called()


def test_a_connectors_url_and_issuer_are_stored_with_a_lower_case_scheme(test_client, steps):
    """The database only takes URLs starting with a lower-case http(s)://, and the scheme is compared as stored."""
    body = {**NEW, "url": "HTTPS://MCP.example.test/mcp", "client_id": "c", "issuer": "Https://auth.example.test"}
    with signed_in_as(ADMIN):
        assert test_client.post("/connectors", json=body).status_code == 201
    kwargs = steps.create_connector.call_args.kwargs
    assert kwargs["url"] == "https://MCP.example.test/mcp" and kwargs["issuer"] == "https://auth.example.test"


def test_a_connectors_url_and_kind_cannot_be_changed(test_client, steps):
    with signed_in_as(ADMIN):
        assert test_client.patch(f"/connectors/{CID}", json={"url": "https://other.example.test"}).status_code == 422
        assert test_client.patch(f"/connectors/{CID}", json={"kind": "static_bearer"}).status_code == 422


def test_connecting_with_a_token_stores_it_for_the_caller(test_client, steps):
    with signed_in_as(MANAGER):
        response = test_client.post(f"/connectors/{CID}/connect", json={"token": "user-token"})
    assert response.json() == {"connected": True, "authorization_url": None}
    assert steps.connect_with_token.call_args.args[1:] == (MANAGER.user_id, CID, "user-token")
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize("token", ["", "with space", "line\nbreak", "x" * 9000])
def test_a_token_that_could_not_be_a_header_value_is_refused(test_client, steps, token):
    with signed_in_as(MANAGER):
        assert test_client.post(f"/connectors/{CID}/connect", json={"token": token}).status_code == 422


def test_connecting_with_oauth_returns_where_to_go_and_remembers_the_state_in_a_cookie(test_client, steps):
    with signed_in_as(MANAGER):
        response = test_client.post(f"/connectors/{CID}/connect", json={})
    assert response.json() == {
        "connected": False,
        "authorization_url": "https://auth.example.test/authorize?state=the-state",
    }
    assert steps.start_oauth.call_args.args[2:] == (MANAGER.user_id, CID, NEMESIS)
    # A way to take connections, not a held one: the connector's servers are asked in between
    assert steps.start_oauth.call_args.args[0] is routes.get_db_pool().connection
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"{routes.STATE_COOKIE}=the-state;")
    # Sent to every connector's callback (each has its own)
    assert "HttpOnly" in cookie and "Secure" in cookie and "Path=/api/connectors/oauth/callback;" in cookie
    assert response.headers["cache-control"] == "no-store"


def callback(test_client, query, cookie="the-state", name="graph"):
    test_client.cookies.clear()
    headers = {"Cookie": f"{routes.STATE_COOKIE}={cookie}"} if cookie else {}
    with signed_in_as(None):  # the browser arrives without a token
        return test_client.get(f"/connectors/oauth/callback/{name}?{query}", headers=headers, follow_redirects=False)


def test_the_callback_completes_the_connection_and_returns_to_the_account_page(test_client, steps):
    response = callback(test_client, "state=the-state&code=the-code")
    assert response.status_code == 302
    assert response.headers["location"] == f"{NEMESIS}settings/connections#connector=graph"
    assert response.headers["referrer-policy"] == "no-referrer"
    removal = response.headers["set-cookie"]
    assert removal.startswith(f'{routes.STATE_COOKIE}="";')
    # With the attributes it was set with, so that the browser drops the Secure cookie
    for attribute in ("Secure", "HttpOnly", "Path=/api/connectors/oauth/callback", "SameSite=lax", "Max-Age=0"):
        assert attribute in removal, attribute
    assert steps.complete_oauth.call_args.args[0] is routes.get_db_pool().connection
    assert steps.complete_oauth.call_args.args[2] == (UID, CID, "the-verifier")
    assert steps.complete_oauth.call_args.kwargs == {
        "code": "the-code",
        "iss": None,
        "connector_name": "graph",
        "nemesis_url": NEMESIS,
    }


def test_the_callback_passes_on_the_issuer_the_server_named(test_client, steps):
    callback(test_client, "state=the-state&code=the-code&iss=https%3A%2F%2Fauth.example.test", name="graph")
    assert steps.complete_oauth.call_args.kwargs["iss"] == "https://auth.example.test"


@pytest.mark.parametrize("cookie", [None, "another-state"])
def test_the_callback_in_a_browser_that_did_not_start_the_connection_is_refused(test_client, steps, cookie):
    response = callback(test_client, "state=the-state&code=the-code", cookie=cookie)
    assert response.headers["location"] == f"{NEMESIS}settings/connections#connector_error=expired"
    steps.take_login.assert_not_called()
    steps.complete_oauth.assert_not_called()


@pytest.mark.parametrize("query", ["state=the-state&error=access_denied", "state=the-state"])
def test_the_callback_with_an_error_from_the_server_spends_the_state(test_client, steps, query):
    response = callback(test_client, query)
    assert response.headers["location"] == f"{NEMESIS}settings/connections#connector_error=denied"
    steps.take_login.assert_called_once()
    steps.complete_oauth.assert_not_called()


def test_the_callback_with_a_spent_state_is_refused(test_client, steps):
    steps.take_login.return_value = None
    response = callback(test_client, "state=the-state&code=the-code")
    assert response.headers["location"] == f"{NEMESIS}settings/connections#connector_error=expired"
    steps.complete_oauth.assert_not_called()


def test_the_callback_reports_a_failure_as_a_short_code_without_details(test_client, steps):
    steps.complete_oauth.side_effect = service.ConnectFailed("failed", "graph: invalid_grant from 10.0.0.5")
    response = callback(test_client, "state=the-state&code=the-code")
    assert response.headers["location"] == f"{NEMESIS}settings/connections#connector_error=failed"


def test_only_users_of_the_chatbot_connect(test_client, steps):
    with signed_in_as(OPERATOR):
        assert test_client.post(f"/connectors/{CID}/connect", json={"token": "user-token"}).status_code == 403
        assert test_client.post(f"/connectors/{CID}/connect", json={}).status_code == 403
    steps.connect_with_token.assert_not_called()
    steps.start_oauth.assert_not_called()


def test_disconnecting_removes_only_the_callers_own_connection(test_client, steps):
    with signed_in_as(OPERATOR):
        assert test_client.delete(f"/connectors/{CID}/connection").status_code == 204
    assert steps.disconnect.call_args.args[1:] == (OPERATOR.user_id, CID)


def test_the_chatbot_gets_the_callers_usable_connections(steps):
    other = UUID(int=7)
    steps.connected_ids.return_value = [CID, other]
    steps.usable_connection.side_effect = [None, {"name": "wiki", "url": URL, "token": "t"}]
    assert routes.connections_for(OPERATOR) == [{"name": "wiki", "url": URL, "token": "t"}]
    # Handed a way to take connections, not a held one: renewing a token asks the server
    assert steps.usable_connection.call_args.args[0] is routes.get_db_pool().connection
    assert [call.args[2:] for call in steps.usable_connection.call_args_list] == [
        (OPERATOR.user_id, CID),
        (OPERATOR.user_id, other),
    ]


def test_requests_to_connectors_use_the_proxy_and_never_follow_redirects(secrets_key, monkeypatch):
    seen = {}
    monkeypatch.setattr(routes.httpx, "Client", lambda **kwargs: seen.update(kwargs))
    routes.http_client()
    assert seen == {"proxy": None, "trust_env": False, "follow_redirects": False, "timeout": 10.0}
    secrets_key.connectors_proxy_url = "http://connectors:pw@egress-proxy:3128"
    routes.http_client()
    assert seen["proxy"] == "http://connectors:pw@egress-proxy:3128"
