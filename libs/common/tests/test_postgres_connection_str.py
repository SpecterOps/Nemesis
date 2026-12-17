"""get_postgres_connection_str must survive any characters in the credentials (Dapr mocked)."""

from unittest.mock import MagicMock

import pytest
from common import db
from psycopg.conninfo import conninfo_to_dict


def _client(secrets: dict) -> MagicMock:
    client = MagicMock()
    client.get_secret.side_effect = lambda store_name, key: MagicMock(secret={key: secrets[key]})
    return client


def _secrets(user="nemesis", password="Qwerty12345"):
    return {
        "POSTGRES_USER": user,
        "POSTGRES_PASSWORD": password,
        "POSTGRES_HOST": "pgbouncer",
        "POSTGRES_PORT": "5432",
        "POSTGRES_DB": "enrichment",
        "POSTGRES_PARAMETERS": "sslmode=disable",
    }


@pytest.fixture(autouse=True)
def _no_cache():
    db.get_postgres_connection_str.cache_clear()
    yield
    db.get_postgres_connection_str.cache_clear()


@pytest.mark.parametrize(
    "password",
    ["Qwerty12345", "p@ss:w/rd", "with space", "plus+sign", 'quo"te', "per%cent", "h#sh?q=1&x", "ünïcødé"],
)
def test_password_round_trips_through_libpq(password):
    url = db.get_postgres_connection_str(_client(_secrets(password=password)))
    parsed = conninfo_to_dict(url)
    assert parsed["password"] == password
    assert parsed["user"] == "nemesis"
    assert parsed["host"] == "pgbouncer"
    assert parsed["dbname"] == "enrichment"
    assert parsed["sslmode"] == "disable"


def test_user_is_encoded_too():
    url = db.get_postgres_connection_str(_client(_secrets(user="svc@corp")))
    assert conninfo_to_dict(url)["user"] == "svc@corp"


def test_missing_secret_is_reported():
    client = MagicMock()
    client.get_secret.side_effect = RuntimeError("store down")
    with pytest.raises(ValueError, match="Failed to fetch POSTGRES_USER"):
        db.get_postgres_connection_str(client)


# --- a service's own role (get_role_connection_str) ---


def _role_secrets(password="R0le pw@:/"):
    secrets = _secrets()
    del secrets["POSTGRES_USER"], secrets["POSTGRES_PASSWORD"]
    return {**secrets, "SVC_DB_PASSWORD": password}


def test_a_role_logs_in_with_its_own_password_at_the_same_database():
    url = db.get_role_connection_str("nemesis_svc", "SVC_DB_PASSWORD", _client(_role_secrets()))
    parsed = conninfo_to_dict(url)
    assert (parsed["user"], parsed["password"]) == ("nemesis_svc", "R0le pw@:/")
    assert (parsed["host"], parsed["port"], parsed["dbname"], parsed["sslmode"]) == (
        "pgbouncer",
        "5432",
        "enrichment",
        "disable",
    )


def test_a_role_never_reads_the_owners_login():
    client = _client(_role_secrets())
    db.get_role_connection_str("nemesis_svc", "SVC_DB_PASSWORD", client)
    asked = {call.kwargs["key"] for call in client.get_secret.call_args_list}
    assert asked == {"SVC_DB_PASSWORD", "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB", "POSTGRES_PARAMETERS"}


def test_a_role_may_name_another_database_on_the_same_server():
    """The agents service reaches Phoenix's and LiteLLM's databases as its own role (one function in each)."""
    client = _client(_role_secrets())
    url = db.get_role_connection_str("nemesis_svc", "SVC_DB_PASSWORD", client, database="phoenix")
    parsed = conninfo_to_dict(url)
    assert (parsed["user"], parsed["password"], parsed["dbname"]) == ("nemesis_svc", "R0le pw@:/", "phoenix")
    assert (parsed["host"], parsed["port"], parsed["sslmode"]) == ("pgbouncer", "5432", "disable")
    asked = {call.kwargs["key"] for call in client.get_secret.call_args_list}
    assert not {"POSTGRES_USER", "POSTGRES_PASSWORD"} & asked


def test_a_database_name_is_encoded():
    url = db.get_role_connection_str("nemesis_svc", "SVC_DB_PASSWORD", _client(_role_secrets()), database="a/b?c")
    assert conninfo_to_dict(url)["dbname"] == "a/b?c"


def test_a_role_without_a_password_is_refused():
    with pytest.raises(ValueError, match="SVC_DB_PASSWORD is empty: nemesis_svc can't log in"):
        db.get_role_connection_str("nemesis_svc", "SVC_DB_PASSWORD", _client(_role_secrets(password="")))


def test_a_missing_role_password_secret_is_reported():
    secrets = _role_secrets()
    del secrets["SVC_DB_PASSWORD"]
    with pytest.raises(ValueError, match="Failed to fetch SVC_DB_PASSWORD"):
        db.get_role_connection_str("nemesis_svc", "SVC_DB_PASSWORD", _client(secrets))
