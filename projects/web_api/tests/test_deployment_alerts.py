"""Where the deployment's alerts go (web_api.auth.deployment_alerts and its /system/alert-destinations routes)."""

from unittest.mock import MagicMock

import pytest
from auth_helpers import make_principal, signed_in_as
from common.auth.permissions import Permission
from common.project_alerts import Policy
from fake_db import FakePool
from web_api.auth import access_routes, deployment_alerts

SECRET = "example-secret-abcdef"
DISCORD = {"provider": "discord", "mode": "webhook", "fields": {"webhook_id": "1234", "token": SECRET}}
MANAGER = make_principal(Permission.SETTINGS_MANAGE, projects=())
WATCHER = make_principal(Permission.SYSTEM_READ, projects=())
NOBODY = make_principal(Permission.PROJECTS_CREATE, projects=())
UNSET = [
    {"purpose": "alerts", "provider": None, "provider_label": None},
    {"purpose": "feedback", "provider": None, "provider_label": None},
]


def conn_for(results):
    pool = FakePool(results)
    with pool.connection() as conn:
        return conn, pool


@pytest.fixture
def service(monkeypatch):
    service = MagicMock()
    service.list_destinations.return_value = UNSET
    service.set_destination.return_value = UNSET
    monkeypatch.setattr(access_routes.deployment_alerts, "list_destinations", service.list_destinations)
    monkeypatch.setattr(access_routes.deployment_alerts, "set_destination", service.set_destination)
    monkeypatch.setattr(access_routes, "get_db_pool", MagicMock())
    # Projects may use no provider: the deployment's destination may use any
    monkeypatch.setattr(access_routes, "get_project_alert_policy", lambda: Policy((), {}))
    monkeypatch.setattr(access_routes, "get_deployment_alert_policy", lambda: Policy(("discord", "slack"), {}))
    return service


def test_the_destinations_list_each_purpose_with_its_provider_only():
    conn, _ = conn_for([[("alerts", "slack")]])
    assert deployment_alerts.list_destinations(conn) == [
        {"purpose": "alerts", "provider": "slack", "provider_label": "Slack"},
        {"purpose": "feedback", "provider": None, "provider_label": None},
    ]


@pytest.mark.parametrize(("url", "statement"), [("discord://1/x", "INSERT"), (None, "DELETE")])
def test_set_destination_replaces_or_removes_it(url, statement):
    conn, pool = conn_for([[], []])
    deployment_alerts.set_destination(conn, MANAGER, "feedback", "discord" if url else None, url)
    sql, params = pool.executed[0]
    assert sql.strip().startswith(statement) and "auth.deployment_alert_destinations" in sql
    assert params == (("feedback", "discord", url, MANAGER.user_id) if url else ("feedback",))


def test_settings_managers_set_a_destination_of_any_provider_and_it_is_never_echoed(test_client, service):
    with signed_in_as(MANAGER):
        response = test_client.put("/system/alert-destinations/alerts", json=DISCORD)
        assert response.status_code == 200 and SECRET not in response.text
        assert service.set_destination.call_args.args[1:] == (
            MANAGER,
            "alerts",
            "discord",
            f"discord://1234/{SECRET}?footer=no",
        )
        assert test_client.delete("/system/alert-destinations/feedback").status_code == 200
        assert service.set_destination.call_args.args[1:] == (MANAGER, "feedback", None, None)
        options = test_client.get("/system/alert-destination-options")
        assert options.status_code == 200 and [p["provider"] for p in options.json()] == ["discord", "slack"]


@pytest.mark.parametrize(
    "destination",
    [
        {**DISCORD, "provider": "telegram"},  # not one the deployment's policy holds
        {**DISCORD, "fields": {"webhook_id": "not-a-number", "token": SECRET}},
        {**DISCORD, "extra": SECRET},
    ],
)
def test_a_refused_destination_never_echoes_what_was_sent(test_client, service, destination):
    with signed_in_as(MANAGER):
        response = test_client.put("/system/alert-destinations/alerts", json=destination)
    assert response.status_code == 422 and SECRET not in response.text
    service.set_destination.assert_not_called()


def test_only_alerts_and_feedback_have_destinations(test_client, service):
    with signed_in_as(MANAGER):
        assert test_client.put("/system/alert-destinations/other", json=DISCORD).status_code == 422
        assert test_client.delete("/system/alert-destinations/other").status_code == 422
    service.set_destination.assert_not_called()


def test_who_may_see_and_change_the_destinations(test_client, service):
    for principal in (MANAGER, WATCHER):
        with signed_in_as(principal):
            response = test_client.get("/system/alert-destinations")
            assert response.status_code == 200 and response.json() == UNSET
    with signed_in_as(WATCHER):
        assert test_client.put("/system/alert-destinations/alerts", json=DISCORD).status_code == 403
        assert test_client.delete("/system/alert-destinations/alerts").status_code == 403
        assert test_client.get("/system/alert-destination-options").status_code == 403
    with signed_in_as(NOBODY):
        assert test_client.get("/system/alert-destinations").status_code == 403
