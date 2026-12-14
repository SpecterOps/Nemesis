import json
from unittest.mock import AsyncMock
from uuid import UUID

import alerting.main as service
import apprise
import pytest
import requests
from alerting.project_delivery import deliver_project_alert, restrict_project_requests
from common.alert_filters import AlertFilters
from common.models import Alert
from common.project_alerts import (
    HELP,
    PROVIDERS,
    SERVER_PROVIDERS,
    DestinationInput,
    Policy,
    build_destination,
    destination_authority,
    parse_servers,
)

KEY = "A" * 30
TOKEN = "A" * 40
SLACK_WEBHOOK_URL = f"https://hooks.slack.com/services/T12345678/B12345678/{TOKEN}"
PROJECT_ID = UUID("8c4ad9b5-3c1a-4c55-9f5e-1f8f2a6e0c11")
SERVERS = {provider: {"work": "alerts.example.com"} for provider in ("matrix", "mattermost", "signal", "gotify")}


@pytest.mark.parametrize(
    ("provider", "mode", "fields"),
    [
        ("slack", "webhook", {"webhook_url": SLACK_WEBHOOK_URL}),
        ("slack", "webhook_tokens", {"token_a": "T12345678", "token_b": "B12345678", "token_c": TOKEN}),
        ("slack", "legacy_webhook", {"webhook_url": SLACK_WEBHOOK_URL}),
        ("slack", "legacy_webhook", {"webhook_url": SLACK_WEBHOOK_URL, "channel": "C12345678"}),
        ("slack", "legacy_webhook", {"webhook_url": SLACK_WEBHOOK_URL, "channel": "#security"}),
        ("slack", "oauth", {"oauth_token": "xoxb-12345-abcdef", "channel": "#security"}),
        ("slack", "oauth", {"oauth_token": "xoxb-12345-abcdef", "channel": "C12345678"}),
        ("discord", "webhook", {"webhook_id": "123456789012345678", "token": TOKEN}),
        ("pushover", "application", {"user_key": KEY, "app_token": KEY, "device": "phone"}),
        ("matrix", "token", {"token": TOKEN, "room": "#alerts:alerts.example.com"}),
        ("matrix", "password", {"username": "example", "password": "p@ss:/word", "room": "!room:alerts.example.com"}),
        ("mattermost", "webhook", {"token": KEY}),
        ("mattermost", "bot", {"token": KEY, "channel_id": "a" * 26}),
        ("signal", "relay", {"sender": "+12025550120", "signal_recipient": "+12025550121"}),
        ("telegram", "bot", {"bot_token": f"12345678:{TOKEN}", "chat_id": "-10012345"}),
        ("gotify", "application", {"app_token": "A" * 15}),
        ("whatsapp", "cloud", {"token": TOKEN, "phone_id": "1234567", "whatsapp_recipient": "+12025550121"}),
    ],
)
def test_canonical_url_loads_one_apprise_destination(provider, mode, fields, monkeypatch):
    destination = DestinationInput(
        provider=provider, mode=mode, server="work" if provider in SERVERS else None, fields=fields
    )
    policy = Policy((provider,), SERVERS)
    url = build_destination(destination, policy)
    expected = {
        "slack": "slack.com" if mode == "oauth" else "hooks.slack.com",
        "discord": "discord.com",
        "pushover": "api.pushover.net",
        "telegram": "api.telegram.org",
        "whatsapp": "graph.facebook.com",
    }.get(provider, "alerts.example.com")
    assert destination_authority(url, policy) == expected
    assert not destination_authority(url, Policy((), SERVERS))
    assert not destination_authority(url + ("&" if "?" in url else "?") + "redirect=yes", policy)
    notifier = apprise.Apprise(asset=apprise.AppriseAsset(http_redirects=False, storage_mode="memory"))
    assert notifier.add(url)
    assert len(notifier) == 1
    plugin = next(iter(notifier))
    assert plugin.redirects is False
    assert plugin.verify_certificate is True

    # Exercise the pinned plugin's send path without sending anything to a provider.
    outbound = []

    def reject_at_adapter(_adapter, request, **kwargs):
        outbound.append(request)
        response = requests.Response()
        response.status_code = 403
        response.url = request.url
        response._content = b"{}"
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", reject_at_adapter)
    with restrict_project_requests(expected, "http://proxy.example:3128"):
        assert not notifier.notify(body="Test", title="Test")
    assert outbound
    assert all(request.url.startswith(f"https://{expected}/") for request in outbound)
    if expected == "hooks.slack.com":
        assert outbound[0].url == SLACK_WEBHOOK_URL
        payload = json.loads(outbound[0].body)
        if "channel" in fields:
            assert payload["channel"] == fields["channel"]
        else:
            assert "channel" not in payload


@pytest.mark.parametrize(
    "address",
    [
        "http://relay.example",
        "https://127.0.0.1",
        "https://relay.example@elsewhere.test",
        "https://relay.example?key=x",
    ],
)
def test_server_configuration_rejects_unsafe_authorities(address):
    with pytest.raises(ValueError, match="named HTTPS endpoints"):
        parse_servers(json.dumps({"signal": {"relay": address}}))


@pytest.mark.parametrize("mode", ["webhook", "legacy_webhook"])
def test_slack_requires_an_exact_incoming_webhook(mode):
    destination = DestinationInput(
        provider="slack",
        mode=mode,
        fields={
            "webhook_url": "https://hooks.slack.com/services/T1234/B1234/secret?redirect=yes",
        },
    )
    with pytest.raises(ValueError, match="exact format"):
        build_destination(destination, Policy(("slack",), {}))


@pytest.mark.parametrize(
    ("mode", "fields", "error"),
    [
        ("legacy_webhook", {"channel": "security"}, "Invalid Channel name or ID .for example #security-alerts or"),
        ("legacy_webhook", {"channel": "C12345678/extra"}, "Invalid Channel name or ID"),
        ("legacy_webhook", {"token_a": "T12345678"}, "component tokens"),
        ("webhook", {"channel": "C12345678"}, "fields required"),
    ],
)
def test_slack_rejects_invalid_webhook_fields(mode, fields, error):
    destination = DestinationInput(provider="slack", mode=mode, fields={"webhook_url": SLACK_WEBHOOK_URL, **fields})
    with pytest.raises(ValueError, match=error):
        build_destination(destination, Policy(("slack",), {}))


def test_catalog_explains_every_method():
    servers = {provider: {"work": "alerts.example.com"} for provider in SERVER_PROVIDERS}
    catalog = Policy(tuple(PROVIDERS), servers).catalog()
    assert [entry["provider"] for entry in catalog] == list(PROVIDERS)
    for entry in catalog:
        explained = HELP[entry["provider"]]
        assert [mode["mode"] for mode in entry["modes"]] == list(explained)
        for mode in entry["modes"]:
            assert mode["help"].endswith(".") and mode["help"] == explained[mode["mode"]].intro
            assert {field["name"] for field in mode["fields"]} == set(explained[mode["mode"]].fields)
            # A literal value is between a pair of backticks
            assert all(field["help"].endswith(".") and field["help"].count("`") % 2 == 0 for field in mode["fields"])


def test_slack_token_method_says_which_part_of_the_webhook_url_each_token_is():
    (slack,) = Policy(("slack",), {}).catalog()
    tokens = next(mode for mode in slack["modes"] if mode["mode"] == "webhook_tokens")
    assert tokens["example"] == "https://hooks.slack.com/services/T12345678/B12345678/ExampleWebhookToken123"
    assert [field["help"] for field in tokens["fields"]] == [
        "The first segment, like `T12345678`.",
        "The second segment, like `B12345678`.",
        "The last segment, like `ExampleWebhookToken123`.",
    ]


def test_slack_legacy_webhook_catalog_exposes_an_optional_channel():
    (slack,) = Policy(("slack",), {}).catalog()
    legacy = next(mode for mode in slack["modes"] if mode["mode"] == "legacy_webhook")
    assert [(field["name"], field["required"], field["secret"], field["example"]) for field in legacy["fields"]] == [
        ("webhook_url", True, True, "https://hooks.slack.com/services/T…/B…/…"),
        ("channel", False, False, "#security-alerts or C12345678"),
    ]


@pytest.mark.asyncio
async def test_project_destination_only_sends_while_enabled(monkeypatch):
    url = f"discord://123456789012345678/{TOKEN}?footer=no"
    deliver = AsyncMock(return_value=True)
    shared = AsyncMock(return_value=None)
    monkeypatch.setattr(service, "project_filters", AsyncMock(return_value=AlertFilters(minimum_severity=0)))
    monkeypatch.setattr(service, "read_alert_destination", AsyncMock(return_value=url))
    monkeypatch.setattr(service, "deliver_project_alert", deliver)
    monkeypatch.setattr(service, "read_deployment_destination", shared)
    monkeypatch.setattr(service, "get_project_alert_policy", lambda: Policy(("discord",), {}))
    alert = Alert(title="Finding", body="Test", severity=8)
    assert await service.send_alert_with_retries(alert, project_id=PROJECT_ID) == "sent"
    deliver.assert_awaited_once_with(url, "discord.com", "Finding", "Test")
    monkeypatch.setattr(service, "get_project_alert_policy", lambda: Policy((), {}))
    assert await service.send_alert_with_retries(alert, project_id=PROJECT_ID) == "failed"
    shared.assert_not_awaited()


@pytest.mark.asyncio
async def test_project_without_destination_uses_the_deployments(monkeypatch):
    url = f"discord://123456789012345678/{TOKEN}?footer=no"
    deliver = AsyncMock(return_value=True)
    shared = AsyncMock(return_value=url)
    monkeypatch.setattr(service, "project_filters", AsyncMock(return_value=AlertFilters(minimum_severity=0)))
    monkeypatch.setattr(service, "read_alert_destination", AsyncMock(return_value=None))
    monkeypatch.setattr(service, "deliver_project_alert", deliver)
    monkeypatch.setattr(service, "read_deployment_destination", shared)
    # Any provider may be the deployment's, even one projects may not use
    monkeypatch.setattr(service, "get_project_alert_policy", lambda: Policy((), {}))
    assert await service.send_alert_with_retries(Alert(title="Finding", body="Test"), project_id=PROJECT_ID) == "sent"
    shared.assert_awaited_once_with("alerts")
    deliver.assert_awaited_once_with(url, "discord.com", "Finding", "Test")


@pytest.mark.asyncio
async def test_unreadable_destination_sends_nothing(monkeypatch):
    shared = AsyncMock(return_value=None)
    monkeypatch.setattr(service, "project_filters", AsyncMock(return_value=AlertFilters(minimum_severity=0)))
    monkeypatch.setattr(service, "read_alert_destination", AsyncMock(side_effect=OSError("down")))
    monkeypatch.setattr(service, "read_deployment_destination", shared)
    assert await service.send_alert_with_retries(Alert(title="Finding", body="Test"), project_id=PROJECT_ID) == "failed"
    shared.assert_not_awaited()


@pytest.mark.asyncio
async def test_missing_proxy_prevents_project_delivery(monkeypatch):
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("https_proxy", raising=False)
    assert not await deliver_project_alert("unused", "discord.com", "title", "body")


@pytest.mark.asyncio
async def test_delivery_uses_proxy_even_with_parent_bypass(monkeypatch):
    import asyncio

    pending = asyncio.get_running_loop().create_future()

    async def reject_connect(reader, writer):
        request = await reader.readuntil(b"\r\n\r\n")
        pending.set_result(request.splitlines()[0])
        writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    try:
        proxy = await asyncio.start_server(reject_connect, "127.0.0.1", 0)
    except PermissionError:
        pytest.skip("Sandbox disallows local test sockets")
    async with proxy:
        port = proxy.sockets[0].getsockname()[1]
        monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{port}")
        monkeypatch.setenv("NO_PROXY", "*")
        monkeypatch.setenv("no_proxy", "*")
        assert not await deliver_project_alert(f"discord://123456789012345678/{TOKEN}", "discord.com", "title", "body")
        assert await asyncio.wait_for(pending, timeout=3) == b"CONNECT discord.com:443 HTTP/1.0" or (
            pending.result() == b"CONNECT discord.com:443 HTTP/1.1"
        )


@pytest.mark.asyncio
async def test_triaged_finding_routes_the_alert_by_its_project(monkeypatch):
    triage = {
        "triage_id": 1,
        "finding_id": 2,
        "value": "true_positive",
        "confidence": 0.9,
        "finding_name": "Finding",
        "object_id": "1d6a3f4e-0000-4000-8000-000000000001",
        "category": "credential",
        "severity": 7,
        "origin_name": "module",
        "file_path": "/a",
        "project_id": PROJECT_ID,
    }
    send = AsyncMock(return_value="sent")
    monkeypatch.setattr(service, "claim_triaged_findings", AsyncMock(return_value=[triage]))
    monkeypatch.setattr(service, "send_alert_with_retries", send)
    monkeypatch.setattr(service, "project_filters", AsyncMock(return_value=AlertFilters()))
    await service.send_triaged_findings()
    assert send.await_args.kwargs == {"project_id": PROJECT_ID, "filters": AlertFilters()}


def test_worker_pins_https_authority_proxy_and_tls(monkeypatch):
    outbound = []

    def fake_adapter_send(_adapter, request, **kwargs):
        outbound.append((request, kwargs))
        response = requests.Response()
        response.status_code = 302
        response.headers["Location"] = "https://elsewhere.example/redirected"
        response.url = request.url
        response._content = b""
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", fake_adapter_send)
    proxy = "http://proxy.example:3128"
    with restrict_project_requests("relay.example:9443", proxy):
        with requests.Session() as session:
            session.trust_env = False
            response = session.get("https://relay.example:9443/notify", verify=False, proxies={})
            assert response.status_code == 302
            for url in (
                "http://relay.example:9443/notify",
                "https://relay.example/notify",
                "https://elsewhere.example/notify",
            ):
                with pytest.raises(requests.exceptions.InvalidURL):
                    session.get(url)
            with pytest.raises(requests.exceptions.InvalidURL):
                session.get("https://relay.example:9443/notify", headers={"Host": "elsewhere.example"})

    [(request, options)] = outbound
    assert request.url == "https://relay.example:9443/notify"
    assert options["proxies"] == {"https": proxy}
    assert options["verify"] is True
