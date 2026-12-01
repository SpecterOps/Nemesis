"""POST /decompile and GET /decompilers (the decompiler service and the database are faked)."""

import json
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import web_api.main as main
from fake_db import FakePool

OID = "00000000-0000-0000-0000-0000000000ab"
DECOMPILERS = {
    "decompilers": [
        {"name": "kuna", "display_name": "kuna", "formats": ["elf", "macho", "pe"], "available": True, "version": "kuna 1.1011"},
        {"name": "ida", "display_name": "IDA Pro", "formats": ["pe"], "available": False, "version": None},
    ]
}  # fmt: skip
PE = "PE32+ executable (DLL) (console) x86-64, for MS Windows"


@pytest.fixture
def wired(monkeypatch):
    dapr = AsyncMock(return_value=httpx.Response(200, json=DECOMPILERS))
    monkeypatch.setattr(main, "_dapr_request", dapr)
    publisher = MagicMock()
    publisher.publish_event = AsyncMock()
    client_cls = MagicMock()
    client_cls.return_value.__aenter__ = AsyncMock(return_value=publisher)
    client_cls.return_value.__aexit__ = AsyncMock(return_value=None)
    monkeypatch.setattr(main, "DaprClient", client_cls)

    def use_db(magic):
        monkeypatch.setattr(main, "get_db_pool", lambda: FakePool([[(magic,)] if magic is not None else []]))

    use_db(PE)
    return dapr, publisher, use_db


def post(client, **body):
    return client.post("/decompile", json={"object_id": OID, "decompiler": "kuna"} | body)


def test_lists_decompilers(client, wired):
    response = client.get("/decompilers")
    assert response.status_code == 200
    assert [d["name"] for d in response.json()["decompilers"]] == ["kuna", "ida"]
    assert wired[0].await_args.args[1].endswith("/invoke/decompiler-service/method/decompilers")


def test_decompile_queues_the_request(client, wired):
    _, publisher, _ = wired
    response = post(client, resolve_symbols=False)
    assert response.status_code == 202
    assert response.json() == {"status": "started", "object_id": OID, "decompiler": "kuna", "resolve_symbols": False}
    kwargs = publisher.publish_event.await_args.kwargs
    assert (kwargs["pubsub_name"], kwargs["topic_name"]) == ("decompiler", "decompile_request")
    assert json.loads(kwargs["data"]) == {"object_id": OID, "decompiler": "kuna", "resolve_symbols": False}


def test_symbols_are_resolved_by_default(client, wired):
    post(client)
    assert json.loads(wired[1].publish_event.await_args.kwargs["data"])["resolve_symbols"] is True


@pytest.mark.parametrize(
    ("magic", "body", "status", "detail"),
    [
        (None, {}, 404, "not found"),
        ("ASCII text", {}, 400, "Only PE, ELF and Mach-O"),
        ("ELF 64-bit LSB executable", {"decompiler": "ida"}, 503, "not installed"),
        (PE, {"decompiler": "ghidra"}, 404, "Decompiler 'ghidra' not found"),
    ],
)
def test_rejected_requests_publish_nothing(client, wired, magic, body, status, detail):
    _, publisher, use_db = wired
    use_db(magic)
    response = post(client, **body)
    assert response.status_code == status and detail in response.json()["detail"]
    publisher.publish_event.assert_not_awaited()


def test_format_the_decompiler_does_not_load_is_rejected(client, wired, monkeypatch):
    dapr, publisher, use_db = wired
    only_pe = {"decompilers": [DECOMPILERS["decompilers"][0] | {"formats": ["pe"]}]}
    dapr.return_value = httpx.Response(200, json=only_pe)
    use_db("Mach-O 64-bit arm64 executable")
    response = post(client)
    assert response.status_code == 400 and "does not decompile macho" in response.json()["detail"]
    publisher.publish_event.assert_not_awaited()


@pytest.mark.parametrize("body", [{"decompiler": "../kuna"}, {"object_id": "nope"}, {"decompiler": "Kuna"}])
def test_invalid_requests_are_422(client, wired, body):
    assert post(client, **body).status_code == 422


def test_decompiler_service_down_is_503(client, wired):
    dapr, publisher, _ = wired
    dapr.side_effect = httpx.ConnectError("refused")
    assert post(client).status_code == 503
    assert client.get("/decompilers").status_code == 503
    publisher.publish_event.assert_not_awaited()


def test_publish_failure_is_503(client, wired):
    _, publisher, _ = wired
    publisher.publish_event.side_effect = RuntimeError("pubsub down")
    assert post(client).status_code == 503
