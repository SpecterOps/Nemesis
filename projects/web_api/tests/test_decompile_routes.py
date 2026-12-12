"""POST /decompile and GET /decompilers (the decompiler service and the database are faked)."""

import json
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import httpx
import pytest
import web_api.main as main
from common.models import decompilation_placeholder_id
from conftest import TEST_PROJECT
from fake_db import FakePool

OID = "00000000-0000-0000-0000-0000000000ab"
KUNA_OPTIONS = [
    {
        "name": "mode",
        "label": "Effort",
        "default": "auto",
        "choices": [
            {"value": "auto", "label": "Auto"},
            {"value": "fast", "label": "Fast"},
            {"value": "aggressive", "label": "Aggressive"},
        ],
    },
    {
        "name": "language",
        "label": "Show code as",
        "default": "auto",
        "choices": [
            {"value": "auto", "label": "Auto"},
            {"value": "c", "label": "C"},
            {"value": "rust", "label": "Rust"},
        ],
    },
]
DEFAULTS = {"mode": "auto", "language": "auto"}
DECOMPILERS = {
    "decompilers": [
        {"name": "kuna", "display_name": "kuna", "formats": ["elf", "macho", "pe"], "available": True, "version": "kuna 1.1011",
         "options": KUNA_OPTIONS},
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

    pools: list[FakePool] = []

    def use_db(magic, placeholder_added=True, extra=()):
        # 1: the file's magic type, 2: the placeholder upsert (RETURNING a row unless a live run exists), 3+: extra
        found = [(magic, TEST_PROJECT)] if magic is not None else []
        pool = FakePool([found, [(OID,)] if placeholder_added else [], *extra])
        pools[:] = [pool]
        monkeypatch.setattr(main, "user_db", lambda: pool)
        return pool

    use_db(PE)
    publisher.pools = pools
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
    assert response.json() == {
        "status": "started", "object_id": OID, "decompiler": "kuna", "resolve_symbols": False, "options": DEFAULTS,
    }  # fmt: skip
    kwargs = publisher.publish_event.await_args.kwargs
    assert (kwargs["pubsub_name"], kwargs["topic_name"]) == ("decompiler", "decompile_request")
    assert json.loads(kwargs["data"]) == {
        "object_id": OID, "decompiler": "kuna", "resolve_symbols": False, "options": DEFAULTS, "project_id": str(TEST_PROJECT),
    }  # fmt: skip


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


def test_failures_are_explained_with_their_details(client, wired):
    dapr, publisher, _ = wired
    publisher.publish_event.side_effect = RuntimeError("pubsub down")
    body = post(client).json()
    assert "couldn't be queued" in body["detail"] and body["details"] == "RuntimeError('pubsub down')"
    dapr.side_effect = httpx.ConnectError("refused")
    body = client.get("/decompilers").json()
    assert "decompiler service isn't reachable" in body["detail"] and "refused" in body["details"]


def test_decompile_adds_a_queued_placeholder(client, wired):
    _, publisher, _ = wired
    assert post(client, resolve_symbols=False).status_code == 202
    sql, params = publisher.pools[0].executed[1]
    assert "INSERT INTO transforms" in sql and "ON CONFLICT" in sql
    assert params["transform_object_id"] == decompilation_placeholder_id(UUID(OID), "kuna")
    assert (params["type"], params["module_name"]) == ("decompilation", "decompiler:kuna")
    metadata = json.loads(params["metadata"])
    assert metadata["status"] == "queued" and metadata["decompiler"] == "kuna"
    assert metadata["symbols"] == {"requested": False, "cached": False}
    assert metadata["requested_at"].endswith("Z") and metadata["requested_at"] == metadata["updated_at"]
    assert "progress" not in metadata  # null fields are left out
    assert (params["queued_stale"], params["running_stale"]) == (6 * 3600, 120)


def test_placeholder_id_is_per_file_and_decompiler():
    a = decompilation_placeholder_id(UUID(OID), "kuna")
    assert a == decompilation_placeholder_id(UUID(OID), "kuna")
    assert a != decompilation_placeholder_id(UUID(OID), "ida")
    assert a != decompilation_placeholder_id(UUID(int=1), "kuna")


def test_a_live_run_is_409_and_publishes_nothing(client, wired):
    _, publisher, use_db = wired
    use_db(PE, placeholder_added=False)
    response = post(client)
    assert response.status_code == 409 and "already queued or running" in response.json()["detail"]
    publisher.publish_event.assert_not_awaited()


def test_publish_failure_removes_the_placeholder(client, wired):
    _, publisher, use_db = wired
    pool = use_db(PE, extra=[[]])
    publisher.publish_event.side_effect = RuntimeError("pubsub down")
    assert post(client).status_code == 503
    sql, params = pool.executed[2]
    assert sql.startswith("DELETE FROM transforms") and "'queued'" in sql
    assert params == (UUID(OID), decompilation_placeholder_id(UUID(OID), "kuna"))


def test_placeholder_removal_failure_still_reports_503(client, wired):
    _, publisher, _ = wired  # no scripted result for the DELETE: the fake cursor raises
    publisher.publish_event.side_effect = RuntimeError("pubsub down")
    assert post(client).status_code == 503


def test_lists_each_decompilers_options(client, wired):
    kuna, ida = client.get("/decompilers").json()["decompilers"]
    assert [o["name"] for o in kuna["options"]] == ["mode", "language"]
    assert kuna["options"][1]["choices"][2] == {"value": "rust", "label": "Rust", "description": None}
    assert ida["options"] == []  # a decompiler without options


def test_requested_options_are_queued_with_the_defaults_filled_in(client, wired):
    _, publisher, _ = wired
    response = post(client, options={"language": "rust"})
    assert response.status_code == 202 and response.json()["options"] == {"mode": "auto", "language": "rust"}
    assert json.loads(publisher.publish_event.await_args.kwargs["data"])["options"] == {
        "mode": "auto",
        "language": "rust",
    }
    # The placeholder shows what was asked for
    metadata = json.loads(publisher.pools[0].executed[1][1]["metadata"])
    assert metadata["options"] == {"mode": "auto", "language": "rust"}


@pytest.mark.parametrize(
    ("options", "detail"),
    [
        ({"effort": "high"}, "unknown option(s): effort"),
        ({"language": "go"}, "language must be one of auto, c, rust"),
        ({"mode": "reliable"}, "mode must be one of auto, fast, aggressive"),
    ],
)
def test_invalid_options_are_400_and_queue_nothing(client, wired, options, detail):
    _, publisher, _ = wired
    response = post(client, options=options)
    assert response.status_code == 400 and detail in response.json()["detail"]
    assert response.json()["detail"].startswith("Invalid kuna options")
    publisher.publish_event.assert_not_awaited()
    assert len(publisher.pools[0].executed) == 1  # no placeholder


@pytest.mark.parametrize("options", [{"Mode": "fast"}, {"mode": "../x"}])
def test_malformed_options_are_422(client, wired, options):
    assert post(client, options=options).status_code == 422
