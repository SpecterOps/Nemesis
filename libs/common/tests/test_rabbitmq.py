"""RabbitMQ management: telling a project's messages apart and removing them from queues nobody consumes."""

import base64
import json
from types import SimpleNamespace
from uuid import UUID

import pytest
import urllib3
from common import rabbitmq
from common.rabbitmq import (
    DLQ_POLICY,
    DLQ_TTL_MS,
    ManagementError,
    QueueInfo,
    RabbitMQManagement,
    message_project,
)

ALPHA = UUID("a0000000-0000-4000-8000-000000000001")
BETA = UUID("b0000000-0000-4000-8000-000000000002")
GAMMA = UUID("c0000000-0000-4000-8000-000000000003")


def event(project_id: UUID | str | None, *, data_as_string: bool = False) -> str:
    data = {"object_id": "x"} if project_id is None else {"object_id": "x", "project_id": str(project_id)}
    return json.dumps({"specversion": "1.0", "data": json.dumps(data) if data_as_string else data})


@pytest.mark.parametrize(
    ("payload", "project_id"),
    [
        (event(ALPHA), ALPHA),
        (event(ALPHA, data_as_string=True), ALPHA),  # Titus and others publish their data as a JSON string
        (json.dumps({"project_id": str(BETA)}), BETA),
        (
            json.dumps({"data": {"type_name": "NewDomainBackupKeyEvent", "evnt": {"project_id": str(GAMMA)}}}),
            GAMMA,
        ),
        (event(None), None),
        ("not json", None),
        (json.dumps([1, 2]), None),
        (json.dumps({"data": "not json"}), None),
        (json.dumps({"data": {"project_id": 3}}), None),
        (event("alpha"), None),  # a name is not a project id
        (json.dumps({"data": {"project": str(ALPHA)}}), None),
    ],
)
def test_message_project(payload, project_id):
    assert message_project(payload) == project_id
    assert message_project(payload.encode()) == project_id


class FakeBroker:
    """The management API endpoints the client uses, over in-memory queues."""

    def __init__(self, queues: dict[str, list[str]], consumers: dict[str, int] | None = None):
        self.queues = queues
        self.consumers = consumers or {}
        self.policies: dict[str, dict] = {}
        self.published: list[dict] = []

    def request(self, method, url, json=None, headers=None):
        assert headers and headers["Authorization"] == "Basic abc"
        path = url.split("/api/", 1)[1]
        if method == "GET" and path.startswith("queues/%2F?"):
            rows = [
                {"name": n, "messages": len(m), "consumers": self.consumers.get(n, 0)} for n, m in self.queues.items()
            ]
            return self._answer(200, rows)
        if method == "GET" and path.startswith("queues/%2F/"):
            name = path.split("/")[-1]
            if name not in self.queues:
                return self._answer(404, {"error": "not found"})
            return self._answer(200, {"name": name, "messages": len(self.queues[name]), "consumers": 0})
        if method == "PUT" and path.startswith("policies/"):
            self.policies[path.split("/")[-1]] = json
            return self._answer(204, None)
        if method == "POST" and path.endswith("/get"):
            name = path.split("/")[-2]
            taken = self.queues[name][: json["count"]]
            if json["ackmode"] == "ack_requeue_false":
                del self.queues[name][: json["count"]]
            return self._answer(200, [self._message(p) for p in taken])
        if method == "POST" and path.endswith("/publish"):
            self.published.append(json)
            payload = json["payload"]
            if json["payload_encoding"] == "base64":
                payload = base64.b64decode(payload).decode()
            self.queues[json["routing_key"]].append(payload)
            return self._answer(200, {"routed": True})
        raise AssertionError(f"unexpected call {method} {path}")

    @staticmethod
    def _message(payload: str) -> dict:
        if payload.startswith("b64:"):
            raw = payload[4:].encode()
            return {"payload": base64.b64encode(raw).decode(), "payload_encoding": "base64", "properties": {}}
        return {"payload": payload, "payload_encoding": "string", "properties": {"delivery_mode": 2}}

    @staticmethod
    def _answer(status, body):
        return SimpleNamespace(status=status, data=b"" if body is None else json.dumps(body).encode())


def client(broker: FakeBroker) -> RabbitMQManagement:
    return RabbitMQManagement(url="http://rabbitmq:15672/rabbitmq", auth_header="Basic abc", http=broker)  # ty: ignore[invalid-argument-type]


def test_queues_and_queue():
    broker = FakeBroker({"files-new_file": [event("a")], "dlq-files-new_file": []}, {"files-new_file": 2})
    mq = client(broker)
    assert mq.queues() == [QueueInfo("files-new_file", 1, 2), QueueInfo("dlq-files-new_file", 0, 0)]
    assert mq.queue("missing") is None
    assert QueueInfo("dlq-x", 0, 0).is_dead_letter and not QueueInfo("x", 0, 0).is_dead_letter


def test_drain_removes_only_the_projects_messages_and_keeps_the_order_of_the_rest():
    messages = [event(ALPHA), event(BETA), event(ALPHA, data_as_string=True), "unreadable", event(GAMMA)]
    broker = FakeBroker({"dlq-q": list(messages)})
    mq = client(broker)
    queue = mq.queue("dlq-q")
    assert queue is not None
    assert mq.count_project_messages(queue, ALPHA) == 2
    assert broker.queues["dlq-q"] == messages  # counting puts every message back
    assert mq.drain_project(queue, ALPHA) == 2
    assert broker.queues["dlq-q"] == [event(BETA), "unreadable", event(GAMMA)]
    assert broker.published[0]["properties"] == {"delivery_mode": 2}


def test_drain_in_batches(monkeypatch):
    monkeypatch.setattr(rabbitmq, "DRAIN_BATCH", 2)
    broker = FakeBroker({"dlq-q": [event(ALPHA), event(BETA)] * 3})
    mq = client(broker)
    queue = mq.queue("dlq-q")
    assert queue is not None
    assert mq.drain_project(queue, ALPHA) == 3
    assert broker.queues["dlq-q"] == [event(BETA)] * 3


def test_binary_payloads_are_read_and_put_back_as_they_were():
    raw = event(BETA)
    broker = FakeBroker({"dlq-q": [event(ALPHA), "b64:" + raw]})
    mq = client(broker)
    queue = mq.queue("dlq-q")
    assert queue is not None
    assert mq.drain_project(queue, ALPHA) == 1
    assert broker.published[0]["payload_encoding"] == "base64"
    assert broker.queues["dlq-q"] == [raw]


def test_a_queue_without_the_project_is_not_touched():
    broker = FakeBroker({"dlq-q": [event(BETA)]})
    mq = client(broker)
    queue = mq.queue("dlq-q")
    assert queue is not None
    assert mq.drain_project(queue, ALPHA) == 0
    assert broker.published == []


def test_the_dead_letter_ttl_policy():
    broker = FakeBroker({})
    client(broker).ensure_dlq_policy()
    assert broker.policies[DLQ_POLICY] == {
        "pattern": "^dlq-",
        "definition": {"message-ttl": DLQ_TTL_MS},
        "apply-to": "queues",
        "priority": 0,
    }
    assert DLQ_TTL_MS == 7 * 24 * 3600 * 1000


def test_management_errors():
    class Refusing:
        def request(self, *args, **kwargs):
            return SimpleNamespace(status=401, data=b"{}")

    class Down:
        def request(self, *args, **kwargs):
            raise urllib3.exceptions.NewConnectionError(None, "refused")  # ty: ignore[invalid-argument-type]

    for http in (Refusing(), Down()):
        mq = RabbitMQManagement(auth_header="Basic abc", http=http)  # ty: ignore[invalid-argument-type]
        with pytest.raises(ManagementError):
            mq.queues()


@pytest.fixture
def secret_store(monkeypatch):
    """The Dapr secret store behind get_rabbitmq_auth_header, through a mocked aio client."""
    from unittest.mock import AsyncMock, MagicMock

    def secret(store_name, key):
        return SimpleNamespace(secret={key: "user" if key == "RABBITMQ_USER" else "pass"})

    client = MagicMock(get_secret=AsyncMock(side_effect=secret))
    client.__aenter__.return_value = client
    monkeypatch.setattr(rabbitmq, "DaprClient", MagicMock(return_value=client))
    rabbitmq.clear_rabbitmq_auth_cache()
    yield client
    rabbitmq.clear_rabbitmq_auth_cache()


@pytest.mark.asyncio
async def test_auth_header_is_fetched_once_and_cleared_on_request(secret_store):
    assert await rabbitmq.get_rabbitmq_auth_header() == "Basic dXNlcjpwYXNz"  # base64("user:pass")
    assert await rabbitmq.get_rabbitmq_auth_header() == "Basic dXNlcjpwYXNz"
    assert secret_store.get_secret.await_count == 2  # user + password, once
    rabbitmq.clear_rabbitmq_auth_cache()
    await rabbitmq.get_rabbitmq_auth_header()
    assert secret_store.get_secret.await_count == 4


@pytest.mark.asyncio
async def test_a_failed_fetch_is_not_cached(secret_store):
    secret_store.get_secret.side_effect = RuntimeError("secret store down")
    with pytest.raises(RuntimeError):
        await rabbitmq.get_rabbitmq_auth_header()
    assert rabbitmq._auth_header is None
