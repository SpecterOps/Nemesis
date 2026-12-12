"""RabbitMQ's management HTTP API: queue figures (web-api) and removing an expunged project's messages
(housekeeping).

Pub/sub messages are Dapr CloudEvents whose data names its project (every payload carries ``project_id``), so the
messages of one project can be told apart without knowing their topic. A message whose project can't be read is
never removed: it stays until it is consumed, or until the dead-letter TTL (DLQ_POLICY) drops it.

The credentials come from the Dapr secret store (RABBITMQ_USER, RABBITMQ_PASSWORD), fetched once per process.
"""

import base64
import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote
from uuid import UUID

import urllib3
from dapr.aio.clients import DaprClient

from .logger import get_logger
from .projects import parse_project_id

logger = get_logger(__name__)

MANAGEMENT_URL = "http://rabbitmq:15672/rabbitmq"
VHOST = "/"

# Dapr's RabbitMQ pub/sub dead-letters a message it can't deliver into dlq-<queue>. Dead letters are data, kept only a
# week: this policy, set by housekeeping, makes RabbitMQ drop them after 7 days.
DLQ_PREFIX = "dlq-"
DLQ_POLICY = "nemesis-dlq-ttl"
DLQ_TTL_MS = 7 * 24 * 60 * 60 * 1000

# Messages read from a queue per management call when draining it
DRAIN_BATCH = 500
# A queue deeper than this is not drained in one pass (the rest waits for the next)
DRAIN_LIMIT = 50_000

# Fetched once per process and reused. Two first calls at once may both fetch them, which is harmless.
_auth_header: str | None = None


async def _fetch_rabbitmq_auth_header() -> str:
    """Build the Basic auth header from the Dapr secret store."""
    async with DaprClient() as client:
        secret = await client.get_secret(store_name="nemesis-secret-store", key="RABBITMQ_USER")
        user = secret.secret["RABBITMQ_USER"]
        secret = await client.get_secret(store_name="nemesis-secret-store", key="RABBITMQ_PASSWORD")
        password = secret.secret["RABBITMQ_PASSWORD"]
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


async def get_rabbitmq_auth_header() -> str:
    """The cached RabbitMQ auth header, fetched on first use."""
    global _auth_header
    if _auth_header is None:
        _auth_header = await _fetch_rabbitmq_auth_header()
    return _auth_header


def clear_rabbitmq_auth_cache() -> None:
    """Forget the cached credentials (e.g. after a password rotation)."""
    global _auth_header
    _auth_header = None


def message_project(payload: str | bytes) -> UUID | None:
    """The id of the project a pub/sub message names (its CloudEvent data's ``project_id``), or None when it can't be
    read."""
    try:
        event = json.loads(payload)
    except ValueError:
        return None
    if not isinstance(event, dict):
        return None
    data = event.get("data", event)
    if isinstance(data, str | bytes):
        try:
            data = json.loads(data)
        except ValueError:
            return None
    if isinstance(data, dict) and "project_id" in data:
        return parse_project_id(data["project_id"])
    # DPAPI events wrap theirs: {"type_name": ..., "evnt": {"project_id": ...}}
    if isinstance(data, dict) and isinstance(data.get("evnt"), dict) and "project_id" in data["evnt"]:
        return parse_project_id(data["evnt"]["project_id"])
    return parse_project_id(event.get("project_id"))


@dataclass
class QueueInfo:
    name: str
    messages: int  # ready + unacknowledged
    consumers: int

    @property
    def is_dead_letter(self) -> bool:
        return self.name.startswith(DLQ_PREFIX)


class ManagementError(Exception):
    """The management API refused a call or could not be reached."""


class RabbitMQManagement:
    """Blocking client of the management API (run it off the event loop). AUTH_HEADER is the Basic auth header
    (get_rabbitmq_auth_header, awaited before the client is handed to a thread)."""

    def __init__(
        self,
        auth_header: str,
        url: str = MANAGEMENT_URL,
        http: urllib3.PoolManager | None = None,
    ) -> None:
        self._url = url.rstrip("/")
        self._auth_header = auth_header
        self._http = http or urllib3.PoolManager(timeout=urllib3.Timeout(connect=5, read=30), retries=False)

    def _call(self, method: str, path: str, body: Any = None) -> Any:
        try:
            response = self._http.request(
                method,
                f"{self._url}/api/{path}",
                json=body,
                headers={"Authorization": self._auth_header, "Content-Type": "application/json"},
            )
        except urllib3.exceptions.HTTPError as e:
            raise ManagementError("RabbitMQ's management API can't be reached") from e
        if response.status == 404:
            return None
        if response.status >= 300:
            raise ManagementError(f"RabbitMQ's management API answered {response.status}")
        return json.loads(response.data) if response.data else None

    def _vhost(self) -> str:
        return quote(VHOST, safe="")

    def queues(self) -> list[QueueInfo]:
        rows = self._call("GET", f"queues/{self._vhost()}?columns=name,messages,consumers") or []
        return [QueueInfo(r["name"], int(r.get("messages") or 0), int(r.get("consumers") or 0)) for r in rows]

    def queue(self, name: str) -> QueueInfo | None:
        row = self._call("GET", f"queues/{self._vhost()}/{quote(name, safe='')}")
        if row is None:
            return None
        return QueueInfo(row["name"], int(row.get("messages") or 0), int(row.get("consumers") or 0))

    def ensure_dlq_policy(self) -> None:
        """Make RabbitMQ drop dead letters after DLQ_TTL_MS (idempotent)."""
        self._call(
            "PUT",
            f"policies/{self._vhost()}/{DLQ_POLICY}",
            {
                "pattern": f"^{DLQ_PREFIX}",
                "definition": {"message-ttl": DLQ_TTL_MS},
                "apply-to": "queues",
                "priority": 0,
            },
        )

    def _get(self, queue: str, count: int, requeue: bool) -> list[dict[str, Any]]:
        return (
            self._call(
                "POST",
                f"queues/{self._vhost()}/{quote(queue, safe='')}/get",
                {
                    "count": count,
                    "ackmode": "reject_requeue_true" if requeue else "ack_requeue_false",
                    "encoding": "auto",
                    "truncate": 50_000_000,
                },
            )
            or []
        )

    @staticmethod
    def _payload(message: dict[str, Any]) -> bytes:
        payload = message.get("payload", "")
        if message.get("payload_encoding") == "base64":
            return base64.b64decode(payload)
        return payload.encode() if isinstance(payload, str) else bytes(payload)

    def count_project_messages(self, queue: QueueInfo, project_id: UUID) -> int:
        """How many of the queue's messages name project PROJECT_ID (read and put back: for a queue nobody consumes)."""
        if queue.messages == 0:
            return 0
        messages = self._get(queue.name, min(queue.messages, DRAIN_LIMIT), requeue=True)
        return sum(1 for m in messages if message_project(self._payload(m)) == project_id)

    def drain_project(self, queue: QueueInfo, project_id: UUID) -> int:
        """Remove the messages that name project PROJECT_ID from a queue nobody consumes (a dead-letter queue, or the queue of a
        service that isn't running). Every message is taken off the queue and the others are published back to it
        (same payload and properties), so do this only on a queue without consumers. Returns how many were removed.
        """
        if self.count_project_messages(queue, project_id) == 0:
            return 0
        removed = 0
        # Exactly the messages there were: the ones published back go to the end of the queue, after them
        left = min(queue.messages, DRAIN_LIMIT)
        while left > 0:
            messages = self._get(queue.name, min(DRAIN_BATCH, left), requeue=False)
            if not messages:
                break
            left -= len(messages)
            for message in messages:
                if message_project(self._payload(message)) == project_id:
                    removed += 1
                    continue
                self._call(
                    "POST",
                    f"exchanges/{self._vhost()}/amq.default/publish",
                    {
                        "properties": message.get("properties") or {},
                        "routing_key": queue.name,
                        "payload": message.get("payload", ""),
                        "payload_encoding": "base64" if message.get("payload_encoding") == "base64" else "string",
                    },
                )
        return removed
