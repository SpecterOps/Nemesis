"""Alerts for new findings: the message built from a FindingAlert, and whether LLM triage takes the finding instead.

file_enrichment claims each new finding once (findings.alerted_at) and publishes a FindingAlert; this module turns it
into the Alert the Apprise path sends, unless the agents service (LLM triage) is up and handles that category (triage
then alerts through the findings_triage_history subscription).

When a person cancels a finding's triage run, no triage row comes: the agents service publishes FindingTriageCancelled
instead, and alerting sends the alert it held, as an untriaged finding (`load_untriaged_finding`), once per finding
(`ReleasedFindings`).
"""

import asyncio
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any
from uuid import UUID

import aiohttp
from common.dapr_auth import dapr_api_headers
from common.finding_alert import finding_alert
from common.helpers import sanitize_file_path
from common.logger import get_logger
from common.models import Alert, FindingAlert, FindingCategory
from common.settings import DaprSettings, LlmSettings, load_settings

logger = get_logger(__name__)

# Categories LLM triage never handles: they are always alerted right away
LLM_EXCLUDED_CATEGORIES = frozenset(
    {FindingCategory.EXTRACTED_HASH, FindingCategory.YARA_MATCH, FindingCategory.EXTRACTED_DATA}
)
# How long a known LLM status is trusted before it is re-probed (in the background, so no caller waits)
LLM_STATUS_TTL_SECONDS = 30.0
LLM_PROBE_TIMEOUT_SECONDS = 2.0

VALIDATION_LABELS = {"valid": "CONFIRMED ACTIVE", "invalid": "INACTIVE", "undetermined": "UNVERIFIED"}
SEPARATOR = "⎯" * 38


def build_finding_alert(finding: FindingAlert, nemesis_url: str, note: str | None = None) -> Alert:
    """The alert for a new finding, with NOTE (ours, not collected data) when given. `nemesis_url` ends with "/"."""
    lines = [f"- *Category:* {finding.category} / *Severity:* {finding.severity}\n"]
    if finding.rule_name is not None:
        rule_id_suffix = f" (`{finding.rule_id}`)" if finding.rule_id else ""
        lines.append(f"- *Rule name:* {finding.rule_name}{rule_id_suffix}\n")
    if finding.validation_status is not None:
        lines.append(f"- *Validation:* {VALIDATION_LABELS[finding.validation_status]}\n")
    lines.append(f"- *File Path:* {sanitize_file_path(finding.file_path)}\n")
    if note:
        lines.append(f"- *Note:* {note}\n")
    lines.append(f"*<{nemesis_url}findings?object_id={finding.object_id}|View Finding in Nemesis>* / ")
    lines.append(f"*<{nemesis_url}files?object_id={finding.object_id}|View File in Nemesis>*\n")
    lines.append(SEPARATOR)
    return Alert(
        title=finding.finding_name,
        body="".join(lines),
        service=finding.origin_name,
        category=finding.category,
        severity=finding.severity,
        file_path=finding.file_path,
    )


async def probe_agents() -> bool:
    """Probe the agents service once via Dapr; True means LLM functionality is enabled."""
    dapr_port = load_settings(DaprSettings).dapr_http_port
    url = f"http://localhost:{dapr_port}/v1.0/invoke/agents/method/healthz"
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(
                url, headers=dapr_api_headers(), timeout=aiohttp.ClientTimeout(total=LLM_PROBE_TIMEOUT_SECONDS)
            ) as response:
                return response.status == 200
    except Exception as e:
        logger.debug("Agents service not reachable", error=str(e))
        return False


class LlmStatus:
    """Cached agents-service availability.

    The first caller waits for one probe (~1s when agents is absent). Afterwards the cached value is returned at once
    and refreshed in the background once it is older than LLM_STATUS_TTL_SECONDS, so an agents service that starts
    later (or stops) is picked up without stalling alerts.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self.enabled: bool | None = None
        self.checked_at = 0.0
        self._probe: asyncio.Task | None = None

    def _start_probe(self) -> asyncio.Task:
        if self._probe is None or self._probe.done():
            self._probe = asyncio.create_task(self._run_probe())
        return self._probe

    async def _run_probe(self) -> bool:
        enabled = await probe_agents()
        if enabled != self.enabled:
            logger.info(f"LLM functionality: {'enabled' if enabled else 'disabled'}")
        self.enabled = enabled
        self.checked_at = self._clock()
        return enabled

    async def get(self) -> bool:
        if self.enabled is None:
            return await asyncio.shield(self._start_probe())
        if self._clock() - self.checked_at >= LLM_STATUS_TTL_SECONDS:
            self._start_probe()
        return self.enabled


_llm_status = LlmStatus()


def llm_deployed() -> bool:
    """Whether this deployment has the LLM services (NEMESIS_LLM: --llm, Helm's llm.enabled). Without them the agents
    service is never probed: every finding alerts at once."""
    return load_settings(LlmSettings).llm_enabled


async def is_llm_enabled() -> bool:
    """Whether the agents service (LLM triage) is available; never waits on more than one probe."""
    if not llm_deployed():
        return False
    return await _llm_status.get()


async def left_to_llm_triage(finding: FindingAlert) -> bool:
    """True when LLM triage will handle the finding, so no immediate alert is sent."""
    return finding.category not in LLM_EXCLUDED_CATEGORIES and await is_llm_enabled()


# --- a cancelled triage run hands its finding back ---

TRIAGE_CANCELLED_NOTE = "LLM triage was cancelled"
HASURA_URL = "http://hasura:8080/v1/graphql"
HASURA_TIMEOUT_SECONDS = 10.0
# How many released findings are remembered (a duplicate message comes soon after the first, as a redelivery)
RELEASED_MEMORY = 10_000

_CANCELLED_TRIAGE_FINDING = """
query CancelledTriageFinding($finding_id: bigint!) {
  findings_by_pk(finding_id: $finding_id) {
    finding_id
    finding_name
    category
    severity
    origin_name
    object_id
    raw_data
    file_path
    triage_id
  }
}
"""


async def _hasura(query: str, variables: dict[str, Any], admin_secret: str) -> dict[str, Any]:
    """The data of one GraphQL query, as the admin; raises on an HTTP or GraphQL error (the message is then retried)."""
    async with aiohttp.ClientSession() as session:
        async with session.post(
            HASURA_URL,
            json={"query": query, "variables": variables},
            headers={"x-hasura-admin-secret": admin_secret},
            timeout=aiohttp.ClientTimeout(total=HASURA_TIMEOUT_SECONDS),
        ) as response:
            response.raise_for_status()
            body = await response.json()
    if body.get("errors"):
        raise RuntimeError(f"Hasura answered with errors: {body['errors']}")
    return body["data"]


async def load_untriaged_finding(finding_id: int, admin_secret: str) -> tuple[FindingAlert | None, str]:
    """The finding FINDING_ID as a FindingAlert, when its held alert is still owed, and why not otherwise: it was
    deleted, it has been triaged since (that triage alerts through the findings_triage_history subscription), or its
    category is one LLM triage never takes (it was alerted at once)."""
    data = await _hasura(_CANCELLED_TRIAGE_FINDING, {"finding_id": finding_id}, admin_secret)
    row = data.get("findings_by_pk")
    if row is None:
        return None, "the finding no longer exists"
    if row.get("triage_id") is not None:
        return None, "the finding has been triaged since"
    if row["category"] in LLM_EXCLUDED_CATEGORIES:
        return None, "its category is alerted at once, without LLM triage"
    return finding_alert(row, UUID(str(row["object_id"])), row.get("file_path") or "UNKNOWN"), "untriaged"


class ReleasedFindings:
    """The findings whose held alert was released, so a duplicate FindingTriageCancelled sends nothing. Kept in memory
    (the last RELEASED_MEMORY), as the triage subscription keeps the triage rows it alerted on: a message is
    redelivered soon after the first, not after a restart."""

    def __init__(self, size: int = RELEASED_MEMORY) -> None:
        self.size = size
        self._ids: OrderedDict[int, None] = OrderedDict()

    def claim(self, finding_id: int) -> bool:
        """True the first time FINDING_ID is claimed (it is then this caller's to send); False for a duplicate."""
        if finding_id in self._ids:
            return False
        self._ids[finding_id] = None
        if len(self._ids) > self.size:
            self._ids.popitem(last=False)
        return True

    def forget(self, finding_id: int) -> None:
        """Release a claim whose finding could not be read, so the redelivered message tries again."""
        self._ids.pop(finding_id, None)
