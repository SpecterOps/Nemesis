"""Alerts for new findings: the message built from a FindingAlert, and whether LLM triage takes the finding instead.

file_enrichment claims each new finding once (findings.alerted_at) and publishes a FindingAlert; this module turns it
into the Alert the Apprise path sends, unless the agents service (LLM triage) is up and handles that category (triage
then alerts once the triage result is in: build_triage_alert, from alerting.claim_triaged_findings).

When a person cancels a finding's triage run, no triage row comes: the agents service publishes FindingTriageCancelled
instead, and alerting sends the alert it held, as an untriaged finding (`load_untriaged_finding`, from
alerting.claim_untriaged_finding): once per finding, as the database claims it (findings.triage_release_alerted_at), even
after a restart or with several alerting replicas.
"""

import asyncio
import time
from collections.abc import Callable
from typing import Any

import aiohttp
from alerting.database import claim_untriaged_finding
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


def build_triage_alert(triage: dict[str, Any], nemesis_url: str) -> Alert:
    """The alert for a finding LLM triage has decided on: a row of alerting.claim_triaged_findings(). `nemesis_url`
    ends with "/"."""
    category, severity, file_path = triage["category"], triage["severity"], triage["file_path"]
    lines = []
    if category and severity is not None:
        lines.append(f"- *Category:* {category} / *Severity:* {severity}")
    if file_path:
        lines.append(f"- *File Path:* {sanitize_file_path(file_path)}")
    if triage["confidence"] is not None:
        lines.append(f"- *Triage Value:* {triage['value']} (*Confidence:* {triage['confidence']:.2f})")
    object_id = triage["object_id"]
    lines.append(
        f"*<{nemesis_url}findings?object_id={object_id}|View Finding in Nemesis>* / "
        f"*<{nemesis_url}files?object_id={object_id}|View File in Nemesis>*"
    )
    return Alert(
        title=triage["finding_name"] or "Unknown Finding",
        body="\n".join(lines),
        service=triage["origin_name"],
        category=category,
        severity=severity,
        file_path=file_path,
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
        logger.debug("Agents service not reachable", error=type(e).__name__)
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


async def load_untriaged_finding(finding_id: int) -> tuple[FindingAlert | None, str]:
    """Claims the alert held for finding FINDING_ID's LLM triage and returns the finding as a FindingAlert, when that
    alert is still owed, and why not otherwise. The database hands it over, once, only while the finding exists, has
    never been triaged (a triage alerts by itself: claim_triaged_findings), no triage run of it is queued or running,
    its project's alerts are on, its category is one LLM triage takes (the others were alerted at once:
    LLM_EXCLUDED_CATEGORIES) and it has not been claimed before. A duplicate or redelivered message, after a restart or
    on another replica, finds it claimed and gets None.

    The claim comes before the alert is sent, as for claim_triaged_findings: an alert that still fails after the
    retries is logged and not claimed again. Raises when the database can't answer."""
    row = await claim_untriaged_finding(finding_id, LLM_EXCLUDED_CATEGORIES)
    if row is None:
        return None, (
            "the finding is gone, has been triaged or queued for triage since, its category is alerted at once, its"
            " project's alerts are off, or its alert was sent already"
        )
    return finding_alert(row, row["object_id"], row["project_id"], row["file_path"] or "UNKNOWN"), "untriaged"
