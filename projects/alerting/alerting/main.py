import asyncio
import re
from contextlib import asynccontextmanager

from alerting.database import (
    alerts_on,
    claim_triaged_findings,
    close_pool,
    mark_feedback_sent,
    pending_feedback,
    read_alert_destination,
    read_alert_settings,
    read_deployment_destination,
    read_project_name,
)
from alerting.finding_alerts import (
    LLM_STATUS_TTL_SECONDS,
    TRIAGE_CANCELLED_NOTE,
    ReleasedFindings,
    build_finding_alert,
    build_triage_alert,
    is_llm_enabled,
    left_to_llm_triage,
    llm_deployed,
    load_untriaged_finding,
)
from alerting.mentions import neutralize_mentions
from alerting.project_delivery import deliver_project_alert
from alerting.settings import Settings, get_settings
from common.alert_filters import AlertFilters
from common.env_hints import warn_unknown_env
from common.logger import get_logger
from common.models import Alert, CloudEvent, FindingAlert, FindingTriageCancelled
from common.project_alerts import (
    Policy,
    destination_authority,
    get_deployment_alert_policy,
    get_project_alert_policy,
)
from common.queues import (
    ALERTING_FINDING_ALERT_TOPIC,
    ALERTING_NEW_ALERT_TOPIC,
    ALERTING_PUBSUB,
    ALERTING_TRIAGE_CANCELLED_TOPIC,
)
from dapr.ext.fastapi import DaprApp
from fastapi import FastAPI

logger = get_logger(__name__)

# LLM configuration: whether the agents service (LLM triage) is up, kept current by watch_llm_availability
llm_enabled = False
background_tasks: set[asyncio.Task] = set()
LLM_EXCLUDED_CATEGORIES = ["extracted_hash", "yara_match", "extracted_data"]

# Alert pool configuration
MAX_CONCURRENT_ALERTS = get_settings().max_concurrent_alerts
MAX_ALERT_RETRIES = get_settings().max_alert_retries
RETRY_DELAY_SECONDS = get_settings().retry_delay_seconds

# Create a semaphore to limit concurrent alert processing
alert_semaphore = asyncio.Semaphore(MAX_CONCURRENT_ALERTS)

nemesis_url = get_settings().nemesis_url  # ends with "/"


# How often new file feedback and LLM triage results are looked for; how many feedback or triage entries one round
# takes
FEEDBACK_POLL_SECONDS = 5.0
TRIAGE_POLL_SECONDS = 5.0
POLL_BATCH = 50


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan manager for FastAPI - handles startup and shutdown events"""
    # Variables that look meant for this service but aren't read as written (typos, wrong case or underscores)
    warn_unknown_env(Settings, logger)
    get_project_alert_policy()

    # Nothing here may wait on other services (the database, the agents service): the Dapr sidecar subscribes this app
    # to its topics only once the app is listening, and until then RabbitMQ discards what is published to them
    # (on a fresh deploy the subscription queues don't exist yet). LLM detection starts in the background.
    _start_background(start_background_services())

    logger.info(f"Alert rate limiter configured with {MAX_CONCURRENT_ALERTS} concurrent alerts")
    logger.info(f"Alert retry policy: {MAX_ALERT_RETRIES} retries with {RETRY_DELAY_SECONDS}s delay")

    yield
    await close_pool()


def _start_background(coro) -> asyncio.Task:
    task = asyncio.create_task(coro)
    background_tasks.add(task)
    task.add_done_callback(background_tasks.discard)
    return task


async def start_background_services() -> None:
    """Start the feedback poller and (with the LLM services) the LLM availability watch."""
    _start_background(poll_feedback())
    logger.info("Watching file feedback")
    if llm_deployed():
        _start_background(watch_llm_availability())
    else:
        logger.info("No LLM services in this deployment: findings alert at once, without LLM triage")


async def watch_llm_availability() -> None:
    """Track whether the agents service is up; start the triage poller once it is (also when it starts later)."""
    global llm_enabled
    triage_started = False
    while True:
        try:
            llm_enabled = await is_llm_enabled()
            if llm_enabled and not triage_started:
                _start_background(poll_triaged_findings())
                triage_started = True
                logger.info("Watching LLM triage results")
        except Exception:
            logger.exception(message="Error checking LLM availability")
        await asyncio.sleep(LLM_STATUS_TTL_SECONDS)


app = FastAPI(lifespan=lifespan)
dapr_app = DaprApp(app)

# The tag of file feedback alerts: they go to the deployment's feedback destination, else with its alerts
FEEDBACK_TAG = "feedback"


def build_feedback_message(feedback: dict, base_url: str, project_name: str | None = None) -> str:
    """Markdown body of a file feedback alert: file link, project (its name), user and the reported issues."""
    object_id = feedback["object_id"]
    message_parts = [
        f"*object_id:* <{base_url}files/{object_id}|{object_id}>",
        f"*project:* {project_name or 'unknown'}",
        f"*user*: {feedback['username']}",
    ]
    if feedback.get("missing_parser"):
        message_parts.append("- 📄 Missing parser")
    if feedback.get("missing_file_viewer"):
        message_parts.append("- 👁️ Missing file viewer")
    if feedback.get("sensitive_info_not_detected"):
        message_parts.append("- 🔒 Sensitive information not detected")
    return "\n".join(message_parts)


async def send_pending_feedback() -> None:
    """One round: an alert for each file feedback not alerted on yet (the database hands over only those of projects
    whose alerts are on). Feedback sent, or filtered out by the alert settings, is marked handled; feedback that could
    not be sent is tried again next round."""
    for feedback in await pending_feedback(POLL_BATCH):
        body = build_feedback_message(feedback, nemesis_url, await read_project_name(feedback["project_id"]))
        logger.info("Nemesis feedback")
        result = await send_alert_with_retries(
            Alert(title="Nemesis Feedback", body=body, tag=FEEDBACK_TAG, service="feedback")
        )
        if result == "failed":
            logger.error("Failed to send feedback notification after retries")
            continue
        try:
            await mark_feedback_sent(feedback["object_id"])
        except Exception as e:
            logger.exception("Failed to update alert_sent status", error=type(e).__name__)


async def poll_feedback() -> None:
    """Sends the alerts for new file feedback, looking for it every FEEDBACK_POLL_SECONDS."""
    while True:
        try:
            await send_pending_feedback()
        except Exception:
            logger.exception(message="Error sending feedback alerts")
        await asyncio.sleep(FEEDBACK_POLL_SECONDS)


async def send_triaged_findings() -> None:
    """One round: claims the new LLM triage results (each once) and alerts on those whose triage value their project's
    alert filters ask for (the database hands over only those of projects whose alerts are on)."""
    for triage in await claim_triaged_findings(POLL_BATCH):
        triage_value = triage["value"]
        try:
            filters = await project_filters(triage["project_id"])
        except Exception as e:
            logger.warning(
                "Could not read the project's alert filters: no alert",
                finding_id=triage["finding_id"],
                error=type(e).__name__,
            )
            continue
        llm_triage_values = filters.llm_triage_values_to_alert
        if triage_value not in llm_triage_values:
            logger.debug(
                f"Skipping alert for finding - triage value '{triage_value}' not in configured list",
                finding_id=triage["finding_id"],
                configured_values=llm_triage_values,
            )
            continue
        logger.info(
            "Processing LLM-triaged finding alert",
            finding_id=triage["finding_id"],
            triage_value=triage_value,
            category=triage["category"],
            severity=triage["severity"],
        )
        await send_alert_with_retries(
            build_triage_alert(triage, nemesis_url), project_id=triage["project_id"], filters=filters
        )


async def poll_triaged_findings() -> None:
    """Sends the alerts for LLM-triaged findings, looking for new triage results every TRIAGE_POLL_SECONDS."""
    while True:
        try:
            await send_triaged_findings()
        except Exception:
            logger.exception(message="Error sending LLM triage alerts")
        await asyncio.sleep(TRIAGE_POLL_SECONDS)


async def project_filters(project_id: object) -> AlertFilters:
    """Which of PROJECT_ID's findings are alerted on (its Tools tab): the defaults unless it saved its own. Raises when
    the database can't answer."""
    row = await read_alert_settings(project_id)
    return AlertFilters() if row is None else AlertFilters.model_validate(row)


def should_filter_alert(alert: Alert, filters: AlertFilters) -> tuple[bool, str]:
    """Whether FILTERS (a project's) keep ALERT from being sent, and why. A filter applies only when the alert has
    what it looks at (a severity, a category, a file path)."""
    if alert.severity is not None and alert.severity < filters.minimum_severity:
        return True, f"Severity {alert.severity} below minimum threshold {filters.minimum_severity}"

    if alert.category:
        if filters.category_included and alert.category not in filters.category_included:
            return True, f"Category '{alert.category}' not in included list"
        if alert.category in filters.category_excluded:
            return True, f"Category '{alert.category}' is in excluded list"

    if alert.file_path:
        # The patterns compiled when they were saved (AlertFilters)
        if filters.file_path_included_regex and not any(
            re.search(pattern, alert.file_path) for pattern in filters.file_path_included_regex
        ):
            return True, "File path does not match any included regex patterns"
        for pattern in filters.file_path_excluded_regex:
            if re.search(pattern, alert.file_path):
                return True, f"File path matches excluded regex: {pattern}"

    return False, "Alert passes all filters"


async def alert_destination(alert: Alert, project_id: object) -> tuple[str, Policy] | None:
    """Where ALERT goes, with the policy its URL must meet: the project's own destination when PROJECT_ID's project has
    one, else the deployment's (for file feedback: its feedback destination, else its alerts'). None when none is set.
    Raises when the database can't answer."""
    if project_id is not None:
        url = await read_alert_destination(project_id)
        if url is not None:
            return url, get_project_alert_policy()
    for purpose in ("feedback", "alerts") if alert.tag == FEEDBACK_TAG else ("alerts",):
        url = await read_deployment_destination(purpose)
        if url is not None:
            return url, get_deployment_alert_policy()
    return None


async def send_alert_with_retries(
    alert: Alert, *, project_id: object = None, filters: AlertFilters | None = None
) -> str:
    """
    Send an alert with retry logic, respecting the semaphore limit.

    Args:
        alert: The Alert object to send
        project_id: The project of a finding alert: it is sent only if the project's alert filters let it through
            (FILTERS, when already read), to the project's own destination when it has one, else to the deployment's.
            Without one (file feedback, a ready-made alert) no filter applies.

    Returns:
        str: "sent" if successfully sent, "filtered" if filtered out, "unrouted" when no destination is set (nothing
        is sent), "failed" if delivery failed
    """

    if project_id is not None:
        if filters is None:
            try:
                filters = await project_filters(project_id)
            except Exception as e:
                logger.warning("Could not read the project's alert filters", error=type(e).__name__)
                return "failed"
        should_filter, reason = should_filter_alert(alert, filters)
        if should_filter:
            logger.info("Alert filtered", reason=reason)
            return "filtered"

    # Prepare the alert parameters. Title and body carry collected data (file names, projects), which
    # must not ping people in Slack/Discord.
    title = alert.title
    if alert.service:
        title = f"[{alert.service}] {alert.title}"
    title = neutralize_mentions(title)

    # Our own "View ... in Nemesis" links are kept; any other markup in the body is defused
    body = neutralize_mentions(alert.body, trusted_link_prefix=nemesis_url)

    # Acquire semaphore to limit concurrent alerts
    async with alert_semaphore:
        try:
            destination = await alert_destination(alert, project_id)
        except Exception as e:
            # Not sent elsewhere instead: whoever set the destination chose where these alerts go
            logger.warning("Could not read the alert destination", error=type(e).__name__)
            return "failed"
        if destination is None:
            logger.info("No alert destination is set (Settings > Alerts): the alert is not sent")
            return "unrouted"
        url, policy = destination
        authority = destination_authority(url, policy)
        if authority is None:
            logger.warning(
                "Alert destination is unavailable", project_id=None if project_id is None else str(project_id)
            )
            return "failed"

        retry_count = 0
        while retry_count < MAX_ALERT_RETRIES:
            try:
                if await deliver_project_alert(url, authority, title, body or ""):
                    logger.info("Alert sent successfully")
                    return "sent"

                retry_count += 1
                logger.warning(f"Failed to send alert, retrying ({retry_count}/{MAX_ALERT_RETRIES})")
                await asyncio.sleep(RETRY_DELAY_SECONDS)
            except Exception as e:
                retry_count += 1
                logger.exception(
                    f"Error sending alert, retrying ({retry_count}/{MAX_ALERT_RETRIES})",
                    error=type(e).__name__,
                )
                await asyncio.sleep(RETRY_DELAY_SECONDS)

    logger.error(f"Failed to send alert after {MAX_ALERT_RETRIES} retries")
    return "failed"


async def handle_alert(event: CloudEvent[Alert]):
    """Handler for `alert` events."""

    logger.debug("Received an alert")
    try:
        alert = event.data
        if not alert.title:
            alert.title = "Nemesis Alert"

        # Process the alert through our rate-limited handler
        result = await send_alert_with_retries(alert)

        if result == "failed":
            logger.error("Alert could not be delivered after maximum retries")

        return {}

    except Exception:
        logger.exception(message="Error processing alert event")
        raise


async def handle_finding_alert(event: CloudEvent[FindingAlert]):
    """Handler for new findings: alert on them, unless LLM triage handles the finding (it alerts after triage)."""
    finding = event.data
    try:
        if not await alerts_on(finding.project_id):
            logger.debug("Alerts are off for the finding's project", finding_id=finding.finding_id)
            return {}
        if await left_to_llm_triage(finding):
            logger.debug("Leaving finding to LLM triage", finding_id=finding.finding_id, category=str(finding.category))
            return {}

        result = await send_alert_with_retries(build_finding_alert(finding, nemesis_url), project_id=finding.project_id)
        if result == "failed":
            logger.error("Finding alert could not be delivered after maximum retries", finding_id=finding.finding_id)
        return {}

    except Exception:
        logger.exception(message="Error processing finding alert event", finding_id=finding.finding_id)
        raise


# The findings whose held alert a cancelled triage run released (a duplicate message sends nothing)
released_findings = ReleasedFindings()


async def handle_finding_triage_cancelled(event: CloudEvent[FindingTriageCancelled]):
    """Handler for a cancelled triage run: no triage row comes for the finding, so send the alert held for LLM triage
    now, as an untriaged finding, once, unless the finding is gone, has been triaged (or queued for triage) since, or
    its project's alerts are off."""
    finding_id = event.data.finding_id
    try:
        finding, why = await load_untriaged_finding(finding_id)
    except Exception:
        logger.exception(message="Could not read a finding whose triage was cancelled", finding_id=finding_id)
        raise
    if finding is None:
        logger.info("No alert for a finding whose triage was cancelled", finding_id=finding_id, reason=why)
        return {}
    if not released_findings.claim(finding_id):
        return {}
    result = await send_alert_with_retries(
        build_finding_alert(finding, nemesis_url, note=TRIAGE_CANCELLED_NOTE), project_id=finding.project_id
    )
    if result == "failed":
        logger.error("Finding alert could not be delivered after maximum retries", finding_id=finding_id)
    return {}


# Registered without the decorator, which returns None (the handlers stay callable, e.g. in tests)
dapr_app.subscribe(pubsub=ALERTING_PUBSUB, topic=ALERTING_NEW_ALERT_TOPIC)(handle_alert)
dapr_app.subscribe(pubsub=ALERTING_PUBSUB, topic=ALERTING_FINDING_ALERT_TOPIC)(handle_finding_alert)
dapr_app.subscribe(pubsub=ALERTING_PUBSUB, topic=ALERTING_TRIAGE_CANCELLED_TOPIC)(handle_finding_triage_cancelled)


@app.api_route("/healthz", methods=["GET", "HEAD"])
async def healthcheck():
    """Health check endpoint for Docker healthcheck."""
    return {"status": "healthy"}
