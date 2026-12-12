import asyncio
import re
from contextlib import asynccontextmanager
from typing import Any

import apprise
from alerting.database import (
    alerts_on,
    claim_triaged_findings,
    close_pool,
    mark_feedback_sent,
    pending_feedback,
    read_alert_destination,
    read_alert_settings,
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
from alerting.settings import AppriseSettings, Settings, get_settings
from common.env_hints import warn_unknown_env
from common.logger import get_logger
from common.models import Alert, CloudEvent, FindingAlert, FindingTriageCancelled
from common.project_alerts import destination_authority, get_project_alert_policy
from common.queues import (
    ALERTING_FINDING_ALERT_TOPIC,
    ALERTING_NEW_ALERT_TOPIC,
    ALERTING_PUBSUB,
    ALERTING_TRIAGE_CANCELLED_TOPIC,
)
from common.settings import load_settings
from dapr.ext.fastapi import DaprApp
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

logger = get_logger(__name__)
apobj = apprise.Apprise()
is_initialized = False

# Global alert settings
alert_settings: dict[str, Any] = {
    "alerting_enabled": True,
    "minimum_severity": 4,
    "category_excluded": [],
    "category_included": [],
    "file_path_excluded_regex": [],
    "file_path_included_regex": [],
    "llm_triage_values_to_alert": ["true_positive"],
}

# LLM configuration: whether the agents service (LLM triage) is up, kept current by watch_llm_availability
llm_enabled = False
# Set once the alert settings have been loaded (or the load failed and the defaults apply): alerts wait for it, so
# none is filtered with settings that aren't loaded yet. Startup does not wait for it: see lifespan.
settings_loaded = asyncio.Event()
SETTINGS_WAIT_SECONDS = get_settings().alert_settings_wait_seconds
background_tasks: set[asyncio.Task] = set()
LLM_EXCLUDED_CATEGORIES = ["extracted_hash", "yara_match", "extracted_data"]

# Alert pool configuration
MAX_CONCURRENT_ALERTS = get_settings().max_concurrent_alerts
MAX_ALERT_RETRIES = get_settings().max_alert_retries
RETRY_DELAY_SECONDS = get_settings().retry_delay_seconds

# Create a semaphore to limit concurrent alert processing
alert_semaphore = asyncio.Semaphore(MAX_CONCURRENT_ALERTS)

nemesis_url = get_settings().nemesis_url  # ends with "/"


# How often new file feedback and LLM triage results are looked for, and the alert settings read again; how many
# feedback or triage entries one round takes
FEEDBACK_POLL_SECONDS = 5.0
TRIAGE_POLL_SECONDS = 5.0
SETTINGS_POLL_SECONDS = 10.0
POLL_BATCH = 50
SETTINGS_DEFAULTS = dict(alert_settings)


def process_apprise_url(url):
    pattern = r"^(.*?)(?:\?tag=([^&]+))?$"

    match = re.match(pattern, url)
    if not match:
        return {"url": url.strip("'\""), "tag": "default"}

    return (match.group(1).strip("'\""), match.group(2))


def apply_alert_settings(row: dict[str, Any]) -> bool:
    """Puts ROW (from alerting.alert_settings()) in effect, a default for each value it lacks; True when anything
    changed."""
    new = {key: default if row.get(key) is None else row[key] for key, default in SETTINGS_DEFAULTS.items()}
    if new == alert_settings:
        return False
    alert_settings.update(new)
    return True


async def load_alert_settings():
    """Load the alert settings from the database; the defaults stay when they can't be read."""
    try:
        row = await read_alert_settings()
        if row is None:
            logger.warning("No alert settings in the database, using defaults")
            return
        apply_alert_settings(row)
        logger.info("Alert settings loaded")
    except Exception as e:
        logger.exception("Error loading alert settings, using defaults", error=type(e).__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan manager for FastAPI - handles startup and shutdown events"""
    global is_initialized
    # Variables that look meant for this service but aren't read as written (typos, wrong case or underscores)
    warn_unknown_env(Settings, logger)
    get_project_alert_policy()

    try:
        apprise_urls = load_settings(AppriseSettings).apprise_urls
        if apprise_urls:
            for apprise_url in apprise_urls.split(","):
                # make sure we grab a passed tag if one exists
                url, tag = process_apprise_url(apprise_url)
                if not tag:
                    tag = "default"
                logger.info("[alerting] adding an Apprise URL")
                apobj.add(f"{url}?footer=no", tag=tag)
        else:
            # Use test endpoint as default when APPRISE_URLS is not configured
            logger.info("No APPRISE_URLS configured, using test endpoint as default")
            apobj.add("json://localhost:8000/test/alert?footer=no", tag="default")

        is_initialized = True

        # Nothing here may wait on other services (the database, the agents service): the Dapr sidecar subscribes this app
        # to its topics only once the app is listening, and until then RabbitMQ discards what is published to them
        # (on a fresh deploy the subscription queues don't exist yet). Settings and LLM detection load in the
        # background; alert handlers wait for the settings.
        _start_background(start_background_services())

        logger.info(f"Alert rate limiter configured with {MAX_CONCURRENT_ALERTS} concurrent alerts")
        logger.info(f"Alert retry policy: {MAX_ALERT_RETRIES} retries with {RETRY_DELAY_SECONDS}s delay")

    except Exception:
        logger.exception(message="Error initializing Apprise")
        raise

    yield
    await close_pool()


def _start_background(coro) -> asyncio.Task:
    task = asyncio.create_task(coro)
    background_tasks.add(task)
    task.add_done_callback(background_tasks.discard)
    return task


async def start_background_services() -> None:
    """Load the alert settings, then start the pollers (settings, feedback) and (with the LLM services) the LLM
    availability watch. Until the settings are loaded, alerts wait (at most SETTINGS_WAIT_SECONDS)."""
    try:
        await load_alert_settings()  # falls back to the defaults on failure
    finally:
        settings_loaded.set()
    _start_background(poll_alert_settings())
    _start_background(poll_feedback())
    logger.info("Watching the alert settings and file feedback")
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


async def wait_for_settings() -> None:
    """Wait (bounded) until the alert settings are loaded, so an alert is never filtered with unloaded settings."""
    if settings_loaded.is_set():
        return
    try:
        await asyncio.wait_for(settings_loaded.wait(), timeout=SETTINGS_WAIT_SECONDS)
    except TimeoutError:
        logger.warning("Alert settings not loaded yet; using the defaults", waited_seconds=SETTINGS_WAIT_SECONDS)


app = FastAPI(lifespan=lifespan)
dapr_app = DaprApp(app)


class TestAlert(BaseModel):
    title: str | None = "Nemesis Alert"
    body: str
    service: str | None = None
    tag: str | None = None


async def poll_alert_settings() -> None:
    """Re-reads the alert settings every SETTINGS_POLL_SECONDS (the Settings page changes them)."""
    while True:
        await asyncio.sleep(SETTINGS_POLL_SECONDS)
        try:
            row = await read_alert_settings()
            if row is not None and apply_alert_settings(row):
                logger.info("Alert settings updated")
        except Exception as e:
            logger.warning("Could not read the alert settings", error=type(e).__name__)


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
            Alert(title="Nemesis Feedback", body=body, tag="feedback", service="feedback")
        )
        if result == "failed":
            logger.error("Failed to send feedback notification through Apprise after retries")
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
    """One round: claims the new LLM triage results (each once) and alerts on those whose triage value the alert
    settings ask for (the database hands over only those of projects whose alerts are on)."""
    for triage in await claim_triaged_findings(POLL_BATCH):
        triage_value = triage["value"]
        llm_triage_values = alert_settings.get("llm_triage_values_to_alert", ["true_positive"])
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
        await send_alert_with_retries(build_triage_alert(triage, nemesis_url), project_id=triage["project_id"])


async def poll_triaged_findings() -> None:
    """Sends the alerts for LLM-triaged findings, looking for new triage results every TRIAGE_POLL_SECONDS."""
    while True:
        try:
            await send_triaged_findings()
        except Exception:
            logger.exception(message="Error sending LLM triage alerts")
        await asyncio.sleep(TRIAGE_POLL_SECONDS)


@app.post("/test/alert")
async def test_alert(payload: dict):
    """Test endpoint (the alert channel when APPRISE_URLS is empty): accepts an alert and logs that it came, not
    what it says."""
    try:
        # Extract fields from Apprise JSON payload
        title = payload.get("title", "Nemesis Alert")
        body = payload.get("body") or payload.get("message")
        if not body:
            raise HTTPException(status_code=400, detail="No body or message found in payload")

        # Convert to our internal format (checks the payload's shape)
        TestAlert(
            title=title,
            body=body,
            service=payload.get("service"),
            tag=payload.get("tag"),
        )
        logger.info("Test alert received")

        return {"status": "success", "message": "Test alert received"}

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e


def should_filter_alert(alert: Alert) -> tuple[bool, str]:
    """
    Determine if an alert should be filtered based on current settings.

    Args:
        alert: The Alert object to check

    Returns:
        tuple: (should_filter: bool, reason: str)
               True if alert should be filtered (not sent), False if it should be sent
    """
    global alert_settings

    # Check if alerting is globally disabled
    if not alert_settings.get("alerting_enabled", True):
        return True, "Alerting is globally disabled"

    # Check severity threshold (only if severity is present)
    if alert.severity is not None:
        min_severity = alert_settings.get("minimum_severity", 4)
        if alert.severity < min_severity:
            return True, f"Severity {alert.severity} below minimum threshold {min_severity}"

    # Check category filters (only if category is present)
    if alert.category:
        category_included = alert_settings.get("category_included", [])
        category_excluded = alert_settings.get("category_excluded", [])

        # If category_included is not empty, only allow those categories
        if category_included and alert.category not in category_included:
            return True, f"Category '{alert.category}' not in included list"

        # Then apply exclusion list
        if alert.category in category_excluded:
            return True, f"Category '{alert.category}' is in excluded list"

    # Check file path regex filters (only if file_path is present)
    if alert.file_path:
        file_path_excluded_regexes = alert_settings.get("file_path_excluded_regex", [])
        file_path_included_regexes = alert_settings.get("file_path_included_regex", [])

        # If included regexes are set, file_path must match at least one
        if file_path_included_regexes:
            matched_any = False
            for pattern in file_path_included_regexes:
                if not pattern:  # Skip empty patterns
                    continue
                try:
                    if re.search(pattern, alert.file_path):
                        matched_any = True
                        break
                except re.error as e:
                    logger.exception("Invalid included file path regex in the alert settings", error=type(e).__name__)

            if not matched_any:
                return True, "File path does not match any included regex patterns"

        # Then check excluded regexes - if any match, filter the alert
        if file_path_excluded_regexes:
            for pattern in file_path_excluded_regexes:
                if not pattern:  # Skip empty patterns
                    continue
                try:
                    if re.search(pattern, alert.file_path):
                        return True, f"File path matches excluded regex: {pattern}"
                except re.error as e:
                    logger.exception("Invalid excluded file path regex in the alert settings", error=type(e).__name__)

    # Alert passes all filters
    return False, "Alert passes all filters"


async def send_alert_with_retries(alert: Alert, *, project_id: object = None) -> str:
    """
    Send an alert with retry logic, respecting the semaphore limit.

    Args:
        alert: The Alert object to send
        project_id: The project of a finding alert: it goes to the project's own destination when it has one,
            else to the deployment's channels

    Returns:
        str: "sent" if successfully sent, "filtered" if filtered out, "failed" if delivery failed
    """

    if not is_initialized:
        logger.error("Apprise services not yet initialized")
        return "failed"

    # Check if alert should be filtered
    should_filter, _reason = should_filter_alert(alert)

    if should_filter:
        logger.info("Alert filtered")
        return "filtered"

    # Prepare the alert parameters. Title and body carry collected data (file names, projects), which
    # must not ping people in Slack/Discord.
    title = alert.title
    if alert.service:
        title = f"[{alert.service}] {alert.title}"
    title = neutralize_mentions(title)

    # Our own "View ... in Nemesis" links are kept; any other markup in the body is defused
    body = neutralize_mentions(alert.body, trusted_link_prefix=nemesis_url)
    kwargs = {"body": body, "title": title, "notify_type": apprise.NotifyType.WARNING}

    if alert.tag:
        kwargs["tag"] = alert.tag
    else:
        kwargs["tag"] = "default"

    # Acquire semaphore to limit concurrent alerts
    async with alert_semaphore:
        url = None
        authority = None
        if project_id is not None:
            try:
                url = await read_alert_destination(project_id)
            except Exception as e:
                # Not sent to the deployment's channels instead: the project chose where its alerts go
                logger.warning("Could not read the project's alert destination", error=type(e).__name__)
                return "failed"
            if url is not None:
                authority = destination_authority(url, get_project_alert_policy())
                if authority is None:
                    logger.warning("Project alert destination is unavailable", project_id=str(project_id))
                    return "failed"

        retry_count = 0
        while retry_count < MAX_ALERT_RETRIES:
            try:
                if url is None:
                    success = await apobj.async_notify(**kwargs)
                else:
                    assert authority is not None
                    success = await deliver_project_alert(url, authority, title, body or "")
                if success:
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

        await wait_for_settings()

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
        await wait_for_settings()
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
    if not released_findings.claim(finding_id):
        logger.info("Cancelled triage already handled for this finding", finding_id=finding_id)
        return {}
    try:
        await wait_for_settings()
        finding, why = await load_untriaged_finding(finding_id)
    except Exception:
        released_findings.forget(finding_id)  # not read: the redelivered message tries again
        logger.exception(message="Could not read a finding whose triage was cancelled", finding_id=finding_id)
        raise
    if finding is None:
        logger.info("No alert for a finding whose triage was cancelled", finding_id=finding_id, reason=why)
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


@app.get("/apprise-info")
async def get_apprise_info():
    """Get information about configured Apprise URLs, specifically Slack channels."""
    apprise_urls = load_settings(AppriseSettings).apprise_urls

    if not apprise_urls:
        return {"channels": []}

    channels = []

    for apprise_url in apprise_urls.split(","):
        url, tag = process_apprise_url(apprise_url)

        # Only process Slack URLs for this status as we can pull the channel (if possible)
        if url.startswith("slack://"):
            # Extract channel name from Slack URL format: slack://TOKEN@WORKSPACE/#channel
            channel_match = re.search(r"#([^?]+)", url)
            if channel_match:
                channel_name = channel_match.group(1)

                if tag and tag != "default":
                    channels.append({"name": channel_name, "type": "tagged", "tag": tag})
                else:
                    channels.append({"name": channel_name, "type": "main"})

    return {"channels": channels}


@app.api_route("/healthz", methods=["GET", "HEAD"])
async def healthcheck():
    """Health check endpoint for Docker healthcheck."""
    return {"status": "healthy"}
