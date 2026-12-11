import asyncio
import re
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID

import apprise
import common.helpers as helpers
from alerting.finding_alerts import (
    LLM_STATUS_TTL_SECONDS,
    TRIAGE_CANCELLED_NOTE,
    ReleasedFindings,
    build_finding_alert,
    is_llm_enabled,
    left_to_llm_triage,
    llm_deployed,
    load_untriaged_finding,
)
from alerting.mentions import neutralize_mentions
from alerting.project_delivery import deliver_project_alert
from alerting.settings import AppriseSettings, Settings, get_settings
from common.db import create_project_alert_pool
from common.env_hints import warn_unknown_env
from common.log_safety import mask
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
from dapr.aio.clients import DaprClient
from dapr.ext.fastapi import DaprApp
from fastapi import FastAPI, HTTPException
from gql import Client, gql
from gql.client import SyncClientSession
from gql.transport.requests import RequestsHTTPTransport
from gql.transport.websockets import WebsocketsTransport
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


# Read from Dapr by start_background_services, before anything that talks to Hasura starts
hasura_admin_secret = ""
SECRET_RETRY_SECONDS = 5


async def load_hasura_admin_secret() -> None:
    """Read the Hasura admin secret from the Dapr secret store, retrying until the store answers."""
    global hasura_admin_secret
    while True:
        try:
            async with DaprClient() as client:
                secret = await client.get_secret(store_name="nemesis-secret-store", key="HASURA_ADMIN_SECRET")
            hasura_admin_secret = secret.secret["HASURA_ADMIN_SECRET"]
            logger.info("[alerting] HASURA_ADMIN_SECRET retrieved", secret=mask(hasura_admin_secret))
            return
        except Exception:
            logger.exception(f"Could not read HASURA_ADMIN_SECRET from Dapr, retrying in {SECRET_RETRY_SECONDS}s")
            await asyncio.sleep(SECRET_RETRY_SECONDS)


def process_apprise_url(url):
    pattern = r"^(.*?)(?:\?tag=([^&]+))?$"

    match = re.match(pattern, url)
    if not match:
        return {"url": url.strip("'\""), "tag": "default"}

    return (match.group(1).strip("'\""), match.group(2))


async def load_alert_settings():
    """Load alert settings from database, creating defaults if none exist."""
    global alert_settings

    QUERY_SETTINGS = gql("""
        query GetAlertSettings {
            alert_settings(limit: 1) {
                alerting_enabled
                minimum_severity
                category_excluded
                category_included
                file_path_excluded_regex
                file_path_included_regex
                llm_triage_values_to_alert
            }
        }
    """)

    INSERT_DEFAULT_SETTINGS = gql("""
        mutation InsertDefaultSettings {
            insert_alert_settings_one(object: {
                id: 1,
                alerting_enabled: true,
                minimum_severity: 4,
                category_excluded: [],
                category_included: [],
                file_path_excluded_regex: [],
                file_path_included_regex: [],
                llm_triage_values_to_alert: ["true_positive"]
            }, on_conflict: {
                constraint: alert_settings_pkey,
                update_columns: []
            }) {
                id
            }
        }
    """)

    try:
        transport = RequestsHTTPTransport(
            url="http://hasura:8080/v1/graphql", headers={"x-hasura-admin-secret": hasura_admin_secret}
        )

        with Client(transport=transport, fetch_schema_from_transport=False) as session:
            assert isinstance(session, SyncClientSession)
            # Try to fetch existing settings
            result = session.execute(QUERY_SETTINGS)
            settings_list = result.get("alert_settings", [])

            if not settings_list:
                # No settings exist, insert defaults
                logger.info("No alert settings found, creating defaults")
                session.execute(INSERT_DEFAULT_SETTINGS)
                # Fetch the newly created settings
                result = session.execute(QUERY_SETTINGS)
                settings_list = result.get("alert_settings", [])

            if settings_list:
                settings = settings_list[0]
                alert_settings.update(
                    {
                        "alerting_enabled": settings.get("alerting_enabled", True),
                        "minimum_severity": settings.get("minimum_severity", 4),
                        "category_excluded": settings.get("category_excluded", []),
                        "category_included": settings.get("category_included", []),
                        "file_path_excluded_regex": settings.get("file_path_excluded_regex", []),
                        "file_path_included_regex": settings.get("file_path_included_regex", []),
                        "llm_triage_values_to_alert": settings.get("llm_triage_values_to_alert", ["true_positive"]),
                    }
                )
                logger.info("Alert settings loaded", settings=alert_settings)
            else:
                logger.warning("Failed to load alert settings, using defaults")

    except Exception as e:
        logger.exception("Error loading alert settings, using defaults", error=str(e))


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
                logger.info("[alerting] adding Apprise URL", url=mask(url), tag=mask(tag))
                apobj.add(f"{url}?footer=no", tag=tag)
        else:
            # Use test endpoint as default when APPRISE_URLS is not configured
            logger.info("No APPRISE_URLS configured, using test endpoint as default")
            apobj.add("json://localhost:8000/test/alert?footer=no", tag="default")

        is_initialized = True

        # Nothing here may wait on other services (Hasura, the agents service): the Dapr sidecar subscribes this app
        # to its topics only once the app is listening, and until then RabbitMQ discards what is published to them
        # (on a fresh deploy the subscription queues don't exist yet). Settings and LLM detection load in the
        # background; alert handlers wait for the settings.
        _start_background(start_background_services())

        logger.info(f"Alert rate limiter configured with {MAX_CONCURRENT_ALERTS} concurrent alerts")
        logger.info(f"Alert retry policy: {MAX_ALERT_RETRIES} retries with {RETRY_DELAY_SECONDS}s delay")

    except Exception:
        logger.exception(message="Error initializing Apprise")
        raise

    settings = get_settings()
    pool = await create_project_alert_pool(
        settings.postgres_host, settings.postgres_port, settings.postgres_db, settings.nemesis_alerting_db_password
    )
    app.state.project_alert_pool = pool
    try:
        yield
    finally:
        await pool.close()


def _start_background(coro) -> asyncio.Task:
    task = asyncio.create_task(coro)
    background_tasks.add(task)
    task.add_done_callback(background_tasks.discard)
    return task


async def start_background_services() -> None:
    """Read the Hasura admin secret and load the alert settings, then start the Hasura subscriptions and (with the LLM
    services) the LLM availability watch. Until the settings are loaded, alerts wait (at most SETTINGS_WAIT_SECONDS)."""
    try:
        await load_hasura_admin_secret()
        await load_alert_settings()  # falls back to the defaults on failure
    finally:
        settings_loaded.set()
    _start_background(handle_alert_settings_subscription())
    logger.info("Started alert settings subscription handler")
    _start_background(handle_feedback_subscription())
    logger.info("Started feedback subscription handler")
    if llm_deployed():
        _start_background(watch_llm_availability())
    else:
        logger.info("No LLM services in this deployment: findings alert at once, without LLM triage")


async def watch_llm_availability() -> None:
    """Track whether the agents service is up; start the triage subscription once it is (also when it starts later)."""
    global llm_enabled
    triage_started = False
    while True:
        try:
            llm_enabled = await is_llm_enabled()
            if llm_enabled and not triage_started:
                _start_background(handle_findings_triage_subscription())
                triage_started = True
                logger.info("Started findings triage subscription handler")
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


async def handle_alert_settings_subscription():
    """Sets up and handles subscription to alert_settings table in Hasura"""
    global alert_settings

    SUBSCRIPTION = gql("""
        subscription AlertSettings {
            alert_settings {
                alerting_enabled
                minimum_severity
                category_excluded
                category_included
                file_path_excluded_regex
                file_path_included_regex
                llm_triage_values_to_alert
                updated_at
            }
        }
    """)

    while True:
        try:
            transport = WebsocketsTransport(
                url="ws://hasura:8080/v1/graphql", headers={"x-hasura-admin-secret": hasura_admin_secret}
            )

            async with Client(
                transport=transport,
                fetch_schema_from_transport=False,
            ) as session:
                async for result in session.subscribe(SUBSCRIPTION):
                    if result is None:
                        continue

                    settings_list = result.get("alert_settings", [])
                    if not settings_list:
                        continue

                    settings = settings_list[0]
                    alert_settings.update(
                        {
                            "alerting_enabled": settings.get("alerting_enabled", True),
                            "minimum_severity": settings.get("minimum_severity", 4),
                            "category_excluded": settings.get("category_excluded", []),
                            "category_included": settings.get("category_included", []),
                            "file_path_excluded_regex": settings.get("file_path_excluded_regex", []),
                            "file_path_included_regex": settings.get("file_path_included_regex", []),
                            "llm_triage_values_to_alert": settings.get("llm_triage_values_to_alert", ["true_positive"]),
                        }
                    )
                    logger.info("Alert settings updated", settings=alert_settings)

        except Exception:
            logger.exception(message="Error in alert settings subscription, reconnecting in 5 seconds...")
            await asyncio.sleep(5)


def build_feedback_message(feedback: dict, base_url: str) -> str:
    """Markdown body of a file feedback alert: file link, project, user and the reported issues."""
    object_id = feedback["object_id"]
    project = (feedback.get("files_enriched") or {}).get("project") or "unknown"
    message_parts = [
        f"*object_id:* <{base_url}files/{object_id}|{object_id}>",
        f"*project:* {project}",
        f"*user*: {feedback['username']}",
    ]
    if feedback.get("missing_parser"):
        message_parts.append("- 📄 Missing parser")
    if feedback.get("missing_file_viewer"):
        message_parts.append("- 👁️ Missing file viewer")
    if feedback.get("sensitive_info_not_detected"):
        message_parts.append("- 🔒 Sensitive information not detected")
    return "\n".join(message_parts)


async def handle_feedback_subscription():
    """Sets up and handles subscription to files_feedback table in Hasura"""
    SUBSCRIPTION = gql("""
        subscription FilesFeedback {
            files_feedback(where: {alert_sent: {_eq: false}}) {
                object_id
                username
                automated
                missing_parser
                missing_file_viewer
                sensitive_info_not_detected
                timestamp
                files_enriched {
                    project
                }
            }
        }
    """)

    UPDATE_ALERT_SENT = gql("""
        mutation UpdateAlertSent($object_id: uuid!) {
            update_files_feedback(
                where: {object_id: {_eq: $object_id}},
                _set: {alert_sent: true}
            ) {
                affected_rows
            }
        }
    """)

    while True:
        try:
            transport = WebsocketsTransport(
                url="ws://hasura:8080/v1/graphql", headers={"x-hasura-admin-secret": hasura_admin_secret}
            )

            async with Client(
                transport=transport,
                fetch_schema_from_transport=False,  # Disable schema fetching to avoid large payload
            ) as session:
                async for result in session.subscribe(SUBSCRIPTION):
                    if result is None:
                        continue

                    feedback_list = result.get("files_feedback", [])
                    if not feedback_list:
                        continue

                    feedback = feedback_list[0]

                    body = build_feedback_message(feedback, nemesis_url)

                    logger.info("Nemesis feedback", body=mask(body))

                    # Create an Alert object and process it through the rate-limited handler
                    alert = Alert(title="Nemesis Feedback", body=body, tag="feedback", service="feedback")

                    # Use the send_alert function but handle the result specifically for feedback
                    result = await send_alert_with_retries(alert)

                    if result == "sent":
                        # Mark alert as sent in database
                        try:
                            await session.execute(
                                UPDATE_ALERT_SENT, variable_values={"object_id": feedback["object_id"]}
                            )
                        except Exception as e:
                            logger.exception("Failed to update alert_sent status", error=str(e))
                    elif result == "failed":
                        logger.error("Failed to send feedback notification through Apprise after retries")

        except Exception:
            logger.exception(message="Error in feedback subscription, reconnecting in 5 seconds...")
            await asyncio.sleep(5)


async def handle_findings_triage_subscription():
    """Sets up and handles subscription to findings_triage_history table in Hasura for LLM-triaged findings."""
    global alert_settings

    SUBSCRIPTION = gql("""
        subscription FindingsTriage {
            findings_triage_history(
                where: {automated: {_eq: true}},
                order_by: {timestamp: desc}
            ) {
                id
                finding_id
                value
                explanation
                confidence
                true_positive_context
                timestamp
                finding {
                    finding_name
                    object_id
                    category
                    severity
                    data
                    origin_type
                    origin_name
                    files_enriched {
                        path
                        object_id
                    }
                }
            }
        }
    """)

    # Track which triage IDs we've already processed to avoid duplicates
    processed_triage_ids = set()

    while True:
        try:
            transport = WebsocketsTransport(
                url="ws://hasura:8080/v1/graphql", headers={"x-hasura-admin-secret": hasura_admin_secret}
            )

            async with Client(
                transport=transport,
                fetch_schema_from_transport=False,
            ) as session:
                async for result in session.subscribe(SUBSCRIPTION):
                    if result is None:
                        continue

                    triage_list = result.get("findings_triage_history", [])
                    if not triage_list:
                        continue

                    for triage in triage_list:
                        triage_id = triage["id"]

                        # Skip if we've already processed this triage
                        if triage_id in processed_triage_ids:
                            continue

                        triage_value = triage["value"]
                        llm_triage_values = alert_settings.get("llm_triage_values_to_alert", ["true_positive"])

                        # Only alert if triage value is in configured list
                        if triage_value not in llm_triage_values:
                            logger.debug(
                                f"Skipping alert for finding - triage value '{triage_value}' not in configured list",
                                finding_id=triage["finding_id"],
                                configured_values=llm_triage_values,
                            )
                            processed_triage_ids.add(triage_id)
                            continue

                        finding = triage.get("finding")
                        if not finding:
                            logger.warning(f"No finding data for triage ID {triage_id}")
                            processed_triage_ids.add(triage_id)
                            continue

                        # Extract finding details
                        finding_name = finding.get("finding_name", "Unknown Finding")
                        category = finding.get("category")
                        severity = finding.get("severity")
                        origin_name = finding.get("origin_name")
                        file_enriched = finding.get("files_enriched")
                        file_path = file_enriched.get("path") if file_enriched else None

                        object_id = finding["object_id"]

                        # Build alert body using Slack markdown format
                        body_parts = []
                        if category and severity is not None:
                            body_parts.append(f"- *Category:* {category} / *Severity:* {severity}")
                        if file_path:
                            body_parts.append(f"- *File Path:* {helpers.sanitize_file_path(file_path)}")
                        if triage.get("confidence") is not None:
                            body_parts.append(
                                f"- *Triage Value:* {triage_value} (*Confidence:* {triage['confidence']:.2f})"
                            )

                        # Add links to finding and file using Slack format
                        if file_enriched:
                            nemesis_finding_url = f"{nemesis_url}findings?object_id={object_id}"
                            nemesis_file_url = f"{nemesis_url}files?object_id={object_id}"
                            body_parts.append(
                                f"*<{nemesis_finding_url}|View Finding in Nemesis>* / *<{nemesis_file_url}|View File in Nemesis>*"
                            )

                        body = "\n".join(body_parts)

                        # Create alert with all required fields for filtering
                        alert = Alert(
                            title=finding_name,
                            body=body,
                            service=origin_name,
                            category=category,
                            severity=severity,
                            file_path=file_path,
                        )

                        logger.info(
                            "Processing LLM-triaged finding alert",
                            finding_id=triage["finding_id"],
                            triage_value=triage_value,
                            category=category,
                            severity=severity,
                        )

                        # Send alert through normal filtering and rate limiting
                        await send_alert_with_retries(alert, object_id=object_id)

                        # Mark as processed
                        processed_triage_ids.add(triage_id)

        except Exception:
            logger.exception(message="Error in findings triage subscription, reconnecting in 5 seconds...")
            await asyncio.sleep(5)


@app.post("/test/alert")
async def test_alert(payload: dict):
    """Test endpoint that prints masked alert details to console."""
    print("\n=== MASKED PAYLOAD RECEIVED ===")
    print(mask(payload))
    print("=========================\n")
    try:
        # Extract fields from Apprise JSON payload
        title = payload.get("title", "Nemesis Alert")
        body = payload.get("body") or payload.get("message")
        if not body:
            raise HTTPException(status_code=400, detail="No body or message found in payload")

        # Convert to our internal format
        alert = TestAlert(
            title=title,
            body=body,
            service=payload.get("service"),
            tag=payload.get("tag"),
        )
        if alert.service:
            title = f"[{alert.service}] {title}"

        # Print alert details to console
        print("\n=== TEST ALERT RECEIVED ===")
        print(f"Title: {mask(title)}")
        print(f"Body: {mask(body)}")
        if payload.get("tag"):
            print(f"Tag: {mask(payload['tag'])}")
        print("=========================\n")

        return {"status": "success", "message": "Test alert received and printed"}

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
                logger.warning(f"file_path: {alert.file_path}, regex: {pattern}")
                if not pattern:  # Skip empty patterns
                    continue
                try:
                    if re.search(pattern, alert.file_path):
                        matched_any = True
                        break
                except re.error as e:
                    logger.exception(f"Invalid included regex pattern: {pattern}", error=str(e))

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
                    logger.exception(f"Invalid excluded regex pattern: {pattern}", error=str(e))

    # Alert passes all filters
    return False, "Alert passes all filters"


async def get_alert_project(object_id: str | UUID):
    return await app.state.project_alert_pool.fetchrow(
        "SELECT apprise_url FROM auth.project_alert_destination($1)", UUID(str(object_id))
    )


async def send_alert_with_retries(alert: Alert, *, object_id: str | UUID | None = None) -> str:
    """
    Send an alert with retry logic, respecting the semaphore limit.

    Args:
        alert: The Alert object to send

    Returns:
        str: "sent" if successfully sent, "filtered" if filtered out, "failed" if delivery failed
    """

    if not is_initialized:
        logger.error("Apprise services not yet initialized")
        return "failed"

    # Check if alert should be filtered
    should_filter, reason = should_filter_alert(alert)

    if should_filter:
        logger.info("Alert filtered", reason=mask(reason), alert_title=mask(alert.title))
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
        if object_id is not None:
            project = await get_alert_project(object_id)
            if project is None:
                logger.warning("Finding project no longer exists", object_id=str(object_id))
                return "failed"
            url = project["apprise_url"]
            if url is not None:
                authority = destination_authority(url, get_project_alert_policy())
                if authority is None:
                    logger.warning("Project alert destination is unavailable", object_id=str(object_id))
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
                    logger.info("Alert sent successfully", title=mask(title))
                    return "sent"

                retry_count += 1
                logger.warning(f"Failed to send alert, retrying ({retry_count}/{MAX_ALERT_RETRIES})", title=mask(title))
                await asyncio.sleep(RETRY_DELAY_SECONDS)
            except Exception as e:
                retry_count += 1
                logger.exception(
                    f"Error sending alert, retrying ({retry_count}/{MAX_ALERT_RETRIES})",
                    error=type(e).__name__,
                    title=mask(title),
                )
                await asyncio.sleep(RETRY_DELAY_SECONDS)

    logger.error(f"Failed to send alert after {MAX_ALERT_RETRIES} retries", title=mask(title))
    return "failed"


async def handle_alert(event: CloudEvent[Alert]):
    """Handler for `alert` events."""

    logger.debug("Received an alert", title=mask(event.data.title))
    try:
        alert = event.data
        if not alert.title:
            alert.title = "Nemesis Alert"

        await wait_for_settings()

        # Process the alert through our rate-limited handler
        result = await send_alert_with_retries(alert)

        if result == "failed":
            logger.error("Alert could not be delivered after maximum retries", alert_title=mask(alert.title))

        return {}

    except Exception:
        logger.exception(message="Error processing alert event")
        raise


async def handle_finding_alert(event: CloudEvent[FindingAlert]):
    """Handler for new findings: alert on them, unless LLM triage handles the finding (it alerts after triage)."""
    finding = event.data
    try:
        await wait_for_settings()
        if await left_to_llm_triage(finding):
            logger.debug("Leaving finding to LLM triage", finding_id=finding.finding_id, category=str(finding.category))
            return {}

        result = await send_alert_with_retries(build_finding_alert(finding, nemesis_url), object_id=finding.object_id)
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
    now, as an untriaged finding, once, unless the finding is gone or has been triaged since."""
    finding_id = event.data.finding_id
    if not released_findings.claim(finding_id):
        logger.info("Cancelled triage already handled for this finding", finding_id=finding_id)
        return {}
    try:
        await wait_for_settings()
        finding, why = await load_untriaged_finding(finding_id, hasura_admin_secret)
    except Exception:
        released_findings.forget(finding_id)  # not read: the redelivered message tries again
        logger.exception(message="Could not read a finding whose triage was cancelled", finding_id=finding_id)
        raise
    if finding is None:
        logger.info("No alert for a finding whose triage was cancelled", finding_id=finding_id, reason=why)
        return {}
    result = await send_alert_with_retries(
        build_finding_alert(finding, nemesis_url, note=TRIAGE_CANCELLED_NOTE), object_id=finding.object_id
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
