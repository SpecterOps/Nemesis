"""The hooks only the built-in agents use (plan §13), registered by name when this module is imported, and the Pydantic
classes their outputs are (through `x-nemesis-output-type` in their seeds' output_schema).

Each keeps what the agent it replaces wrote (Phase 1: direct writes as the service's own role, not through Hasura or MCP;
Phase 3 moves them to MCP tools):

- `finding-validator`: builder `finding_triage` (the finding's summary, or the consensus of the file's other findings
  with no model call), handler `triage` (one findings_triage_history row, username `triage-agent`, `automated`), the
  failure handler that writes a `not_triaged` row when the run fails for good, and the cancel handler that hands the
  finding back to alerting when a person cancels the run, so alerting is never left waiting.
- `translator`: builder `translation_text` (the file's text, English unless the run names a language) and handler
  `translation` (a `text_translation` transform per target language).
- `credential-analyzer`: handler `credential_analysis` (an `llm_extracted_credentials` transform, and a finding when
  credentials were found).
- `report-synthesizer`: builder `report_data` (the report's figures as today's prompt).
- `text-summarizer` uses the generic `transform` handler and `file_text` builder.

Which run outcomes write a triage row (`not_triaged` for the ones that would otherwise leave the finding untriaged):

| outcome                                                    | row                                                  |
|------------------------------------------------------------|------------------------------------------------------|
| the model triaged it (succeeded)                           | its decision                                         |
| the finding has no summary (skipped)                       | `not_triaged`, "No summary available"                |
| the file's other findings agree (skipped, no model call)   | the consensus decision, confidence 1.0               |
| failed for good (model, limit, tool, internal, a transient | `not_triaged`, "Validation error: <the error>"       |
| error on its last attempt, budget refused, worker lost)    |                                                      |
| a transient error with an attempt left                     | none: the run is retried                             |
| refused by the access check (the account lost the project) | none: it may not touch the finding                   |
| cancelled (queued or running, by itself or with its batch) | none: alerting is told to send the finding's alert   |
|                                                            | as an untriaged finding (FindingTriageCancelled),    |
|                                                            | unless another triage run of it is still queued or   |
|                                                            | running                                              |
"""

import asyncio
import json
from typing import TYPE_CHECKING, Any, LiteralString
from uuid import UUID

import psycopg
import structlog
from agents import hooks, task_io
from agents.hooks import CancelledRun, HookContext, InputError, NothingToDo
from agents.schemas import (
    CredentialAnalysisResponse,
    CredentialWithContext,
    ReportSynthesisResponse,
    SummaryResponse,
    TranslationResponse,
    TriageCategory,
    ValidateResponse,
)
from agents.settings import TaskSettings
from agents.triage_text import fit_triage_text
from common.auth.permissions import Permission
from common.db import connect as pg_connect
from common.helpers import jsonb_dumps
from common.models import FileObject, FindingCategory, FindingOrigin, FindingTriageCancelled, Transform
from common.queues import ALERTING_PUBSUB, ALERTING_TRIAGE_CANCELLED_TOPIC
from common.settings import load_settings
from common.transforms_store import delete_unused_transform_files_psycopg, replace_module_transforms_psycopg
from dapr.aio.clients import DaprClient
from psycopg.rows import dict_row

if TYPE_CHECKING:
    from agents.worker import ClaimedRun, Connect, RunOutcome

logger = structlog.get_logger(module=__name__)

# Who triage rows from a triggered run are recorded under when the definition names no service account
TRIAGE_AGENT_USERNAME = "triage-agent"
TRIGGER_USER = "trigger"  # a triggered run's started_by (dispatcher.TRIGGER_USER)

# --- output types ---

OUTPUT_TYPES: dict[str, type] = {
    "ValidateResponse": ValidateResponse,
    "SummaryResponse": SummaryResponse,
    "TranslationResponse": TranslationResponse,
    "CredentialAnalysisResponse": CredentialAnalysisResponse,
    "ReportSynthesisResponse": ReportSynthesisResponse,
}

# --- finding-validator ---

_FINDING: LiteralString = """
    SELECT f.finding_name, f.category, f.severity, f.object_id, f.data, e.path,
           (SELECT p.name FROM projects p WHERE p.id = e.project_id) AS project
    FROM findings f JOIN files_enriched e ON e.object_id = f.object_id
    WHERE f.finding_id = %s
"""

# The latest automated triage of each of the file's findings, newest first by time then id (deterministic). Only the
# built-in triage agent's decisions count: no MCP action, or an action an agent run made (plan §9; an action without an
# agent is an outside client's, a model behind someone's token, and must not spread to the file's other findings)
_CONSENSUS: LiteralString = """
    SELECT DISTINCT ON (h.finding_id) h.value
    FROM findings f JOIN findings_triage_history h ON h.finding_id = f.finding_id
    WHERE f.object_id = %s AND h.automated
      AND (h.action_id IS NULL
           OR EXISTS (SELECT 1 FROM mcp_actions a WHERE a.id = h.action_id AND a.agent_name IS NOT NULL))
    ORDER BY h.finding_id, h.timestamp DESC, h.id DESC
"""

_INSERT_TRIAGE: LiteralString = """
    INSERT INTO findings_triage_history
        (finding_id, username, value, explanation, confidence, true_positive_context, automated)
    VALUES (%s, %s, %s, %s, %s, %s, TRUE)
    RETURNING id
"""


def summary_of(data: Any) -> str | None:
    """The summary triage sends the model: findings.data's first object's metadata.summary (nothing else, as before)."""
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        return None
    metadata = data[0].get("metadata")
    summary = metadata.get("summary") if isinstance(metadata, dict) else None
    return summary if isinstance(summary, str) and summary else None


async def check_triage_consensus(conn: psycopg.AsyncConnection, object_id: UUID, threshold: int) -> dict | None:
    """Whether THRESHOLD or more of the file's findings were last triaged the same way (true_positive checked first,
    then false_positive) by the triage agent: {"has_consensus": True, "decision": ..., "count": ...}, else None."""
    cur = await conn.execute(_CONSENSUS, (object_id,))
    counts = {TriageCategory.TRUE_POSITIVE.value: 0, TriageCategory.FALSE_POSITIVE.value: 0}
    for (value,) in await cur.fetchall():
        if value in counts:
            counts[value] += 1
    for decision, count in counts.items():
        if count >= threshold:
            return {"has_consensus": True, "decision": decision, "count": count}
    return None


def triage_username(run: "ClaimedRun") -> str:
    """Who the run's triage row is recorded under: the agent's service account for a triggered run (as today,
    `triage-agent`), else the person who started it."""
    if run.started_by == TRIGGER_USER:
        return run.definition.service_account or TRIAGE_AGENT_USERNAME
    return run.started_by


async def write_triage(
    ctx: HookContext,
    run: "ClaimedRun",
    value: str,
    explanation: str | None,
    confidence: float | None,
    true_positive_context: str | None = None,
) -> int:
    """One automated findings_triage_history row for the run's finding (the columns alerting reads). Returns its id."""
    finding_id = run.finding_id
    if finding_id is None:
        raise InputError("The run has no finding (finding_id)")
    params = (
        finding_id,
        triage_username(run),
        value,
        fit_triage_text(explanation, "explanation", finding_id),
        confidence,
        fit_triage_text(true_positive_context, "true_positive_context", finding_id),
    )
    async with ctx.connect() as conn:
        cur = await conn.execute(_INSERT_TRIAGE, params)
        row = await cur.fetchone()
    assert row is not None
    logger.debug("Wrote a triage row", finding_id=finding_id, value=value, run_id=run.id)
    return row[0]


def _triage_record(run: "ClaimedRun", triage_id: int, value: str, why: str) -> dict[str, Any]:
    return {"handler": "triage", "finding_id": run.finding_id, "triage_id": triage_id, "value": value, "reason": why}


async def finding_triage(run: "ClaimedRun", ctx: HookContext) -> dict[str, str]:
    """The finding-validator's input: the finding's file path and summary. A finding without a summary gets a
    `not_triaged` row, and one whose file's other findings agree (TRIAGE_CONSENSUS_THRESHOLD of them) gets their
    decision; both end the run `skipped` without a model call."""
    if run.finding_id is None:
        raise InputError("The run has no finding (finding_id)")
    async with ctx.connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(_FINDING, (run.finding_id,))
        row = await cur.fetchone()
    if row is None:
        raise InputError("The finding no longer exists")

    summary = summary_of(row["data"])
    if summary is None:
        triage_id = await write_triage(ctx, run, TriageCategory.NOT_TRIAGED.value, "No summary available", 0.0)
        raise NothingToDo("No summary available", _triage_record(run, triage_id, "not_triaged", "no summary"))

    threshold = load_settings(TaskSettings).triage_consensus_threshold
    async with ctx.connect() as conn:
        consensus = await check_triage_consensus(conn, row["object_id"], threshold)
    if consensus is not None:
        decision, count = consensus["decision"], consensus["count"]
        explanation = f"Determined by existing {decision.replace('_', ' ')} consensus for this file ({count} findings)"
        triage_id = await write_triage(ctx, run, decision, explanation, 1.0)
        logger.info("Used the file's triage consensus", finding_id=run.finding_id, decision=decision, count=count)
        raise NothingToDo(
            f"Triaged by the consensus of {count} of the file's findings ({decision})",
            _triage_record(run, triage_id, decision, "consensus"),
        )

    return {
        "finding_id": str(run.finding_id),
        "finding_name": row["finding_name"],
        "category": row["category"],
        "severity": str(row["severity"]),
        "object_id": str(row["object_id"]),
        "file_path": row["path"],
        "project": row["project"],
        "summary": summary,
    }


async def triage(run: "ClaimedRun", output: Any, ctx: HookContext) -> dict[str, Any]:
    """The model's decision as the finding's triage row: its explanation and confidence, and for a true positive its
    context (empty for other decisions, as before)."""
    result = ValidateResponse.model_validate(output)
    # As before: "" for other decisions. (A true positive without context used to fail the old workflow and leave the
    # finding untriaged; it is now recorded without context.)
    context = result.true_positive_context if result.decision == TriageCategory.TRUE_POSITIVE else ""
    triage_id = await write_triage(ctx, run, result.decision, result.explanation, result.confidence, context)
    return _triage_record(run, triage_id, result.decision, "model")


async def triage_failed(run: "ClaimedRun", outcome: "RunOutcome", ctx: HookContext) -> None:
    """A triage run that failed for good: a `not_triaged` row with the error, as the old workflow wrote when
    validation failed."""
    error = outcome.error or outcome.error_kind or outcome.status
    await write_triage(ctx, run, TriageCategory.NOT_TRIAGED.value, f"Validation error: {error}", 0.0)


# A cancelled triage run's message to alerting: tried this many times, this long apart (doubling), before it is logged
# as lost
RELEASE_ATTEMPTS = 3
RELEASE_RETRY_SECONDS = 1.0

# Another triage run of the finding that may still write its row (alerting then alerts on that row)
_OTHER_ACTIVE_TRIAGE: LiteralString = """
    SELECT 1 FROM agent_runs
    WHERE finding_id = %s AND id <> %s AND status IN ('queued', 'running')
      AND definition_snapshot->>'output_handler' = 'triage'
    LIMIT 1
"""


async def publish_triage_cancelled(finding_id: int, project_id: UUID) -> None:
    """Tell alerting (topic finding_triage_cancelled) that no triage row will come for FINDING_ID from this run."""
    async with DaprClient() as client:
        await client.publish_event(
            pubsub_name=ALERTING_PUBSUB,
            topic_name=ALERTING_TRIAGE_CANCELLED_TOPIC,
            data=FindingTriageCancelled(finding_id=finding_id, project_id=project_id).model_dump_json(),
            data_content_type="application/json",
        )


async def triage_cancelled(run: CancelledRun, connect: "Connect") -> None:
    """A triage run a person cancelled writes no triage row, so alerting, which holds a finding's alert until its triage
    row, is told to send it now as an untriaged finding. Not while another triage run of the finding is queued or
    running: that run's row (or its own cancel) releases the alert."""
    if run.finding_id is None:
        return
    async with connect() as conn:
        cur = await conn.execute(_OTHER_ACTIVE_TRIAGE, (run.finding_id, run.id))
        if await cur.fetchone() is not None:
            logger.info("Triage run cancelled; another triage run of the finding is pending", run_id=run.id)
            return
    delay = RELEASE_RETRY_SECONDS
    for attempt in range(1, RELEASE_ATTEMPTS + 1):
        try:
            await publish_triage_cancelled(run.finding_id, run.project_id)
        except Exception:
            if attempt == RELEASE_ATTEMPTS:
                logger.exception(
                    "Could not tell alerting that a triage run was cancelled: the finding's alert stays held",
                    run_id=run.id,
                    finding_id=run.finding_id,
                )
                return
            await asyncio.sleep(delay)
            delay *= 2
        else:
            logger.info(
                "Triage run cancelled: alerting sends the finding's alert", run_id=run.id, finding_id=run.finding_id
            )
            return


# --- translator ---

DEFAULT_TARGET_LANGUAGE = "English"


async def translation_text(run: "ClaimedRun", ctx: HookContext) -> dict[str, str]:
    """The file's text (hooks.file_text), and English as the target language when the run's input names none (as
    before; the route always names one)."""
    values = await hooks.file_text(run, ctx)
    if not run.input.get("target_language"):
        values["target_language"] = DEFAULT_TARGET_LANGUAGE
    return values


async def translation(run: "ClaimedRun", output: Any, ctx: HookContext) -> dict[str, Any]:
    """The translation as a `text_translation` transform of the run's file, titled and named for its target language
    (as before). It replaces this agent's earlier translation of the file into the same language."""
    if run.object_id is None:
        raise InputError("The translation needs the run's file (object_id)")
    text = TranslationResponse.model_validate(output).translated_text
    language = str(run.input.get("target_language") or DEFAULT_TARGET_LANGUAGE)
    metadata = {
        "file_name": f"translation_{language.lower().replace(' ', '_')}.md",
        "display_type_in_dashboard": "markdown",
        "display_title": f"Translation ({language})",
        "default_display": True,
    }
    module_name = task_io.transform_module_name(run.agent_name, "text_translation", hooks._slug(language))
    transform_id = await task_io.store_markdown_transform(
        ctx.storage, ctx.conninfo, run.object_id, "text_translation", text, metadata, module_name=module_name
    )
    return {
        "handler": "translation",
        "transform_type": "text_translation",
        "transform_id": str(transform_id),
        "object_id": str(run.object_id),
        "target_language": language,
    }


# --- credential-analyzer ---

CREDENTIALS_FINDING_NAME = "llm_extracted_credentials"
CREDENTIALS_ORIGIN_NAME = "credential_analyzer"  # Phase 3 changes it to agent:credential-analyzer
CREDENTIALS_SEVERITY = 8

# alerted_at is set on insert, as MCP create_finding does: the finding's alert comes from its LLM triage, and a NULL
# would let file_enrichment's claim (activities/publish_findings.py) alert it again when the file is re-enriched
_INSERT_FINDING: LiteralString = """
    INSERT INTO findings (category, finding_name, origin_type, origin_name, object_id, severity, raw_data, data,
                          alerted_at)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, now())
    ON CONFLICT DO NOTHING
"""


def credentials_to_markdown(credentials: list[CredentialWithContext]) -> str:
    """The credentials as the markdown report the transform (and the finding's summary) shows."""
    if not credentials:
        return "## LLM Credential Analysis\n\nNo credentials found in this document."

    markdown = "## LLM Credential Analysis\n\n"
    markdown += "### Detected Credentials\n\n"

    for i, cred in enumerate(credentials, 1):
        markdown += f"#### Credential {i}\n\n"
        markdown += f"**Credential:** `{cred.credential}`\n\n"
        markdown += f"**Context:**\n```\n{cred.context}\n```\n\n"

    return markdown


def _store_credentials(
    conninfo: str, object_id: UUID, module_name: str, transform: Transform, finding: tuple | None
) -> list[UUID]:
    """The transform (in place of this agent's earlier one) and the finding, in one transaction."""
    with pg_connect(conninfo) as conn, conn.transaction():
        replaced = replace_module_transforms_psycopg(conn, object_id, module_name, [transform])
        if finding is not None:
            conn.execute(_INSERT_FINDING, finding)
    return replaced


async def credential_analysis(run: "ClaimedRun", output: Any, ctx: HookContext) -> dict[str, Any]:
    """The credentials as an `llm_extracted_credentials` transform of the run's file and, when there are any, a
    `credential` finding of severity 8 (origin `credential_analyzer`), as before."""
    object_id = run.object_id
    if object_id is None:
        raise InputError("The credential analysis needs the run's file (object_id)")
    credentials = CredentialAnalysisResponse.model_validate(output).credentials
    report = credentials_to_markdown(credentials)
    transform_object_id = await ctx.storage.upload(report.encode("utf-8"), project_id=run.project_id)
    transform = Transform(
        type="llm_extracted_credentials",
        object_id=transform_object_id,
        metadata={
            "file_name": "extracted_credentials.md",
            "display_type_in_dashboard": "markdown",
            "display_title": "LLM-Extracted Credentials",
            "default_display": True,
        },
    )
    finding = None
    if credentials:
        summary = FileObject(type="finding_summary", metadata={"summary": report})
        finding = (
            FindingCategory.CREDENTIAL.value,
            CREDENTIALS_FINDING_NAME,
            FindingOrigin.AI_AGENT.value,
            CREDENTIALS_ORIGIN_NAME,
            object_id,
            CREDENTIALS_SEVERITY,
            jsonb_dumps(
                {"credentials": [cred.model_dump() for cred in credentials]},
                column="findings.raw_data",
                object_id=object_id,
                finding_name=CREDENTIALS_FINDING_NAME,
            ),
            jsonb_dumps(
                [summary.model_dump(mode="json")],
                column="findings.data",
                object_id=object_id,
                finding_name=CREDENTIALS_FINDING_NAME,
            ),
        )
    module_name = task_io.transform_module_name(run.agent_name, "llm_extracted_credentials")
    replaced = await asyncio.to_thread(_store_credentials, ctx.conninfo, object_id, module_name, transform, finding)
    if replaced:
        await delete_unused_transform_files_psycopg(
            lambda: pg_connect(ctx.conninfo), ctx.storage, replaced, run.project_id
        )
    return {
        "handler": "credential_analysis",
        "transform_type": "llm_extracted_credentials",
        "transform_id": str(transform_object_id),
        "object_id": str(object_id),
        "credentials_found": len(credentials),
    }


# --- report-synthesizer ---

DEFAULT_REPORT_MAX_TOKENS = 150_000


def source_report_prompt(source_name: str, report_data: dict) -> str:
    """The prompt for a source's report (as before)."""
    prompt = f"""# Risk Assessment Request for Source: {source_name}

Please analyze the following data and provide a comprehensive risk assessment.

## Summary Statistics
{json.dumps(report_data.get("summary", {}), indent=2)}

## Risk Indicators
{json.dumps(report_data.get("risk_indicators", {}), indent=2)}

## Findings Analysis
{json.dumps(report_data.get("findings_detail", {}), indent=2)}

## Top Verified Findings
"""
    top_findings = report_data.get("top_findings", [])
    if top_findings:
        for i, finding in enumerate(top_findings[:10], 1):
            prompt += (
                f"\n{i}. **{finding.get('finding_name', 'Unknown')}** (Severity: {finding.get('severity', 'N/A')})\n"
            )
            prompt += f"   - Category: {finding.get('category', 'N/A')}\n"
            prompt += f"   - Triage: {finding.get('triage_state', 'untriaged')}\n"
            prompt += f"   - File: {finding.get('file_path', 'N/A')}\n"
    else:
        prompt += "\nNo findings available.\n"

    prompt += (
        "\n\nBased on this data, provide your risk assessment focusing on what an attacker could access and the "
        "potential impact."
    )
    return prompt


def system_report_prompt(report_data: dict) -> str:
    """The prompt for the system-wide report (as before)."""
    prompt = """# System-Wide Risk Assessment Request

Please analyze the following system-wide data and provide a comprehensive risk assessment.

## Overall Summary
"""
    prompt += json.dumps(report_data.get("summary", {}), indent=2)

    prompt += "\n\n## Findings Breakdown\n"
    prompt += f"By Category: {json.dumps(report_data.get('findings_by_category', {}), indent=2)}\n"
    prompt += f"By Severity: {json.dumps(report_data.get('findings_by_severity', {}), indent=2)}\n"

    prompt += "\n\n## Source Summary\n"
    sources = report_data.get("sources", [])
    if sources:
        prompt += f"Total Sources: {len(sources)}\n\n"
        for source in sources[:20]:
            prompt += (
                f"- **{source.get('source', 'Unknown')}**: {source.get('file_count', 0)} files, "
                f"{source.get('finding_count', 0)} findings ({source.get('verified_findings', 0)} verified)\n"
            )
    else:
        prompt += "No sources available.\n"

    prompt += (
        "\n\nBased on this system-wide data, provide your risk assessment focusing on overall exposure and impact."
    )
    return prompt


async def report_data(run: "ClaimedRun", _ctx: HookContext) -> dict[str, str]:
    """The report's figures (gathered by web-api as the caller, and sent in the run's input) as the prompt, cut to
    about `max_tokens` (four characters a token), as before."""
    data = run.input.get("report_data")
    if not isinstance(data, dict) or not data:
        raise InputError("report_data is required")
    report_type = run.input.get("report_type", "source")
    if report_type == "source":
        prompt = source_report_prompt(str(run.input.get("source_name") or "Unknown"), data)
    else:
        prompt = system_report_prompt(data)
    max_tokens = run.input.get("max_tokens") or DEFAULT_REPORT_MAX_TOKENS
    if isinstance(max_tokens, int) and not isinstance(max_tokens, bool) and len(prompt) // 4 > max_tokens > 0:
        logger.warning("Report data exceeds token limit, truncating", estimated=len(prompt) // 4, max_tokens=max_tokens)
        prompt = prompt[: max_tokens * 4]
    return {"report_data": prompt}


def register() -> None:
    """Register the built-in hooks and output types (idempotent)."""
    for name, cls in OUTPUT_TYPES.items():
        hooks.register_output_type(name, cls)
    hooks.register_input_builder("finding_triage", finding_triage)
    hooks.register_input_builder("report_data", report_data)
    hooks.register_input_builder("translation_text", translation_text)
    hooks.register_output_handler("triage", triage, [Permission.FINDINGS_TRIAGE])
    hooks.register_failure_handler("triage", triage_failed)
    hooks.register_cancel_handler("triage", triage_cancelled)
    hooks.register_output_handler("translation", translation, [Permission.FILES_ADD_TRANSFORM])
    hooks.register_output_handler(
        "credential_analysis", credential_analysis, [Permission.FILES_ADD_TRANSFORM, Permission.FINDINGS_CREATE]
    )


register()
