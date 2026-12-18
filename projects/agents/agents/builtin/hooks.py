"""The hooks only the built-in agents use (plan §13), registered by name when this module is imported, and the Pydantic
classes their outputs are (through `x-nemesis-output-type` in their seeds' output_schema).

Each keeps what the agent it replaces wrote, now through web-api's MCP write tools as the run's principal (plan D11;
ctx.tools, the tools common.agent_policy.HANDLER_TOOLS names for the handler, under the definition's write_policy):

- `finding-validator`: builder `finding_triage` (the finding's summary, or the consensus of the file's other findings
  with no model call), handler `triage` (`triage_finding`: one findings_triage_history entry, `automated`, under the
  run's principal, `triage-agent` for a triggered run, with the action's id), the failure handler that writes a
  `not_triaged` row when the run fails for good, and the cancel handler that hands the finding back to alerting when a
  person cancels the run, so alerting is never left waiting.
- `translator`: builder `translation_text` (the file's text, English unless the run names a language) and handler
  `translation` (`add_transform`: a `text_translation` transform per target language).
- `credential-analyzer`: handler `credential_analysis` (`add_transform`: an `llm_extracted_credentials` transform, then
  `create_finding`: a finding when credentials were found).
- `report-synthesizer`: builder `report_data` (the report's figures as today's prompt); its output stays on the run.
- `text-summarizer` uses the generic `transform` handler and `file_text` builder.

Two writes are not MCP calls. The failure handler's `not_triaged` row is written by the schema's
agents.record_triage_failure() (the agents service's role, nemesis_agents, may write no triage row itself): it runs
once the run has ended, when web-api no longer accepts the run's token (only a `running` run's), and often because the
run could not call tools (its agent paused, the assistants switched off); alerting waits for that row whatever
happened. The function writes it only for a failed (or budget-refused) triage run with a finding, once, and not when
one of the run's MCP actions already triaged the finding. The cancel handler sends a pub/sub message to alerting, which
is not a data write.

Which run outcomes write a triage row (`not_triaged` for the ones that would otherwise leave the finding untriaged):

| outcome                                                    | row                                                  |
|------------------------------------------------------------|------------------------------------------------------|
| the model triaged it (succeeded)                           | its decision (triage_finding)                        |
| the finding has no summary (skipped)                       | `not_triaged`, "No summary available"                |
|                                                            | (triage_finding)                                     |
| the file's other findings agree (skipped, no model call)   | the consensus decision, confidence 1.0               |
|                                                            | (triage_finding)                                     |
| failed for good (model, limit, tool, internal, a transient | `not_triaged`, "Validation error: <the error>"       |
| error on its last attempt, budget refused, worker lost)    | (agents.record_triage_failure), unless the run's MCP |
|                                                            | actions already triaged the finding                  |
| a transient error with an attempt left                     | none: the run is retried                             |
| refused by the access check (the account lost the project) | none: it may not touch the finding                   |
| cancelled (queued or running, by itself or with its batch) | none: alerting is told to send the finding's alert   |
|                                                            | as an untriaged finding (FindingTriageCancelled),    |
|                                                            | unless another triage run of it is still queued or   |
|                                                            | running                                              |

A triage_finding write the definition's policy sends for approval writes its row only once a person approves it (the
run still succeeds: `pending_approval` is a success).
"""

import asyncio
import json
from typing import TYPE_CHECKING, Any, LiteralString
from uuid import UUID

import psycopg
import structlog
from agents import hooks
from agents.hooks import CancelledRun, HookContext, InputError, NothingToDo, ToolResult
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
from common.models import FindingCategory, FindingTriageCancelled
from common.queues import ALERTING_PUBSUB, ALERTING_TRIAGE_CANCELLED_TOPIC
from common.settings import load_settings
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

# The failure handler's row only (triage_failed): every other triage row is written with triage_finding. The schema's
# function checks the run (failed, a triage run, its finding, no row from it yet) and writes the row as
# triage_username() names it
_RECORD_TRIAGE_FAILURE: LiteralString = "SELECT agents.record_triage_failure(%s, %s)"

# triage_finding needs an explanation; a model that gave none (blank) is recorded with this
NO_EXPLANATION = "(no explanation given)"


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
    `triage-agent`), else the person who started it. agents.record_triage_failure applies the same rule in SQL
    (tests/test_agents_role_postgres.py keeps the two the same)."""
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
) -> ToolResult:
    """The run's finding triaged as VALUE through triage_finding, as the run's principal: one automated
    findings_triage_history entry under their username, with the action's id (or a queued action, when the
    definition's policy sends it for approval). The texts are cut to the columns' size first, as before."""
    finding_id = run.finding_id
    if finding_id is None:
        raise InputError("The run has no finding (finding_id)")
    arguments: dict[str, Any] = {
        "finding_ids": [finding_id],
        "value": value,
        "explanation": fit_triage_text(explanation, "explanation", finding_id)
        if explanation and explanation.strip()
        else NO_EXPLANATION,
        "confidence": confidence,
    }
    context = fit_triage_text(true_positive_context, "true_positive_context", finding_id)
    if context and context.strip():
        arguments["true_positive_context"] = context
    result = await ctx.write_tools().call("triage_finding", arguments)
    logger.debug("Triaged a finding", finding_id=finding_id, value=value, run_id=run.id, status=result.status)
    return result


async def write_failed_triage(ctx: HookContext, run: "ClaimedRun", explanation: str) -> int | None:
    """The failure handler's `not_triaged` row, by agents.record_triage_failure (the module docstring says why), under
    triage_username(run). Returns its id, or None when the function wrote none (the run is not a failed triage run, or
    it already has its row)."""
    finding_id = run.finding_id
    if finding_id is None:
        raise InputError("The run has no finding (finding_id)")
    async with ctx.connect() as conn:
        cur = await conn.execute(
            _RECORD_TRIAGE_FAILURE, (run.id, fit_triage_text(explanation, "explanation", finding_id))
        )
        row = await cur.fetchone()
    entry = row[0] if row is not None else None
    if entry is None:
        logger.info("No not_triaged row for the failed run: it has one, or isn't a failed triage run", run_id=run.id)
    else:
        logger.debug("Wrote a not_triaged row for a failed run", finding_id=finding_id, run_id=run.id)
    return entry


def _triage_record(run: "ClaimedRun", result: ToolResult, value: str, why: str) -> dict[str, Any]:
    return {
        "handler": "triage",
        "finding_id": run.finding_id,
        "value": value,
        "reason": why,
        "status": result.status,
        "action_id": result.action_id,
    }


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
        result = await write_triage(ctx, run, TriageCategory.NOT_TRIAGED.value, "No summary available", 0.0)
        raise NothingToDo("No summary available", _triage_record(run, result, "not_triaged", "no summary"))

    threshold = load_settings(TaskSettings).triage_consensus_threshold
    async with ctx.connect() as conn:
        consensus = await check_triage_consensus(conn, row["object_id"], threshold)
    if consensus is not None:
        decision, count = consensus["decision"], consensus["count"]
        explanation = f"Determined by existing {decision.replace('_', ' ')} consensus for this file ({count} findings)"
        result = await write_triage(ctx, run, decision, explanation, 1.0)
        logger.info("Used the file's triage consensus", finding_id=run.finding_id, decision=decision, count=count)
        raise NothingToDo(
            f"Triaged by the consensus of {count} of the file's findings ({decision})",
            _triage_record(run, result, decision, "consensus"),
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
    """The model's decision as the finding's triage row (triage_finding): its explanation and confidence, and for a
    true positive its context (none for other decisions: triage_finding takes it with true_positive only)."""
    result = ValidateResponse.model_validate(output)
    # A true positive without context used to fail the old workflow and leave the finding untriaged; it is recorded
    # without context. Other decisions had "" as their context; triage_finding stores none (NULL)
    context = result.true_positive_context if result.decision == TriageCategory.TRUE_POSITIVE else None
    written = await write_triage(ctx, run, result.decision, result.explanation, result.confidence, context)
    return _triage_record(run, written, result.decision, "model")


async def triage_failed(run: "ClaimedRun", outcome: "RunOutcome", ctx: HookContext) -> None:
    """A triage run that failed for good: a `not_triaged` row with the error, as the old workflow wrote when
    validation failed. Written by agents.record_triage_failure, not through triage_finding (the module docstring says
    why)."""
    error = outcome.error or outcome.error_kind or outcome.status
    await write_failed_triage(ctx, run, f"Validation error: {error}")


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
    """The translation as a `text_translation` transform of the run's file (add_transform), titled and named for its
    target language (as before), with the language as its variant: it replaces this agent's earlier translation of
    the file into the same language, and no other."""
    if run.object_id is None:
        raise InputError("The translation needs the run's file (object_id)")
    text = TranslationResponse.model_validate(output).translated_text
    language = str(run.input.get("target_language") or DEFAULT_TARGET_LANGUAGE)
    slug = hooks.variant_slug(language)
    arguments = {
        "object_id": str(run.object_id),
        "type": "text_translation",
        "title": hooks.transform_title(f"Translation ({language})"),
        "file_name": hooks.transform_file_name(
            f"translation_{language.lower().replace(' ', '_')}.md", f"translation_{slug}.md"
        ),
        "variant": slug,
    }
    result = await hooks.attach_text(ctx, arguments, text)
    return {
        **hooks.transform_record("translation", "text_translation", run.object_id, result),
        "target_language": language,
    }


# --- credential-analyzer ---

CREDENTIALS_FINDING_NAME = "llm_extracted_credentials"
CREDENTIALS_SEVERITY = 8
# What follows a finding summary cut to create_finding's limit (MCP_INLINE_TEXT_CHARS); the transform has all of it
SUMMARY_CUT_NOTE = "\n\n*(Cut to fit: the file's LLM-Extracted Credentials tab has the full list.)*"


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


def finding_summary(report: str, limit: int) -> str:
    """REPORT as create_finding's summary: whole when it fits LIMIT characters, else cut with SUMMARY_CUT_NOTE."""
    if len(report) <= limit:
        return report
    return report[: max(0, limit - len(SUMMARY_CUT_NOTE))] + SUMMARY_CUT_NOTE


def finding_details(credentials: list[CredentialWithContext], limit: int) -> dict[str, Any]:
    """The credentials as create_finding's details ({"credentials": [...]}, the finding's raw_data, as before). When
    their JSON passes LIMIT characters, as many as fit, and `"truncated": <how many there were>`."""
    items = [cred.model_dump() for cred in credentials]
    details: dict[str, Any] = {"credentials": items}
    if len(json.dumps(details, ensure_ascii=False)) <= limit:
        return details
    kept: list[dict[str, Any]] = []
    for item in items:
        trial = {"credentials": [*kept, item], "truncated": len(items)}
        if len(json.dumps(trial, ensure_ascii=False)) > limit:
            break
        kept.append(item)
    return {"credentials": kept, "truncated": len(items)}


async def credential_analysis(run: "ClaimedRun", output: Any, ctx: HookContext) -> dict[str, Any]:
    """The credentials as an `llm_extracted_credentials` transform of the run's file (add_transform) and, when there
    are any, a `credential` finding of severity 8 (create_finding: origin `agent:credential-analyzer`), as before."""
    object_id = run.object_id
    if object_id is None:
        raise InputError("The credential analysis needs the run's file (object_id)")
    credentials = CredentialAnalysisResponse.model_validate(output).credentials
    report = credentials_to_markdown(credentials)
    transform = await hooks.attach_text(
        ctx,
        {
            "object_id": str(object_id),
            "type": "llm_extracted_credentials",
            "title": "LLM-Extracted Credentials",
            "file_name": "extracted_credentials.md",
        },
        report,
    )
    record = {
        **hooks.transform_record("credential_analysis", "llm_extracted_credentials", object_id, transform),
        "credentials_found": len(credentials),
    }
    if credentials:
        limit = ctx.settings.mcp_inline_text_chars
        finding = await ctx.write_tools().call(
            "create_finding",
            {
                "object_id": str(object_id),
                "finding_name": CREDENTIALS_FINDING_NAME,
                "category": FindingCategory.CREDENTIAL.value,
                "severity": CREDENTIALS_SEVERITY,
                "summary": finding_summary(report, limit),
                "details": finding_details(credentials, limit),
            },
        )
        record["finding"] = {"status": finding.status, "action_id": finding.action_id}
        if finding.data.get("finding_id") is not None:
            record["finding"]["finding_id"] = finding.data["finding_id"]
    return record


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
