"""The hooks an agent definition names: input builders (run -> prompt values) and output handlers (run output ->
writes), registered by name. Definitions carry only the name, never code (plan §4.1).

The generic hooks are the ones a UI-defined agent may pick. Built-in agents may register their own (step 4,
`builtin/hooks.py`), which only built-in definitions may name.

**An input builder** is `async (run, ctx) -> dict[str, str]`: the placeholder values of the run's `prompt_template`.
It reads the run's own `object_id` or `finding_id` (never an id from the run's input) and runs only after the
runner's access check (run_access.py). The runner puts what it returns in a delimited untrusted-data field (D12),
except the values in TRUSTED_VALUES. It raises NothingToDo when there is nothing to send a model (the run ends
`skipped`, with no model call) and InputError when the run can't be built (`internal`).

**An output handler** is `async (run, output, ctx) -> dict | None`: it writes what the run's output means through
web-api's MCP write tools, as the run's principal (plan D11): `ctx.tools` (HandlerTools, a client on a token minted for
the attempt) calls the tools common.agent_policy.HANDLER_TOOLS names for it, which web-api allows for the run's token
under the definition's write_policy and which the model is never offered. Each call is recorded in the run's
`tool_calls` (marked `"by": "handler"`), and what the handler returns is recorded after them as one more entry. A write
answered `pending_approval` is a success. It runs inside the runner after the model calls, so a failure ends the run as
`tool` without a retry (a full approval queue as `limit`), and the model calls are not made again. Each handler is
registered with the permissions its writes need (`HANDLER_PERMISSIONS`): a run acts as the person who started it, so
starting one (or re-running it) is refused up front when that person lacks one of them (plan §9), instead of the run
spending tokens and failing at its handler.

**A failure handler** is `async (run, outcome, ctx) -> None`, registered under an output handler's name: it runs once
a run of an agent with that output handler has ended for good as `failed` or `budget_exceeded` (not when it is retried,
cancelled or refused by the access check), for writes that must happen whatever the outcome (triage's `not_triaged`
row, which alerting waits for).

**A cancel handler** is `async (run, connect) -> None` (run: a CancelledRun), registered under an output handler's
name: it runs after a person cancels a run of an agent with that output handler, by itself or with its batch, whether
the run was queued or running (`on_cancelled`), for what a cancelled run owes another service (triage hands the
finding's alert back to alerting). A run that had already ended is not cancelled and gets none.

`none` does nothing; `file_text`, `finding_summary` and `transform` are here; the `findings` handler is a placeholder
(a definition naming it fails before any model call).
"""

import json
import re
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol
from uuid import UUID

import structlog
from agents import task_io
from agents.settings import RuntimeSettings
from common.agent_policy import TEST_TRIGGER
from common.auth.permissions import Permission
from psycopg.rows import dict_row

if TYPE_CHECKING:
    from contextlib import AbstractAsyncContextManager

    from agents.worker import ClaimedRun
    from psycopg import AsyncConnection

logger = structlog.get_logger(module=__name__)

Hook = Callable[..., Awaitable[Any]]
InputBuilder = Callable[["ClaimedRun", "HookContext"], Awaitable[dict[str, str] | None]]
OutputHandler = Callable[["ClaimedRun", Any, "HookContext"], Awaitable[dict[str, Any] | None]]

GENERIC_INPUT_BUILDERS: frozenset[str] = frozenset({"none", "file_text", "finding_summary"})
GENERIC_OUTPUT_HANDLERS: frozenset[str] = frozenset({"none", "transform", "findings"})

# Builder values that are not text from files (a count, a number, a database enumeration): the runner doesn't wrap them
TRUSTED_VALUES: frozenset[str] = frozenset({"object_id", "finding_id", "severity", "category", "project"})

# A finding's match when it has no summary: at most this much of its raw data
RAW_DATA_CHARS = 20_000

INPUT_BUILDERS: dict[str, Hook] = {}
OUTPUT_HANDLERS: dict[str, Hook] = {}
FAILURE_HANDLERS: dict[str, Hook] = {}  # by output handler name
CANCEL_HANDLERS: dict[str, Hook] = {}  # by output handler name
# The permissions each output handler's writes need, by its name (empty: it writes nothing)
HANDLER_PERMISSIONS: dict[str, frozenset[Permission]] = {}
# A built-in agent may name a Pydantic class instead of a JSON Schema for its output: the schema's
# `x-nemesis-output-type` key holds the name registered here
OUTPUT_TYPES: dict[str, type] = {}
OUTPUT_TYPE_KEY = "x-nemesis-output-type"


class NothingToDo(Exception):  # noqa: N818  (not an error: the run ends `skipped`)
    """The run has nothing to send a model (no text in the file, no summary in the finding). RECORD, when given, is
    what the builder wrote instead (recorded on the run as one entry of `tool_calls`)."""

    def __init__(self, message: str, record: dict[str, Any] | None = None):
        super().__init__(message)
        self.record = record


class InputError(Exception):
    """The run can't be built (an id it needs is missing, or the object is gone): `internal`."""


@dataclass(frozen=True)
class ToolResult:
    """What a write tool answered a handler's call: STATUS `executed`, `pending_approval` (a success: it waits for a
    person) or `awaiting_upload`, ACTION_ID the action it was recorded as, and DATA the answer's JSON object (an
    executed write's result, such as its transform_id or finding_id; or the pending or upload answer itself)."""

    status: str | None
    action_id: int | None
    data: dict[str, Any] = field(default_factory=dict)


class HandlerTools(Protocol):
    """The MCP write tools an attempt's handler (and the triage builder) writes with: toolsets.HandlerTools."""

    async def call(self, tool: str, arguments: dict[str, Any]) -> ToolResult: ...

    async def upload(self, answer: ToolResult, data: bytes) -> ToolResult: ...


class NoHandlerTools(Exception):  # noqa: N818  (the runner ends the run as `tool`)
    """A hook that writes was given no tools (its output handler names none in common.agent_policy.HANDLER_TOOLS)."""


@dataclass
class HookContext:
    """What hooks reach: the database (nemesis_agents' connections, which see every project's rows of what they read,
    so the runner has already checked the run's principal may see what the run is about; they write only the agents'
    tables: agents/database.py), the storage client and the settings, and
    for one attempt TOOLS, the MCP write tools its output handler writes with (None outside an attempt, and for a
    handler that writes nothing)."""

    connect: Callable[[], "AbstractAsyncContextManager[AsyncConnection]"]
    conninfo: str
    storage: Any  # common.storage.StorageS3
    settings: RuntimeSettings
    tools: HandlerTools | None = None

    def write_tools(self) -> HandlerTools:
        """TOOLS, or NoHandlerTools."""
        if self.tools is None:
            raise NoHandlerTools("This hook writes through MCP tools, and the attempt has none")
        return self.tools


async def _nothing(*_args: Any, **_kwargs: Any) -> None:
    return None


def _placeholder(kind: str, name: str) -> Hook:
    async def hook(*_args: Any, **_kwargs: Any) -> Any:
        raise NotImplementedError(f"The {kind} {name!r} is not implemented yet")

    hook.__name__ = f"{kind}_{name}"
    hook.placeholder = True  # ty: ignore[missing-attribute]  (the runner refuses it before any model call)
    return hook


def is_placeholder(hook: Hook) -> bool:
    return bool(getattr(hook, "placeholder", False))


def register_input_builder(name: str, hook: Hook) -> None:
    INPUT_BUILDERS[name] = hook


def register_output_handler(name: str, hook: Hook, permissions: Iterable[Permission] = ()) -> None:
    """Register HOOK as the output handler NAME, whose writes need PERMISSIONS (checked when a run is started)."""
    OUTPUT_HANDLERS[name] = hook
    HANDLER_PERMISSIONS[name] = frozenset(permissions)


def handler_permissions(name: str) -> frozenset[Permission]:
    """The permissions the output handler NAME's writes need (none for an unknown name: validation refuses it)."""
    return HANDLER_PERMISSIONS.get(name, frozenset())


def register_failure_handler(output_handler: str, hook: Hook) -> None:
    FAILURE_HANDLERS[output_handler] = hook


def register_cancel_handler(output_handler: str, hook: Hook) -> None:
    CANCEL_HANDLERS[output_handler] = hook


def register_output_type(name: str, cls: type) -> None:
    OUTPUT_TYPES[name] = cls


@dataclass(frozen=True)
class CancelledRun:
    """A run a person cancelled: what its cancel handler needs (its definition snapshot's output handler)."""

    id: UUID
    agent_name: str
    output_handler: str
    project_id: UUID
    finding_id: int | None = None
    object_id: UUID | None = None
    trigger_type: str | None = None  # `test`: an editor's draft, whose cancel hands nothing back

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "CancelledRun":
        """From an agent_runs row with id, agent_name, definition_snapshot, project_id, finding_id and object_id."""
        snapshot = row.get("definition_snapshot")
        handler = snapshot.get("output_handler") if isinstance(snapshot, dict) else None
        return cls(
            id=row["id"],
            agent_name=row["agent_name"],
            output_handler=handler if isinstance(handler, str) else "none",
            project_id=row["project_id"],
            finding_id=row.get("finding_id"),
            object_id=row.get("object_id"),
            trigger_type=row.get("trigger_type"),
        )


async def on_cancelled(
    cancelled: Iterable[CancelledRun], connect: Callable[[], "AbstractAsyncContextManager[AsyncConnection]"]
) -> None:
    """Run the cancel handler of each CANCELLED run's output handler, if it has one, once the cancel is committed. A
    failure is logged: the runs are cancelled whatever their handlers do. A test run's (an editor's draft: it held no
    alert, and its writes wait for a person) is not run."""
    for run in cancelled:
        if run.trigger_type == TEST_TRIGGER:
            continue
        handler = CANCEL_HANDLERS.get(run.output_handler)
        if handler is None:
            continue
        try:
            await handler(run, connect)
        except Exception:
            logger.exception("An agent's cancel handler failed", run_id=run.id, agent=run.agent_name)


# --- input builders ---


async def file_text(run: "ClaimedRun", ctx: HookContext) -> dict[str, str]:
    """The run's file: its text (task_io.read_text_content, at most AGENT_MAX_TEXT_BYTES) and its name, path and type.
    NothingToDo when the file has no text."""
    if run.object_id is None:
        raise InputError("The run has no file (object_id)")
    async with ctx.connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            "SELECT e.file_name, e.path, e.mime_type, p.name AS project "
            "FROM files_enriched e JOIN projects p ON p.id = e.project_id WHERE e.object_id = %s",
            (run.object_id,),
        )
        row = await cur.fetchone()
    if row is None:
        raise InputError("The file no longer exists")
    content = await task_io.read_text_content(ctx.storage, ctx.conninfo, run.object_id)
    if not content:
        raise NothingToDo("No text content found in the file")
    return {
        "object_id": str(run.object_id),
        "file_name": row["file_name"],
        "file_path": row["path"],
        "mime_type": row["mime_type"],
        "project": row["project"],
        "content": content,
    }


def _finding_summary_text(data: Any, raw_data: Any) -> str | None:
    """The match a finding reports: findings.data's first object's metadata.summary (what triage sends today), else
    its raw data, cut."""
    if isinstance(data, list) and data and isinstance(data[0], dict):
        metadata = data[0].get("metadata")
        summary = metadata.get("summary") if isinstance(metadata, dict) else None
        if isinstance(summary, str) and summary.strip():
            return summary
    if raw_data:
        return json.dumps(raw_data, default=str)[:RAW_DATA_CHARS]
    return None


async def finding_summary(run: "ClaimedRun", ctx: HookContext) -> dict[str, str]:
    """The run's finding, read from Postgres: its name, category, severity, its file's path and its match.
    NothingToDo when it has no match."""
    if run.finding_id is None:
        raise InputError("The run has no finding (finding_id)")
    async with ctx.connect() as conn, conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(
            """
            SELECT f.finding_name, f.category, f.severity, f.object_id, f.raw_data, f.data, e.path,
                   (SELECT p.name FROM projects p WHERE p.id = e.project_id) AS project
            FROM findings f JOIN files_enriched e ON e.object_id = f.object_id
            WHERE f.finding_id = %s
            """,
            (run.finding_id,),
        )
        row = await cur.fetchone()
    if row is None:
        raise InputError("The finding no longer exists")
    summary = _finding_summary_text(row["data"], row["raw_data"])
    if summary is None:
        raise NothingToDo("No summary available")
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


# --- output handlers ---


def output_text(output: Any) -> str:
    """OUTPUT as the text a transform shows: free text as it is; a structured output with one text field, that field;
    anything else as indented JSON."""
    if isinstance(output, str):
        return output
    if isinstance(output, dict):
        texts = [v for v in output.values() if isinstance(v, str)]
        if len(output) == 1 and len(texts) == 1:
            return texts[0]
    return json.dumps(output, indent=2, default=str)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_") or "x"


# add_transform's limits (web_api/mcp/transforms.py): a title's length, a variant's, and what a file name may hold
TITLE_MAX_CHARS = 100
VARIANT_MAX_CHARS = 32
_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ ()-]{0,127}")


def variant_slug(text: str) -> str:
    """TEXT as add_transform's `variant` (a slug of at most VARIANT_MAX_CHARS)."""
    return _slug(text)[:VARIANT_MAX_CHARS]


def transform_title(title: str) -> str:
    """TITLE cut to add_transform's limit (a tab's label)."""
    return title if len(title) <= TITLE_MAX_CHARS else title[: TITLE_MAX_CHARS - 3].rstrip() + "..."


def transform_file_name(name: str, slug_name: str) -> str:
    """NAME as the transform's download name when add_transform takes it, else SLUG_NAME (letters outside ASCII)."""
    return name if _FILE_NAME.fullmatch(name) and not name.lower().endswith(".zip") else slug_name


async def attach_text(ctx: HookContext, arguments: dict[str, Any], text: str) -> ToolResult:
    """TEXT as a markdown document of the run's file, through add_transform with ARGUMENTS (object_id, type, title,
    file_name, variant): inline when it is within MCP_INLINE_TEXT_CHARS, else by upload (the call answers with a URL
    the bytes are PUT to; uploads need the definition's add_transform policy to be `auto`). web-api stores it under the
    agent's namespace, `agent:<name>:<type>[:<variant>]`, in place of the agent's earlier one of the same type and
    variant on the file."""
    tools = ctx.write_tools()
    arguments = {**arguments, "display": "markdown"}
    if len(text) <= ctx.settings.mcp_inline_text_chars:
        return await tools.call("add_transform", {**arguments, "text": text})
    answer = await tools.call("add_transform", {**arguments, "upload": True})
    return await tools.upload(answer, text.encode("utf-8"))


def transform_record(handler: str, transform_type: str, object_id: UUID, result: ToolResult) -> dict[str, Any]:
    """What a transform handler returns (one entry of the run's tool_calls, after its calls)."""
    record: dict[str, Any] = {
        "handler": handler,
        "transform_type": transform_type,
        "object_id": str(object_id),
        "status": result.status,
        "action_id": result.action_id,
    }
    if result.data.get("transform_id") is not None:
        record["transform_id"] = result.data["transform_id"]
    return record


async def transform(run: "ClaimedRun", output: Any, ctx: HookContext) -> dict[str, Any]:
    """Attach OUTPUT to the run's file as a markdown transform through add_transform (attach_text): the definition's
    `transform_type` (default: its name with underscores) and `transform_title` (default: its display name); when the
    run's input has a `target_language` it is the variant, in the title and the file name. It replaces this agent's
    earlier transform of the same type and variant on the file."""
    if run.object_id is None:
        raise InputError("The transform handler needs the run's file (object_id)")
    defn = run.definition
    transform_type = defn.transform_type or defn.name.replace("-", "_")
    title = defn.transform_title or defn.display_name
    variant = run.input.get("target_language")
    variant = variant if isinstance(variant, str) and variant.strip() else None
    arguments = {
        "object_id": str(run.object_id),
        "type": transform_type,
        "title": transform_title(f"{title} ({variant})" if variant else title),
        "file_name": f"{transform_type}_{variant_slug(variant)}.md" if variant else f"{transform_type}.md",
        "variant": variant_slug(variant) if variant else None,
    }
    result = await attach_text(ctx, arguments, output_text(output))
    return transform_record("transform", transform_type, run.object_id, result)


register_input_builder("none", _nothing)
register_input_builder("file_text", file_text)
register_input_builder("finding_summary", finding_summary)
register_output_handler("none", _nothing)
register_output_handler("transform", transform, [Permission.FILES_ADD_TRANSFORM])
register_output_handler("findings", _placeholder("output_handler", "findings"), [Permission.FINDINGS_CREATE])
