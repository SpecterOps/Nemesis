"""The control surface's logic (plan §11) behind the routes in main.py: who may start or change an agent, what a start
request's input must be, and what the definitions and runs routes answer.

- **Up-front refusal** (plan §9, §15 Q13): a run acts as the person who starts it, in one project, so its output
  handler writes as them there. `run_refusal` names the agent's run_permission, or what the handler's writes need
  (hooks.HANDLER_PERMISSIONS), when the person lacks it in that project; starting or re-running the agent is then
  refused before any run is created.
- **Editing a definition** needs settings:Manage; naming (or changing) the service account a definition's triggered
  runs act as also needs users:Manage, since those runs act with that account's grants.
- **Start input** (`parse_run_input`): the input an agent's `input_kind` takes, checked before anything is read.
- **Views**: a definition with its effective limits, budget and write policy, its status (enabled, paused and why, the
  global pause, the dispatcher's last word), its spend over its budget period and its recent failure rate; a run, in
  full or (in lists) without its snapshot, input, output and tool calls.
"""

from dataclasses import dataclass
from typing import Any, LiteralString
from uuid import UUID

from agents import definitions, hooks, limits, runs
from agents.definitions import AgentDefinition, DefinitionError, InputKind
from agents.dispatcher import DispatchStatus
from agents.keys import KeyMode, ledger_spend
from agents.settings import RuntimeSettings
from common.auth.permissions import Permission
from common.auth.principal import Principal
from common.helpers import as_uuid
from psycopg import AsyncConnection

# The recent failure rate: runs that ended in this many hours (cancelled ones not counted)
RECENT_WINDOW_HOURS = 24
# How long a start request may wait for its run's output (run_agent, Phase 3, uses the same bound)
MAX_WAIT_SECONDS = 60
WAIT_POLL_SECONDS = 0.5

# What an editor sends is the definition; these are kept by the database and the runtime, never taken from it
_SERVER_KEPT = ("builtin", "paused_reason", "file_trigger_since", "created_at", "updated_at", "updated_by")

# Fields a run list leaves out (the run's detail has them): they can be large
_LIST_OMITS = ("definition_snapshot", "input", "output", "tool_calls")

MAX_TARGET_LANGUAGE_CHARS = 100
MAX_SOURCE_CHARS = 2048
MAX_SOURCE_NAME_CHARS = 1000
MAX_REPORT_TOKENS = 1_000_000
REPORT_TYPES = ("source", "system")

# The values a start request's input may hold besides the one its input kind names
_EXTRA_INPUT: dict[InputKind, frozenset[str]] = {
    InputKind.OBJECT_ID: frozenset({"target_language"}),
    InputKind.FINDING_ID: frozenset(),
    InputKind.SOURCE: frozenset(),
    InputKind.TEXT: frozenset({"target_language"}),
    InputKind.REPORT_DATA: frozenset({"report_type", "source_name", "max_tokens"}),
}


# --- who may start or change an agent ---


def missing_write_permissions(defn: AgentDefinition, principal: Principal, project_id: UUID) -> list[str]:
    """The permissions DEFN's output handler writes with that PRINCIPAL lacks in project PROJECT_ID, by name (empty:
    none)."""
    needed = hooks.handler_permissions(defn.output_handler)
    return sorted(p.value for p in needed if not principal.has_in(project_id, p))


def run_refusal(defn: AgentDefinition, principal: Principal, project_id: UUID) -> str | None:
    """Why PRINCIPAL may not start (or re-run) DEFN in project PROJECT_ID, or None: its run_permission there, then
    the permissions its writes need there (the run writes as PRINCIPAL). A tool permission counts only while its tool
    is switched on in the project, so an agent that needs assistants:* starts nowhere the AI assistants are off."""
    if not principal.has_in(project_id, Permission(defn.run_permission)):
        return (
            f"Running {defn.display_name} needs {defn.run_permission} in the project. "
            f"Missing permission: {defn.run_permission}"
        )
    missing = missing_write_permissions(defn, principal, project_id)
    if missing:
        return (
            f"{defn.display_name} writes its results as you ({defn.output_handler} output), which needs "
            f"{', '.join(missing)} in the project. Missing permission: {', '.join(missing)}"
        )
    return None


def may_cancel(principal: Principal, project_id: UUID, run_permission: str | None) -> bool:
    """Whether PRINCIPAL may cancel a run or batch in PROJECT_ID whose agent needs RUN_PERMISSION (the definition's
    now, or the one the runs recorded; one that is no longer a permission admits nobody)."""
    try:
        return principal.has_in(project_id, Permission(run_permission or ""))
    except ValueError:
        return False


# status.held_reason: the agent's approval queue is at MCP_MAX_PENDING_ACTIONS, so its queued runs wait (worker.py)
HELD_APPROVAL_QUEUE = "approval_queue_full"


def cancel_permission(defn: AgentDefinition | None, recorded: str | None) -> str | None:
    """The run_permission cancelling a run or batch of an agent needs: its definition DEFN's now, or RECORDED (the one
    its runs were created with) when the definition is gone or no longer valid."""
    return defn.run_permission if defn is not None else recorded


def run_actions(
    row: dict[str, Any], defn: AgentDefinition | None, principal: Principal
) -> dict[str, bool | str | None]:
    """What PRINCIPAL may do now with the run ROW (one they can see), for the run page to offer only that:
    `can_cancel` while it is queued or running and they may cancel it (may_cancel, with cancel_permission); `can_rerun`
    when a re-run would be started: not a test run or chat turn, its agent DEFN is there and valid (None otherwise),
    passes run_refusal for them in the run's project and takes runs (not disabled or paused); `rerun_waits`, when only the agent's state stops a
    re-run they may start (disabled, or paused), why, so the page can say so rather than hide it."""
    project_id = row.get("project_id")
    active = row.get("status") in (runs.QUEUED, runs.RUNNING)
    snapshot = row.get("definition_snapshot")
    recorded = snapshot.get("run_permission") if isinstance(snapshot, dict) else None
    can_cancel = (
        active and project_id is not None and may_cancel(principal, project_id, cancel_permission(defn, recorded))
    )
    # A test run (an editor's draft) or a chat turn is never re-run (main.rerun_agent_run)
    rerunnable = row.get("trigger_type") not in (runs.TEST, runs.CHAT)
    permitted = (
        rerunnable and defn is not None and project_id is not None and run_refusal(defn, principal, project_id) is None
    )
    waits = not_runnable(defn) if permitted and defn is not None else None
    return {"can_cancel": bool(can_cancel), "can_rerun": permitted and waits is None, "rerun_waits": waits}


def not_runnable(defn: AgentDefinition) -> str | None:
    """Why DEFN takes no runs now (disabled, or paused), or None."""
    if not defn.enabled:
        return f"{defn.display_name} is disabled"
    if defn.paused_reason:
        return f"{defn.display_name} is paused: {defn.paused_reason}"
    return None


def service_account_refusal(principal: Principal, stored: str | None, wanted: str | None) -> str | None:
    """Why PRINCIPAL may not make a definition act as WANTED (it acts as STORED now), or None. Triggered runs act with
    the account's permissions and projects, so naming one is for those who manage accounts (users:Manage)."""
    if wanted is None or (stored is not None and wanted.lower() == stored.lower()):
        return None
    if principal.has(Permission.USERS_MANAGE):
        return None
    return (
        f"Naming {wanted!r} as the service account the agent's triggered runs act as needs "
        f"{Permission.USERS_MANAGE.value}. Missing permission: {Permission.USERS_MANAGE.value}"
    )


def editor_definition(body: Any, name: str | None = None, *, builtin: bool = False) -> AgentDefinition:
    """BODY (an editor's definition) as a definition named NAME (when given: the route's), checked as a built-in one when
    BUILTIN (what the stored row is) and else as a UI-defined one. The fields the database and runtime keep are
    ignored. DefinitionError listing every problem otherwise."""
    if not isinstance(body, dict):
        raise DefinitionError(["the definition must be a JSON object"])
    data = {k: v for k, v in body.items() if k not in _SERVER_KEPT}
    data["builtin"] = builtin
    if name is not None:
        if data.setdefault("name", name) != name:
            raise DefinitionError([f"name {data['name']!r} doesn't match the agent being saved ({name!r})"])
    return definitions.parse_definition(data)


# --- what a start request takes ---


class RunInputError(ValueError):
    """A start request's input that the agent's input kind doesn't take (422)."""


@dataclass(frozen=True)
class RunInput:
    """A start request's input, checked: what the run stores as its input, and the file, finding or source it names."""

    input: dict[str, Any]
    object_id: UUID | None = None
    finding_id: int | None = None
    source: str | None = None


def _text(value: Any, field: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RunInputError(f"{field} must be non-empty text")
    if len(value) > limit:
        raise RunInputError(f"{field} must be at most {limit} characters")
    return value


def parse_run_input(defn: AgentDefinition, raw: Any, max_text_bytes: int) -> RunInput:
    """RAW as the input DEFN's input_kind takes: `object_id` (a file's ID), `finding_id` (a finding's number),
    `source` (a source's name, in the active project), `text` (at most AGENT_MAX_TEXT_BYTES) or `report_data` (an
    object), plus `target_language` for file and text agents and `report_type`, `source_name` and `max_tokens` for
    reports. Raises RunInputError naming what is wrong."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise RunInputError("input must be an object")
    kind = defn.input_kind
    allowed = {kind.value} | _EXTRA_INPUT[kind]
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise RunInputError(
            f"{defn.display_name} takes {kind.value} input ({', '.join(sorted(allowed))}), not {', '.join(unknown)}"
        )
    if kind.value not in raw or raw[kind.value] is None:
        raise RunInputError(f"{defn.display_name} needs input.{kind.value}")

    extras: dict[str, Any] = {}
    if "target_language" in raw and raw["target_language"] is not None:
        extras["target_language"] = _text(raw["target_language"], "target_language", MAX_TARGET_LANGUAGE_CHARS)

    value = raw[kind.value]
    if kind is InputKind.OBJECT_ID:
        try:
            object_id = as_uuid(value)
        except (TypeError, ValueError, AttributeError) as e:
            raise RunInputError("object_id must be a file's ID") from e
        return RunInput(extras, object_id=object_id)
    if kind is InputKind.FINDING_ID:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise RunInputError("finding_id must be a finding's number")
        return RunInput({"finding_id": value}, finding_id=value)
    if kind is InputKind.SOURCE:
        source = _text(value, "source", MAX_SOURCE_CHARS)
        return RunInput({"source": source}, source=source)
    if kind is InputKind.TEXT:
        if not isinstance(value, str) or not value.strip():
            raise RunInputError("text must be non-empty text")
        if len(value.encode("utf-8")) > max_text_bytes:
            raise RunInputError(f"text must be at most {max_text_bytes} bytes (AGENT_MAX_TEXT_BYTES)")
        return RunInput({"text": value, **extras})
    # report_data
    if not isinstance(value, dict) or not value:
        raise RunInputError("report_data must be a non-empty object")
    report: dict[str, Any] = {"report_data": value}
    if raw.get("report_type") is not None:
        if raw["report_type"] not in REPORT_TYPES:
            raise RunInputError(f"report_type must be one of {', '.join(REPORT_TYPES)}")
        report["report_type"] = raw["report_type"]
    if raw.get("source_name") is not None:
        report["source_name"] = _text(raw["source_name"], "source_name", MAX_SOURCE_NAME_CHARS)
    if raw.get("max_tokens") is not None:
        tokens = raw["max_tokens"]
        if isinstance(tokens, bool) or not isinstance(tokens, int) or not 1 <= tokens <= MAX_REPORT_TOKENS:
            raise RunInputError(f"max_tokens must be a whole number from 1 to {MAX_REPORT_TOKENS}")
        report["max_tokens"] = tokens
    return RunInput(report)


def extra_input(defn: AgentDefinition, raw: Any) -> dict[str, Any]:
    """RAW as the input every run of a batch of DEFN shares: only the values its input kind takes besides the item
    itself (`target_language` for a file agent). Raises RunInputError naming what is wrong."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise RunInputError("input must be an object")
    allowed = _EXTRA_INPUT[defn.input_kind]
    unknown = sorted(set(raw) - allowed)
    if unknown:
        takes = ", ".join(sorted(allowed)) or "nothing"
        raise RunInputError(
            f"A batch's input for {defn.display_name} takes {takes} (the items come from the selection), "
            f"not {', '.join(unknown)}"
        )
    extras: dict[str, Any] = {}
    if raw.get("target_language") is not None:
        extras["target_language"] = _text(raw["target_language"], "target_language", MAX_TARGET_LANGUAGE_CHARS)
    return extras


# --- what the definitions routes answer ---


_RECENT: LiteralString = """
    SELECT agent_name,
           count(*) FILTER (WHERE status = 'queued') AS queued,
           count(*) FILTER (WHERE status = 'running') AS running,
           count(*) FILTER (WHERE status IN ('succeeded', 'failed', 'skipped', 'budget_exceeded') AND trigger_type <> 'test'
                              AND finished_at > CURRENT_TIMESTAMP - make_interval(hours => %(hours)s)) AS ended,
           count(*) FILTER (WHERE status IN ('failed', 'budget_exceeded') AND trigger_type <> 'test'
                              AND finished_at > CURRENT_TIMESTAMP - make_interval(hours => %(hours)s)) AS failed
    FROM agent_runs
    WHERE agent_name = ANY(%(names)s)
      AND (status IN ('queued', 'running') OR finished_at > CURRENT_TIMESTAMP - make_interval(hours => %(hours)s))
    GROUP BY agent_name
"""


async def run_counts(conn: AsyncConnection, names: list[str]) -> dict[str, dict[str, Any]]:
    """Per agent: its queued and running runs now (test runs too), and its runs that ended in the last
    RECENT_WINDOW_HOURS (not counting cancelled ones or test runs of a draft) with how many of them failed (failed or
    budget_exceeded) and the share that did."""
    cur = await conn.execute(_RECENT, {"names": names, "hours": RECENT_WINDOW_HOURS})
    found = {row[0]: row[1:] for row in await cur.fetchall()}
    result = {}
    for name in names:
        queued, running, ended, failed = found.get(name, (0, 0, 0, 0))
        result[name] = {
            "queued": queued,
            "running": running,
            "recent": {
                "window_hours": RECENT_WINDOW_HOURS,
                "ended": ended,
                "failed": failed,
                "failure_rate": (failed / ended) if ended else None,
            },
        }
    return result


async def spend(conn: AsyncConnection, defn: AgentDefinition, settings: RuntimeSettings, keys: Any) -> dict[str, Any]:
    """What DEFN spent against its budget: from LiteLLM for its own key (per-agent key mode), else from the spend
    the runtime records per run over its budget period. A failure to read it is reported, not raised."""
    budget = definitions.effective_budget(defn, settings)
    per_agent = keys is not None and getattr(keys, "mode", None) is KeyMode.PER_AGENT
    answer: dict[str, Any] = {
        "spent": None,
        "max_budget": budget.max_budget,
        "budget_duration": budget.budget_duration,
        "source": "litellm" if per_agent else "ledger",
        "error": None,
    }
    try:
        answer["spent"] = await keys.spend(defn) if per_agent else await ledger_spend(conn, defn, settings)
    except Exception as e:  # the page still shows the agent
        answer["error"] = f"Could not read the spend: {type(e).__name__}: {str(e)[:200]}"
    return answer


def _dispatch(status: DispatchStatus | None) -> dict[str, Any] | None:
    if status is None:
        return None
    return {
        "can_dispatch": status.can_dispatch,
        "reason": status.reason,
        "created": status.created,
        "checked_at": status.checked_at.isoformat(),
    }


async def definition_view(
    conn: AsyncConnection,
    defn: AgentDefinition,
    settings: RuntimeSettings,
    *,
    pause: limits.GlobalPause,
    counts: dict[str, Any],
    dispatch: DispatchStatus | None,
    keys: Any,
    held: dict[str, int] | None = None,
) -> dict[str, Any]:
    """A definition as the agents page shows it: the definition (what an editor sends back), what is in effect (limits
    and budget with the runtime's defaults filled in, and the write policy after the untrusted-read rule), its status,
    its spend and its runs. HELD: the agents whose approval queue is full, with how many writes each has waiting
    (limits.approval_queue_holds): `held_reason` says why such an agent's queued runs wait."""
    paused_globally = pause.describe()
    effective_limits = definitions.effective_limits(defn, settings)
    return {
        "definition": defn.model_dump(mode="json"),
        "effective": {
            "limits": effective_limits.model_dump(),
            "budget": definitions.effective_budget(defn, settings).model_dump(),
            "write_policy": {k: v.value for k, v in definitions.effective_write_policy(defn).items()},
            "receives_untrusted_content": definitions.receives_untrusted_content(defn),
            "write_permissions": sorted(p.value for p in hooks.handler_permissions(defn.output_handler)),
        },
        "status": {
            "enabled": defn.enabled,
            "paused_reason": defn.paused_reason,
            "global_pause": paused_globally,
            "runnable": defn.enabled and not defn.paused_reason and paused_globally is None,
            "held_reason": HELD_APPROVAL_QUEUE if held and defn.name in held else None,
            "held_waiting": (held or {}).get(defn.name),
            "dispatch": _dispatch(dispatch),
        },
        "spend": await spend(conn, defn, settings, keys),
        "runs": counts,
        "problems": None,
    }


def invalid_definition_view(row: dict[str, Any], error: DefinitionError) -> dict[str, Any]:
    """A stored row that no longer passes (e.g. it names a tool web-api dropped): shown as stored, with its problems,
    so it can be fixed (PUT) or deleted. It starts no runs."""
    return {
        "definition": {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in row.items()},
        "effective": None,
        "status": {
            "enabled": row.get("enabled"),
            "paused_reason": row.get("paused_reason"),
            "global_pause": None,
            "runnable": False,
            "held_reason": None,
            "held_waiting": None,
            "dispatch": None,
        },
        "spend": None,
        "runs": None,
        "problems": error.problems,
    }


# --- what the runs routes answer ---


def run_summary(row: dict[str, Any]) -> dict[str, Any]:
    """A run as a list shows it: without its snapshot, input, output and tool calls (GET /agent-runs/{id} has them)."""
    return {k: v for k, v in row.items() if k not in _LIST_OMITS}


def run_done(status: str) -> bool:
    return status in runs.FINAL_STATUSES or status == runs.CANCELLED


def start_answer(run_id: UUID, row: dict[str, Any] | None) -> dict[str, Any]:
    """A start request's answer: the run's ID and status, and once it has ended, its output (or error) and usage."""
    if row is None:  # gone, or no longer visible to its starter (they lost the permission meanwhile)
        return {"run_id": str(run_id), "status": None, "done": False}
    answer: dict[str, Any] = {"run_id": str(run_id), "status": row["status"], "done": run_done(row["status"])}
    if answer["done"]:
        answer.update(output=row["output"], error_kind=row["error_kind"], error=row["error"], usage=row["usage"])
    return answer


# --- run_agent (web-api's MCP tool): a run launched by another run, and the agents a caller may start ---

# What an agent's input_kind takes, in words: the value it needs, then those it may also take (_EXTRA_INPUT)
INPUT_FIELDS: dict[str, str] = {
    "object_id": "a file's object_id (the run works in the file's project)",
    "finding_id": "a finding's finding_id (the run works in the finding's project)",
    "source": "a source's name, in the project the run works in",
    "text": "the text itself (at most AGENT_MAX_TEXT_BYTES)",
    "report_data": "an object with the report's data",
    "target_language": "the language to translate into",
    "report_type": "source or system",
    "source_name": "the source the report is about",
    "max_tokens": f"a whole number from 1 to {MAX_REPORT_TOKENS}",
}


def input_spec(defn: AgentDefinition) -> dict[str, Any]:
    """What a start request's input for DEFN holds: the one value its input kind needs and the ones it may add."""
    kind = defn.input_kind
    return {
        "required": {kind.value: INPUT_FIELDS[kind.value]},
        "optional": {name: INPUT_FIELDS[name] for name in sorted(_EXTRA_INPUT[kind])},
    }


def available_view(defn: AgentDefinition, principal: Principal, working_project: UUID | None) -> dict[str, Any]:
    """DEFN as GET /agents/available lists it for PRINCIPAL: what it is and takes, whether it is paused, the projects
    PRINCIPAL may start it in (run_refusal is None there: its run_permission, and what its writes need), and for the
    WORKING_PROJECT (None when the request names none) whether they may start it there, with the reason if not."""
    reachable = sorted(p for p in principal.project_permissions if principal.may_reach(p))
    runnable = [p for p in reachable if run_refusal(defn, principal, p) is None]
    view: dict[str, Any] = {
        "name": defn.name,
        "display_name": defn.display_name,
        "description": defn.description,
        "input_kind": defn.input_kind.value,
        "input": input_spec(defn),
        "run_permission": defn.run_permission,
        "enabled": defn.enabled,
        "paused": bool(defn.paused_reason),
        "runnable_in": [str(p) for p in runnable],
    }
    if working_project is not None:
        refusal = run_refusal(defn, principal, working_project) or not_runnable(defn)
        view["may_run_here"] = refusal is None
        view["refusal"] = refusal
    return view


@dataclass(frozen=True)
class Refusal:
    """Why a start is refused: the HTTP status and the reason, in words."""

    status_code: int
    detail: str


def parent_refusal(
    parent: dict[str, Any] | None,
    principal: Principal,
    project_id: UUID,
    *,
    max_depth: int,
    may_have_ended: bool,
) -> Refusal | None:
    """Why the run PARENT (the row of the run PRINCIPAL's delegated token names, None when there is none) may not
    launch a run in PROJECT_ID, or None. Its parent must exist, act as the same user, work in PROJECT_ID (and the token
    reach that project only), be running (unless MAY_HAVE_ENDED: web-api starting a write the run asked for and a
    person approved later), and be less deep than MAX_DEPTH (AGENT_MAX_DEPTH)."""
    if parent is None:
        return Refusal(403, "The agent run that asked for this run no longer exists.")
    if parent["principal_user_id"] != principal.user_id:
        return Refusal(403, "The agent run that asked for this run acts as another user.")
    if parent["project_id"] != project_id or principal.token_project_ids != (project_id,):
        return Refusal(403, "An agent run can start another run only in its own project.")
    if parent["status"] != runs.RUNNING and not may_have_ended:
        return Refusal(409, f"The agent run that asked for this run is no longer running ({parent['status']}).")
    if parent["depth"] >= max_depth:
        return Refusal(
            409,
            f"An agent run at depth {parent['depth']} can't start another (AGENT_MAX_DEPTH {max_depth}): agents "
            "launch agents only so deep.",
        )
    return None
