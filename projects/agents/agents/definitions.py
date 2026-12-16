"""Agent definitions: an agent is a row of `agent_definitions` (plan §4.1), not a class.

- `AgentDefinition` is every column, with typed sub-models, and the checks a definition must pass to be saved
  (unknown hooks, servers or tools, a write tool without a policy, its output handler's write tools among them, a bad
  output schema, a trigger without a service account, a placeholder its input kind doesn't fill, a UI-defined agent
  naming a built-in agent's hook).
- `effective_write_policy` applies the untrusted-read rule (plan §9) with common.agent_policy, the function web-api's
  MCP server applies to the agent's tool calls, so the editor shows what web-api enforces.
- `effective_limits` and `effective_budget` fill what a definition leaves out from the settings (RuntimeSettings).
- The storage functions read and write the table with nemesis_agents' connection (agents/database.py), as the rest
  of the service does. They expect an autocommit connection; each write runs in its own transaction (a savepoint inside the
  caller's).
- Built-in definitions are seeded from `builtin/*.yaml` (`load_seed_files`, `seed_builtins`): a built-in row nobody
  has edited takes the current seed on start, an edited one is kept, and `reset_to_default` restores the seed.

This table is a contract with web-api, which reads name, enabled, toolsets, write_policy, input_builder,
allow_auto_after_untrusted_read, output_handler, input_kind and run_permission (the MCP server reads the allowlist,
the output handler's tools and the write policy of an agent run's definition at every request,
web_api/mcp/caller.py, and applies common.agent_policy to them).
"""

import re
from collections.abc import Iterable, Sequence
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal, LiteralString
from uuid import UUID

import yaml
from agents import hooks
from agents.settings import BUDGET_DURATION_PATTERN, RuntimeSettings
from common import agent_policy
from common.agent_policy import MCP_SERVERS, NEMESIS_SERVER, WritePolicy
from common.auth.agent_accounts import ACTIVE_TOKEN, AGENT_ACCOUNTS_LOCK
from common.auth.permissions import Permission, tool_of
from jsonschema import SchemaError
from jsonschema.validators import Draft202012Validator
from psycopg import AsyncConnection, sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

BUILTIN_DIR = Path(__file__).parent / "builtin"

# Seeding runs at every replica's start: one at a time
_SEED_LOCK: LiteralString = "SELECT pg_advisory_xact_lock(hashtext('nemesis_agent_definitions_seed'))"

NAME_PATTERN = r"^[a-z0-9][a-z0-9_-]*$"

# The chatbot's definition (builtin/chatbot.yaml): its runs are chat turns, started only by a chat (agents/chat.py),
# never by a trigger, a start request, a batch or a test run. It is read-only (D5.1): its toolsets name read tools
# only, and it writes nothing (chatbot_problems)
CHATBOT = "chatbot"
# The context window the chatbot's max_context_tokens may be set to
MIN_CONTEXT_TOKENS, MAX_CONTEXT_TOKENS = 1_000, 10_000_000
TRANSFORM_TYPE_PATTERN = r"^[a-z0-9][a-z0-9_]*$"


class InputKind(StrEnum):
    OBJECT_ID = "object_id"
    FINDING_ID = "finding_id"
    SOURCE = "source"
    TEXT = "text"
    REPORT_DATA = "report_data"


# The placeholders `prompt_template` may use, per input kind: plain {name}, filled by the runner from the run's input
# and its input builder's values. No template engine: templates are written in the UI and filled with file text.
PLACEHOLDERS: dict[InputKind, frozenset[str]] = {
    InputKind.OBJECT_ID: frozenset(
        {"object_id", "file_name", "file_path", "mime_type", "content", "target_language", "project"}
    ),
    InputKind.FINDING_ID: frozenset(
        {"finding_id", "finding_name", "category", "severity", "object_id", "file_path", "summary", "project"}
    ),
    InputKind.SOURCE: frozenset({"source", "project"}),
    InputKind.TEXT: frozenset({"text", "target_language"}),
    InputKind.REPORT_DATA: frozenset({"report_data", "report_type", "source_name"}),
}

_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def placeholders(template: str) -> set[str]:
    """The {name} placeholders TEMPLATE uses."""
    return set(_PLACEHOLDER.findall(template))


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ToolsetEntry(_Strict):
    """One MCP server and the tools of it the agent may use, named one by one (no wildcard)."""

    server: str
    tools: list[str] = Field(min_length=1)


class Chunking(_Strict):
    """How input longer than one model call is handled (plan §5)."""

    mode: Literal["none", "map", "map_reduce"] = "none"
    chunk_chars: Annotated[int, Field(ge=1000)] = 50_000


class ManualTrigger(_Strict):
    type: Literal["manual"] = "manual"


class FindingTrigger(_Strict):
    type: Literal["finding"] = "finding"
    categories: list[str] = Field(default_factory=list)  # empty: any
    min_severity: Annotated[int, Field(ge=0, le=10)] | None = None
    untriaged_only: bool = True


_FilterValue = Annotated[str, Field(min_length=1, max_length=255)]
_FilterValues = Annotated[list[_FilterValue], Field(max_length=100)]


class FileTrigger(_Strict):
    """Runs on files whose enrichment finished (the dispatcher). A list matches any of its values, the lists given
    must all match; at least one of mime_types, extensions and tags is required (file_trigger_problems)."""

    type: Literal["file"] = "file"
    mime_types: _FilterValues = Field(default_factory=list)  # any case; empty: any
    extensions: _FilterValues = Field(default_factory=list)  # with or without the dot, any case
    tags: _FilterValues = Field(default_factory=list)  # a file with any of them
    has_findings: bool | None = None  # None: either (findings the agent made itself don't count)


class ActionDecidedTrigger(_Strict):
    """Follow-up runs when a person decides one of the agent's queued writes: designed, not built (docs/agents.md, "Not
    built yet"). The type stays so the design does, but no definition with it can be saved."""

    type: Literal["action_decided"] = "action_decided"


NOT_BUILT_TRIGGERS = frozenset({"action_decided"})
NOT_BUILT_DOCS = "docs/agents.md#not-built-yet"


Trigger = Annotated[
    ManualTrigger | FindingTrigger | FileTrigger | ActionDecidedTrigger,
    Field(discriminator="type"),
]

# Triggers that start runs with nobody behind them: they act as the definition's service account (D14)
SERVICE_ACCOUNT_TRIGGERS = frozenset({"finding", "file"})

_Positive = Annotated[int, Field(ge=1)]


class Limits(_Strict):
    """Per-run limits (plan §6); what is left out takes the runtime's defaults (effective_limits)."""

    max_attempts: _Positive | None = None
    max_requests: _Positive | None = None
    max_total_tokens: _Positive | None = None
    max_tool_calls: _Positive | None = None
    timeout_seconds: _Positive | None = None
    max_concurrent_runs: _Positive | None = None
    max_runs_per_hour: _Positive | None = None
    # The chatbot only (D5.6): a chat takes no more messages once its last model request was this large (input tokens).
    # Left out: the model's input limit as LiteLLM reports it, else 200,000 (agents/chat.py)
    max_context_tokens: Annotated[int, Field(ge=MIN_CONTEXT_TOKENS, le=MAX_CONTEXT_TOKENS)] | None = None


class Budget(_Strict):
    """The agent's spend per period (its LiteLLM key's, or tracked from the ledger with one key for every agent)."""

    max_budget: Annotated[float, Field(ge=0)] | None = None
    budget_duration: Annotated[str, Field(pattern=BUDGET_DURATION_PATTERN)] | None = None


class EffectiveLimits(BaseModel):
    model_config = ConfigDict(frozen=True)

    max_attempts: int
    max_requests: int
    max_total_tokens: int
    max_tool_calls: int | None  # None: a single-shot agent has no tools to call
    timeout_seconds: int
    max_concurrent_runs: int
    max_runs_per_hour: int


class EffectiveBudget(BaseModel):
    model_config = ConfigDict(frozen=True)

    max_budget: float
    budget_duration: str


class DefinitionError(ValueError):
    """A definition that can't be saved; `problems` lists every reason."""

    def __init__(self, problems: Sequence[str]):
        self.problems = list(problems)
        super().__init__("; ".join(self.problems))


class AgentDefinition(_Strict):
    """One row of agent_definitions. Validating it applies every check a definition must pass to be saved."""

    name: Annotated[str, Field(max_length=64, pattern=NAME_PATTERN)]
    display_name: Annotated[str, Field(min_length=1, max_length=255)]
    description: str = ""
    service_account: Annotated[str, Field(min_length=1, max_length=255)] | None = None
    run_permission: str = Permission.ASSISTANTS_RUN_ANALYSIS.value
    builtin: bool = False
    enabled: bool = True
    paused_reason: str | None = None
    system_prompt: str = ""
    prompt_template: str = ""
    model: Annotated[str, Field(min_length=1, max_length=255)] = "default"
    temperature: Annotated[float, Field(ge=0)] | None = None
    max_output_tokens: _Positive | None = None
    input_kind: InputKind
    input_builder: str = "none"
    toolsets: list[ToolsetEntry] = Field(default_factory=list)
    write_policy: dict[str, WritePolicy] = Field(default_factory=dict)
    allow_auto_after_untrusted_read: bool = False
    output_schema: dict[str, Any] | None = None
    output_handler: str = "none"
    # What the `transform` handler records the output as (the transform's type and its tab's title); left out: the
    # agent's name with underscores, and its display name. Within add_transform's limits (64 and 100 characters)
    transform_type: Annotated[str, Field(max_length=64, pattern=TRANSFORM_TYPE_PATTERN)] | None = None
    transform_title: Annotated[str, Field(min_length=1, max_length=100)] | None = None
    chunking: Chunking = Field(default_factory=Chunking)
    triggers: list[Trigger] = Field(default_factory=list)
    limits: Limits = Field(default_factory=Limits)
    budget: Budget = Field(default_factory=Budget)
    # Kept by the database, never taken from an editor. file_trigger_since: when the `file` trigger was added, its
    # filters last changed or the agent was last enabled (the schema's trigger keeps it): files that arrived before
    # take no runs of it
    file_trigger_since: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    updated_by: str | None = None

    @field_validator("display_name", "transform_title")
    @classmethod
    def _not_blank(cls, value: str | None) -> str | None:
        if value is None:
            return value
        if not value.strip():
            raise ValueError("must not be blank")
        return value

    @model_validator(mode="after")
    def _check(self) -> "AgentDefinition":
        problems = definition_problems(self)
        if problems:
            raise DefinitionError(problems)
        return self

    @property
    def single_shot(self) -> bool:
        """No tools: one structured-output call (or one per chunk)."""
        return not self.toolsets

    def allowed_tools(self) -> set[tuple[str, str]]:
        """The (server, tool) pairs of its toolsets: what its model is offered."""
        return {(entry.server, tool) for entry in self.toolsets for tool in entry.tools}

    def handler_tools(self) -> set[tuple[str, str]]:
        """The (server, tool) pairs its output handler writes with (common.agent_policy.HANDLER_TOOLS): web-api allows
        them for its runs' tokens, under its write_policy; its model is never offered them."""
        return {(NEMESIS_SERVER, tool) for tool in agent_policy.handler_tools(self.output_handler)}


def parse_definition(data: dict[str, Any]) -> AgentDefinition:
    """DATA as a definition; DefinitionError listing every problem (field errors and the checks below) otherwise."""
    try:
        return AgentDefinition.model_validate(data)
    except ValidationError as e:
        problems: list[str] = []
        for error in e.errors():
            cause = error.get("ctx", {}).get("error")
            if isinstance(cause, DefinitionError):
                problems.extend(cause.problems)
            else:
                where = ".".join(str(part) for part in error["loc"])
                problems.append(f"{where}: {error['msg']}" if where else error["msg"])
        raise DefinitionError(problems) from None


def definition_problems(defn: AgentDefinition) -> list[str]:
    """Every reason DEFN can't be saved (empty: it can)."""
    problems: list[str] = []

    # Whoever a run acts as holds it in the run's project: a tool permission (a system permission names no project)
    if tool_of(defn.run_permission) is None:
        problems.append(
            f"run_permission {defn.run_permission!r} is not a tool permission (such as "
            f"{Permission.ASSISTANTS_RUN_ANALYSIS.value})"
        )

    # Hooks: known names, and only the generic ones for a UI-defined agent (its definition can't carry code)
    for kind, name, registry, generic in (
        ("input_builder", defn.input_builder, hooks.INPUT_BUILDERS, hooks.GENERIC_INPUT_BUILDERS),
        ("output_handler", defn.output_handler, hooks.OUTPUT_HANDLERS, hooks.GENERIC_OUTPUT_HANDLERS),
    ):
        if name not in registry:
            problems.append(f"{kind} {name!r} is not a known hook")
        elif not defn.builtin and name not in generic:
            problems.append(f"{kind} {name!r} is for built-in agents only (choose one of {sorted(generic)})")

    # Tools: known servers and tools, each once, and a policy for each write tool
    servers_seen: set[str] = set()
    write_tools: set[str] = set()
    for entry in defn.toolsets:
        catalog = MCP_SERVERS.get(entry.server)
        if catalog is None:
            problems.append(f"MCP server {entry.server!r} is not known (known: {sorted(MCP_SERVERS)})")
            continue
        if entry.server in servers_seen:
            problems.append(f"MCP server {entry.server!r} is listed twice")
        servers_seen.add(entry.server)
        if len(set(entry.tools)) != len(entry.tools):
            problems.append(f"a tool of {entry.server!r} is listed twice")
        for tool in entry.tools:
            kind = catalog.get(tool)
            if kind is None:
                problems.append(f"{entry.server!r} has no tool {tool!r} (tools are named one by one, no wildcards)")
            elif kind == "W":
                write_tools.add(tool)
    for tool in sorted(write_tools - set(defn.write_policy)):
        problems.append(f"write tool {tool!r} has no write_policy (auto, approve or deny)")
    # The output handler writes through MCP tools of its own: each needs a policy too
    handler_writes = {tool for _, tool in defn.handler_tools()}
    for tool in sorted(handler_writes - write_tools - set(defn.write_policy)):
        problems.append(
            f"the {defn.output_handler} output_handler writes with {tool!r}, which has no write_policy (auto, approve "
            "or deny)"
        )
    for tool in sorted(set(defn.write_policy) - write_tools - handler_writes):
        problems.append(
            f"write_policy names {tool!r}, which is not a write tool in the allowlist or one its output_handler "
            "writes with"
        )

    if defn.output_schema is not None:
        problems.extend(_schema_problems(defn.output_schema))
    if defn.output_handler == "transform" and defn.input_kind is not InputKind.OBJECT_ID:
        problems.append("the transform output_handler attaches the output to a file: input_kind must be 'object_id'")
    if (defn.transform_type or defn.transform_title) and defn.output_handler != "transform":
        problems.append("transform_type and transform_title are for the transform output_handler")

    trigger_types = [t.type for t in defn.triggers]
    if len(set(trigger_types)) != len(trigger_types):
        problems.append("a trigger type is listed twice")
    needing = sorted(SERVICE_ACCOUNT_TRIGGERS & set(trigger_types))
    if needing and not defn.service_account:
        problems.append(f"a {' or '.join(needing)} trigger needs a service_account to act as")
    for trigger_type in sorted(NOT_BUILT_TRIGGERS & set(trigger_types)):
        problems.append(f"the {trigger_type} trigger is not built yet (see {NOT_BUILT_DOCS})")
    for trigger in defn.triggers:
        if isinstance(trigger, FileTrigger):
            problems.extend(file_trigger_problems(trigger))
            if defn.input_kind is not InputKind.OBJECT_ID:
                problems.append("a file trigger starts runs on files: input_kind must be 'object_id'")

    if defn.name == CHATBOT:
        problems.extend(chatbot_problems(defn))
    elif defn.limits.max_context_tokens is not None:
        problems.append(f"limits.max_context_tokens is for the {CHATBOT} only")

    unknown = placeholders(defn.prompt_template) - PLACEHOLDERS[defn.input_kind]
    if unknown:
        allowed = ", ".join(f"{{{p}}}" for p in sorted(PLACEHOLDERS[defn.input_kind]))
        problems.append(
            f"prompt_template uses {', '.join(f'{{{p}}}' for p in sorted(unknown))}, which input_kind "
            f"{defn.input_kind.value!r} doesn't fill (it fills {allowed})"
        )
    return problems


def chatbot_problems(defn: AgentDefinition) -> list[str]:
    """Why DEFN, the chatbot's definition, can't be saved: it is read-only (D5.1), so its toolsets may name read tools
    only (run_agent and every other write tool are refused, whatever the editor sends) and it has no write policy, no
    output handler, input builder, output schema or chunking (a chat turn's answer is free text, shown to the user and
    stored with the chat), and no trigger or service account (it runs only from a chat, as the person chatting)."""
    problems: list[str] = []
    writes = sorted(tool for server, tool in defn.allowed_tools() if agent_policy.tool_kind(server, tool) == "W")
    if writes:
        problems.append(f"the {CHATBOT} is read-only: its toolsets may not name the write tools {', '.join(writes)}")
    if defn.write_policy:
        problems.append(f"the {CHATBOT} is read-only: it has no write_policy")
    if defn.output_handler != "none" or defn.input_builder != "none":
        problems.append(f"the {CHATBOT} takes no input_builder or output_handler (both 'none')")
    if defn.output_schema is not None:
        problems.append(f"the {CHATBOT} answers in free text: no output_schema")
    if defn.chunking.mode != "none":
        problems.append(f"the {CHATBOT} does not chunk its input")
    if defn.triggers:
        problems.append(f"the {CHATBOT} runs only from a chat: no triggers")
    if defn.service_account is not None:
        problems.append(f"the {CHATBOT} acts as the person chatting: no service_account")
    if defn.input_kind is not InputKind.TEXT:
        problems.append(f"the {CHATBOT}'s input_kind is 'text' (each turn is the user's message)")
    if defn.prompt_template.strip():
        problems.append(f"the {CHATBOT} has no prompt_template (each turn is the user's message)")
    return problems


FILE_TRIGGER_NEEDS_A_FILTER = (
    "a file trigger needs at least one filter: mime_types, extensions or tags (has_findings alone matches too many "
    "files)"
)


def file_trigger_problems(trigger: FileTrigger) -> list[str]:
    """Why TRIGGER can't be saved: it must name at least one filter of mime_types, extensions or tags (has_findings
    alone would match nearly every file)."""
    if not (trigger.mime_types or trigger.extensions or trigger.tags):
        return [FILE_TRIGGER_NEEDS_A_FILTER]
    return []


def _schema_problems(schema: dict[str, Any]) -> list[str]:
    """The output schema must be a valid JSON Schema for an object (a structured output is one)."""
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as e:
        return [f"output_schema is not a valid JSON Schema: {e.message}"]
    if schema.get("type") != "object":
        return ['output_schema must describe an object ("type": "object")']
    return []


# --- what a definition means, with the defaults filled in ---


def receives_untrusted_content(defn: AgentDefinition) -> bool:
    """Whether the agent receives file-derived content (D12): a content-returning tool in its allowlist, or an input
    builder (every builder but `none` hands it text from files or findings). common.agent_policy's rule, which
    web-api applies too."""
    return agent_policy.receives_untrusted_content(input_builder=defn.input_builder, tools=defn.allowed_tools())


def effective_write_policy(defn: AgentDefinition) -> dict[str, WritePolicy]:
    """The policy each write tool in the allowlist or of its output handler gets (plan §9). For an agent that receives
    file-derived content, `auto` on any write but tag_file and add_transform becomes `approve`, unless
    allow_auto_after_untrusted_read is set. A write tool with no policy is `deny` (validation refuses that, so it is
    only for safety). The same function web-api's MCP server applies to the agent's calls (common.agent_policy)."""
    return agent_policy.effective_write_policy(
        tools=defn.allowed_tools() | defn.handler_tools(),
        write_policy=defn.write_policy,
        input_builder=defn.input_builder,
        allow_auto_after_untrusted_read=defn.allow_auto_after_untrusted_read,
    )


def for_test_run(defn: AgentDefinition) -> AgentDefinition:
    """DEFN (an editor's draft, checked) as a test run's snapshot: as the agent would run, except that no write runs
    without a person's approval. Each write tool of its allowlist and of its output handler keeps DEFN's policy, `auto`
    becoming `approve` (`deny`, or none, stays `deny`: not offered, refused); the untrusted-read override off (moot:
    nothing is `auto`), and no pause. web-api applies the same rule to a test run's calls
    (common.agent_policy.policy_of_test_run) from this snapshot, never from a stored definition of the same name."""
    held = agent_policy.held_write_policy(
        tools=defn.allowed_tools() | defn.handler_tools(), write_policy=defn.write_policy
    )
    return parse_definition(
        {
            **defn.model_dump(),
            "write_policy": {tool: policy.value for tool, policy in held.items()},
            "allow_auto_after_untrusted_read": False,
            "paused_reason": None,
        }
    )


def effective_limits(defn: AgentDefinition, settings: RuntimeSettings) -> EffectiveLimits:
    """DEFN's limits over the runtime's defaults: a single-shot agent's or a tool loop's."""
    lim = defn.limits
    if defn.single_shot:
        requests, timeout, tool_calls = (
            settings.agent_single_shot_max_requests,
            settings.agent_single_shot_timeout_seconds,
            None,
        )
    else:
        requests, timeout, tool_calls = (
            settings.agent_tool_loop_max_requests,
            settings.agent_tool_loop_timeout_seconds,
            settings.agent_tool_loop_max_tool_calls,
        )
    return EffectiveLimits(
        max_attempts=lim.max_attempts or settings.agent_max_attempts,
        max_requests=lim.max_requests or requests,
        max_total_tokens=lim.max_total_tokens or settings.agent_max_total_tokens,
        max_tool_calls=lim.max_tool_calls or tool_calls,
        timeout_seconds=lim.timeout_seconds or timeout,
        max_concurrent_runs=lim.max_concurrent_runs or settings.agent_max_concurrent_runs,
        max_runs_per_hour=lim.max_runs_per_hour or settings.agent_max_runs_per_hour,
    )


def effective_budget(defn: AgentDefinition, settings: RuntimeSettings) -> EffectiveBudget:
    return EffectiveBudget(
        max_budget=defn.budget.max_budget if defn.budget.max_budget is not None else settings.agent_max_budget,
        budget_duration=defn.budget.budget_duration or settings.agent_budget_duration,
    )


def duration_seconds(duration: str) -> int:
    """A budget period ("30d", "12h", ...) in seconds."""
    if not re.fullmatch(BUDGET_DURATION_PATTERN, duration):
        raise ValueError(f"Not a budget period: {duration!r}")
    return int(duration[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[duration[-1]]


# --- storage ---

# The columns a definition writes (created_at, updated_at and updated_by are kept by the functions below)
_JSON_COLUMNS = ("toolsets", "write_policy", "output_schema", "chunking", "triggers", "limits", "budget")
_COLUMNS = (
    "name",
    "display_name",
    "description",
    "service_account",
    "run_permission",
    "builtin",
    "enabled",
    "paused_reason",
    "system_prompt",
    "prompt_template",
    "model",
    "temperature",
    "max_output_tokens",
    "input_kind",
    "input_builder",
    "toolsets",
    "write_policy",
    "allow_auto_after_untrusted_read",
    "output_schema",
    "output_handler",
    "transform_type",
    "transform_title",
    "chunking",
    "triggers",
    "limits",
    "budget",
)
# An editor's save or a seed changes every column but these (resume and the breaker own paused_reason)
_KEPT_ON_WRITE = {"name", "builtin", "paused_reason"}


class DefinitionNotFound(LookupError):
    pass


class DefinitionExists(ValueError):
    pass


class AccountHasTokens(ValueError):
    """The definition names a service account that has active API tokens (plan D17): 409."""


def _values(defn: AgentDefinition) -> dict[str, Any]:
    data = defn.model_dump(mode="json", include=set(_COLUMNS))
    for column in _JSON_COLUMNS:
        if data[column] is not None:
            data[column] = Jsonb(data[column])
    return data


def from_row(row: dict[str, Any]) -> AgentDefinition:
    """A stored row as a definition (validated again: a row that no longer passes, e.g. one naming a tool web-api
    dropped, raises DefinitionError)."""
    return parse_definition(dict(row))


_COLS = sql.SQL(", ").join(sql.Identifier(c) for c in _COLUMNS)
_PARAMS = sql.SQL(", ").join(sql.Placeholder(c) for c in _COLUMNS)
_EDITABLE = [c for c in _COLUMNS if c not in _KEPT_ON_WRITE]
_SET_PARAMS = sql.SQL(", ").join(sql.SQL("{} = {}").format(sql.Identifier(c), sql.Placeholder(c)) for c in _EDITABLE)
_SET_EXCLUDED = sql.SQL(", ").join(sql.SQL("{0} = EXCLUDED.{0}").format(sql.Identifier(c)) for c in _EDITABLE)

_SELECT = sql.SQL("SELECT {}, file_trigger_since, created_at, updated_at, updated_by FROM agent_definitions").format(
    _COLS
)
_INSERT = sql.SQL("INSERT INTO agent_definitions ({}, updated_by) VALUES ({}, %(updated_by)s)").format(_COLS, _PARAMS)
_UPDATE = sql.SQL(
    "UPDATE agent_definitions SET {}, updated_at = CURRENT_TIMESTAMP, updated_by = %(updated_by)s "
    "WHERE name = %(name)s RETURNING name"
).format(_SET_PARAMS)
# A seed: inserted when missing; overwrites a built-in row nobody has edited; leaves every other row alone
_SEED = sql.SQL(
    "INSERT INTO agent_definitions ({}) VALUES ({}) ON CONFLICT (name) DO UPDATE SET {} "
    "WHERE agent_definitions.builtin AND agent_definitions.updated_by IS NULL "
    "RETURNING (xmax = 0) AS inserted"
).format(_COLS, _PARAMS, _SET_EXCLUDED)
_RESET = sql.SQL(
    "INSERT INTO agent_definitions ({}) VALUES ({}) ON CONFLICT (name) DO UPDATE SET {}, builtin = TRUE, "
    "updated_at = CURRENT_TIMESTAMP, updated_by = NULL"
).format(_COLS, _PARAMS, _SET_EXCLUDED)


async def load_row(conn: AsyncConnection, name: str) -> dict[str, Any] | None:
    """The stored row NAME as it is, unvalidated (for showing a row that no longer passes), or None."""
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(sql.SQL("{} WHERE name = %s").format(_SELECT), (name,))
        return await cur.fetchone()


async def load(conn: AsyncConnection, name: str) -> AgentDefinition | None:
    """The definition NAME, or None."""
    row = await load_row(conn, name)
    return from_row(row) if row else None


async def list_definitions(conn: AsyncConnection) -> list[AgentDefinition]:
    """Every definition, by name."""
    async with conn.cursor(row_factory=dict_row) as cur:
        await cur.execute(sql.SQL("{} ORDER BY name").format(_SELECT))
        rows = await cur.fetchall()
    return [from_row(row) for row in rows]


# --- an agent's service account takes no API tokens (plan D17, common.auth.agent_accounts) ---

_ACTIVE_TOKENS: LiteralString = (
    "SELECT count(*) FROM auth.api_tokens t JOIN auth.users u ON u.id = t.user_id "  # noqa: S608  (literal parts)
    "WHERE lower(u.username) = lower(%s) AND " + ACTIVE_TOKEN
)
# The schema's function (nemesis_agents may update no API token itself): the same accounts as AGENT_ACCOUNT_NAMES,
# service accounts only
_REVOKE_AGENT_ACCOUNT_TOKENS: LiteralString = "SELECT username, token_id FROM agents.revoke_agent_account_tokens()"


async def _refuse_account_with_tokens(cur: Any, service_account: str | None) -> None:
    """AccountHasTokens when SERVICE_ACCOUNT has active API tokens. Takes the lock web-api's token creation takes, so
    no token is created for the account until the caller's transaction ends."""
    if service_account is None:
        return
    await cur.execute(AGENT_ACCOUNTS_LOCK)
    await cur.execute(_ACTIVE_TOKENS, (service_account,))
    row = await cur.fetchone()
    if row and row[0]:
        raise AccountHasTokens(
            f"{service_account} has active API tokens, and the service account an agent acts as can't have any: "
            "revoke them under Settings > Accounts, or name another service account"
        )


async def revoke_agent_account_tokens(conn: AsyncConnection) -> list[tuple[str, UUID]]:
    """Revoke the active API tokens of every agent's service account (every service account a definition names, and
    triage-agent), as a revocation in the web interface does (revoked_at), through the schema's
    agents.revoke_agent_account_tokens(). Returns (username, token id) for each."""
    async with conn.transaction():
        await conn.execute(AGENT_ACCOUNTS_LOCK)
        cur = await conn.execute(_REVOKE_AGENT_ACCOUNT_TOKENS)
        return [(row[0], row[1]) for row in await cur.fetchall()]


async def create(conn: AsyncConnection, defn: AgentDefinition, *, username: str) -> AgentDefinition:
    """Save a new, UI-defined definition (never built-in), edited by USERNAME. DefinitionExists if the name is
    taken; DefinitionError if it doesn't pass as a UI-defined one; AccountHasTokens if its service account has active
    API tokens."""
    defn = parse_definition({**defn.model_dump(), "builtin": False, "paused_reason": None})
    async with conn.transaction():
        async with conn.cursor() as cur:
            await _refuse_account_with_tokens(cur, defn.service_account)
            await cur.execute("SELECT 1 FROM agent_definitions WHERE name = %s FOR UPDATE", (defn.name,))
            if await cur.fetchone():
                raise DefinitionExists(f"An agent named {defn.name!r} exists")
            await cur.execute(_INSERT, {**_values(defn), "updated_by": username})
    saved = await load(conn, defn.name)
    assert saved is not None
    return saved


async def update(conn: AsyncConnection, defn: AgentDefinition, *, username: str) -> AgentDefinition:
    """Save DEFN over the stored row of its name, edited by USERNAME (so a built-in row stops taking its seed).
    Whether the row is built-in, and why it is paused, are kept. DefinitionNotFound if there is none; AccountHasTokens
    if its service account has active API tokens."""
    async with conn.transaction():
        async with conn.cursor() as cur:
            await _refuse_account_with_tokens(cur, defn.service_account)
            await cur.execute("SELECT builtin FROM agent_definitions WHERE name = %s FOR UPDATE", (defn.name,))
            row = await cur.fetchone()
            if row is None:
                raise DefinitionNotFound(defn.name)
            # Checked as what it is stored as: a UI-defined row can't take a built-in agent's hook
            defn = parse_definition({**defn.model_dump(), "builtin": row[0]})
            await cur.execute(_UPDATE, {**_values(defn), "updated_by": username})
    saved = await load(conn, defn.name)
    assert saved is not None
    return saved


async def delete(conn: AsyncConnection, name: str) -> bool:
    """Delete the definition NAME; whether there was one. Its runs keep their snapshots. A deleted built-in comes
    back from its seed at the next start."""
    async with conn.transaction():
        cur = await conn.execute("DELETE FROM agent_definitions WHERE name = %s", (name,))
        return cur.rowcount > 0


def _seed_values(seed: AgentDefinition) -> dict[str, Any]:
    return _values(parse_definition({**seed.model_dump(), "builtin": True, "paused_reason": None}))


async def reset_to_default(conn: AsyncConnection, name: str, seeds: Iterable[AgentDefinition]) -> AgentDefinition:
    """Restore the built-in NAME to its seed and mark it unedited (updated_by NULL), so it follows the seed again.
    DefinitionNotFound when NAME has no seed. Why it is paused is kept."""
    seed = next((s for s in seeds if s.name == name), None)
    if seed is None:
        raise DefinitionNotFound(f"{name!r} is not a built-in agent")
    async with conn.transaction():
        await conn.execute(_RESET, _seed_values(seed))
    saved = await load(conn, name)
    assert saved is not None
    return saved


async def seed_builtins(conn: AsyncConnection, seeds: Iterable[AgentDefinition]) -> dict[str, list[str]]:
    """Write the built-in definitions SEEDS: insert the missing ones, overwrite built-in rows nobody has edited, and
    leave edited rows (and any non-built-in row of the same name) alone. Serialized across replicas by an advisory
    lock. Returns the names {"inserted": [...], "updated": [...], "kept": [...]}."""
    result: dict[str, list[str]] = {"inserted": [], "updated": [], "kept": []}
    async with conn.transaction():
        await conn.execute(_SEED_LOCK)
        for seed in seeds:
            cur = await conn.execute(_SEED, _seed_values(seed))
            row = await cur.fetchone()
            key = "kept" if row is None else "inserted" if row[0] else "updated"
            result[key].append(seed.name)
    return result


def load_seed_files(directory: Path = BUILTIN_DIR) -> list[AgentDefinition]:
    """The built-in definitions in DIRECTORY's *.yaml files, one per file, named like the file. Raises
    DefinitionError (or ValueError) for a file that isn't a valid definition, naming the file."""
    seeds = []
    for path in sorted(directory.glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{path.name}: expected a mapping of definition fields")
        data.setdefault("name", path.stem)
        if data["name"] != path.stem:
            raise ValueError(f"{path.name}: name {data['name']!r} doesn't match the file name")
        try:
            seeds.append(parse_definition({**data, "builtin": True}))
        except ValueError as e:
            raise ValueError(f"{path.name}: {e}") from e
    return seeds


# The built-in agents' own hooks and output types, registered before any built-in definition is checked
from agents.builtin import hooks as _builtin_hooks  # noqa: E402, F401
