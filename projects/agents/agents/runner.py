"""The runner (plan §5): one code path for every agent. `Runner.execute(run) -> RunOutcome` is what the worker calls
for a claimed run (worker.Worker(execute=runner.execute)). It runs on the event loop (`agent.iter`), never in a thread.

An attempt, in order:
1. **Access (security).** The run's principal must be able to see what the run is about (run_access.py), before any
   builder reads anything. A refusal ends the run as `internal` with no model call and no retry.
2. **Input.** The definition's input builder (hooks.py) returns the prompt's values; what a builder returns is file
   text and is put in an untrusted-data field (untrusted.py); `prompt_template` is rendered with plain
   `{placeholders}` (a value is substituted literally and never formatted again, so braces in file text stay). A
   missing value is an error before the model call.
3. **Model.** `OpenAIChatModel` against LiteLLM (`LITELLM_API_URL`) with the agent's key (keys.py). The agent's system
   prompt is the untrusted-content preamble and then the definition's.
3a. **Tools** (a definition with toolsets; a single-shot agent offers its model none). A delegated token is
   minted for the attempt (toolsets.mint_run_token, living the effective timeout plus a margin) and the agent gets
   web-api's MCP server (NEMESIS_MCP_URL) with it as the bearer, offering only the definition's allowlist
   (toolsets.RunTools). web-api applies the allowlist, the principal's permissions and the write policy itself; an
   allowlisted tool it does not offer is noted in `usage` and the run goes on without it. Every call is recorded in
   `tool_calls`, in order (masked arguments, ids, result size, a write's status and action_id, or the error). A
   tool error goes back to the model and counts toward `max_tool_calls`; a write that returns `pending_approval` is
   a success. web-api refusing the token (401, or 403: the run is no longer running, its agent was disabled or
   paused, agents were paused, the assistants were switched off, ...) stops the run as `tool`, unless the run was
   cancelled or its lease lost (then nothing is written); the server unreachable is `transient`, unless the attempt
   had already made a write (executed, queued, awaiting its upload, or sent with no answer): a retry would make it
   again, so the run ends as `tool`; web-api's approval queue being full for the agent is `limit`.
4. **Limits.** `UsageLimits` (shared by every call of the attempt: requests, total tokens, tool calls) and the
   timeout; between steps the runner asks `runs.still_mine` and stops when the run was cancelled or its lease lost
   (a step already in flight finishes first), without writing anything.
5. **Output.** `output_schema` is the output type (`StructuredDict`, checked against the schema), a Pydantic class a
   built-in registered by name, or free text for no schema. Input longer than one call is split per `chunking`.
6. **Handler.** The definition's output handler writes what the output means, through web-api's MCP write tools as the
   run's principal (toolsets.HandlerTools: the tools common.agent_policy.HANDLER_TOOLS names for the handler, which
   web-api allows for the run's token and the model is never offered). For a handler with tools a token is minted
   and the server asked, before the input is built, whether it offers them: when it doesn't (a missing permission,
   a `deny` policy) the run ends as `tool` with no model call. The builder may write with them
   too (the triage builder's consensus and no-summary rows). Their calls are recorded in `tool_calls` with
   `"by": "handler"`; a write answered `pending_approval` is a success. A failure in the handler ends the run as
   `tool` and is not retried (the model calls are not made again), except a full approval queue, which is `limit`;
   web-api refusing the token ends it as `tool` (or writes nothing when the run was cancelled).
"""

import json
import re
from collections.abc import Callable
from dataclasses import replace
from typing import Any, Protocol

import httpx
import structlog
from agents import hooks, limits, runs
from agents.definitions import PLACEHOLDERS, AgentDefinition, effective_limits
from agents.helpers import CostMeter
from agents.hooks import OUTPUT_TYPE_KEY, HookContext, InputError, NothingToDo
from agents.logger import set_agent_metadata
from agents.model_manager import ModelManager
from agents.run_access import RunRefused, check_run_access
from agents.settings import RuntimeSettings
from agents.toolsets import HandlerTools, RunTools, ToolsRefused, mint_run_token
from agents.untrusted import PREAMBLE, data_block
from agents.worker import ClaimedRun, Connect, RunOutcome
from common.agent_policy import NEMESIS_SERVER, handler_tools
from jsonschema.validators import Draft202012Validator
from pydantic import BaseModel
from pydantic_ai import Agent, ModelRetry, StructuredDict
from pydantic_ai.exceptions import UsageLimitExceeded
from pydantic_ai.models import Model
from pydantic_ai.settings import ModelSettings
from pydantic_ai.usage import RunUsage

logger = structlog.get_logger(module=__name__)

UNOFFERED_NOTE = "Tools in the allowlist that the MCP server did not offer this run (it went on without them): {tools}"

# What a map_reduce run's last call is told. The parts' results are model output derived from file text, so they go
# in untrusted-data fields too
COMBINE_PROMPT = (
    "The text was too long for one request, so it was processed in {n} consecutive parts, and the result of each "
    "part is given below in order. Combine them into one result for the whole text, in the same format as each "
    "part's result and following the same instructions as before. Do not mention that the text was processed in "
    "parts."
)

_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_PARAGRAPH_BREAK = "\n\n"


class ModelKeys(Protocol):
    """keys.AgentKeys: the LiteLLM key for an agent's model calls."""

    async def key_for(self, defn: AgentDefinition) -> str: ...


# (api key, LiteLLM model alias, a meter to add the calls' reported cost to) -> the model. Tests pass a fake one.
ModelFactory = Callable[[str, str, CostMeter], Model]


def default_model_factory(api_key: str, model_name: str, meter: CostMeter) -> Model:
    return ModelManager.build_model(api_key, model_name, cost_meter=meter)


class LostRun(Exception):  # noqa: N818  (not an error to report: the run was cancelled or taken over)
    """The run was cancelled, or this worker no longer holds its lease: the runner stops and writes nothing."""


class _Attempt:
    """What one attempt accumulates, so a failure still reports what was spent."""

    def __init__(self) -> None:
        self.usage = RunUsage()
        self.meter = CostMeter()
        self.tool_calls: list[dict[str, Any]] = []
        self.notes: list[str] = []
        self.unavailable_tools: list[str] = []
        self.output: Any = None  # the model's output once there is one, kept if the handler then fails

    def usage_dict(self) -> dict[str, Any]:
        u = self.usage
        data: dict[str, Any] = {
            "requests": u.requests,
            "input_tokens": u.input_tokens,
            "output_tokens": u.output_tokens,
            "total_tokens": u.total_tokens,
            "tool_calls": u.tool_calls,
        }
        if self.meter.total is not None:
            data["cost"] = self.meter.total
        if self.notes:
            data["notes"] = list(self.notes)
        if self.unavailable_tools:
            data["unavailable_tools"] = list(self.unavailable_tools)
        return data


# --- rendering and chunking (pure) ---


def split_text(text: str, size: int) -> list[str]:
    """TEXT in pieces of at most SIZE characters, cut at paragraph boundaries (blank lines); a paragraph longer than
    SIZE is cut into SIZE-character pieces. Joining the pieces with a blank line gives the text back (a cut paragraph
    excepted: its pieces joined with nothing)."""
    pieces: list[str] = []
    current = ""
    for paragraph in text.split(_PARAGRAPH_BREAK):
        if len(paragraph) > size:
            if current:
                pieces.append(current)
                current = ""
            cuts = [paragraph[i : i + size] for i in range(0, len(paragraph), size)]
            pieces.extend(cuts[:-1])
            current = cuts[-1]
            continue
        if not current:
            current = paragraph
        elif len(current) + len(_PARAGRAPH_BREAK) + len(paragraph) <= size:
            current += _PARAGRAPH_BREAK + paragraph
        else:
            pieces.append(current)
            current = paragraph
    if current:
        pieces.append(current)
    return pieces


def render_template(template: str, values: dict[str, str]) -> str:
    """TEMPLATE with each `{name}` replaced by values[name], in one pass: a value is inserted literally and never
    scanned again, and other braces stay as they are. InputError for a name with no value."""
    missing = sorted({name for name in _PLACEHOLDER.findall(template) if name not in values})
    if missing:
        raise InputError(
            f"The prompt_template uses {', '.join('{' + m + '}' for m in missing)}, which this run has no value for"
        )
    return _PLACEHOLDER.sub(lambda m: values[m.group(1)], template)


def _as_text(value: Any) -> str:
    return value if isinstance(value, str) else json.dumps(value, indent=2, default=str)


def merge_outputs(outputs: list[Any]) -> Any:
    """The outputs of a `map` run's pieces, in order, as one: free text joined with a blank line; structured outputs
    key by key (text joined, lists concatenated, anything else from the last piece)."""
    if len(outputs) == 1:
        return outputs[0]
    if all(isinstance(o, str) for o in outputs):
        return _PARAGRAPH_BREAK.join(outputs)
    if all(isinstance(o, dict) for o in outputs):
        merged: dict[str, Any] = {}
        for key in dict.fromkeys(k for o in outputs for k in o):
            values = [o[key] for o in outputs if key in o]
            if all(isinstance(v, str) for v in values):
                merged[key] = _PARAGRAPH_BREAK.join(values)
            elif all(isinstance(v, list) for v in values):
                merged[key] = [item for v in values for item in v]
            else:
                merged[key] = values[-1]
        return merged
    return outputs  # mixed shapes (not expected from one agent): keep them apart


# --- the runner ---


class Runner:
    """Builds and runs one attempt of a claimed run. One per runtime; `execute` is the worker's."""

    def __init__(
        self,
        connect: Connect,
        settings: RuntimeSettings,
        keys: ModelKeys,
        ctx: HookContext,
        *,
        model_factory: ModelFactory = default_model_factory,
        mcp_transport: httpx.AsyncBaseTransport | None = None,
    ):
        self.connect = connect
        self.settings = settings
        self.keys = keys
        self.ctx = ctx
        self.model_factory = model_factory
        self.mcp_transport = mcp_transport  # the MCP server's HTTP transport (tests); None: the network

    async def execute(self, run: ClaimedRun) -> RunOutcome:
        """One attempt of RUN as a RunOutcome (the worker records it). A failure is classified by limits.classify; a
        run that was cancelled or lost stops with an outcome the worker can't write."""
        attempt = _Attempt()
        try:
            output = await self._execute(run, attempt)
        except NothingToDo as e:
            records = [*attempt.tool_calls, *([e.record] if e.record else [])]
            return RunOutcome(runs.SKIPPED, error=str(e), usage=attempt.usage_dict(), tool_calls=records)
        except RunRefused as e:
            logger.warning("Agent run refused by its access check", run_id=run.id, agent=run.agent_name)
            outcome = self._failed(attempt, limits.INTERNAL, str(e))
            outcome.refused = True
            return outcome
        except InputError as e:
            logger.warning("Agent run can't be built", run_id=run.id, agent=run.agent_name, error=type(e).__name__)
            return self._failed(attempt, limits.INTERNAL, str(e))
        except LostRun:
            logger.info("Agent run stopped: cancelled or no longer held", run_id=run.id, agent=run.agent_name)
            return self._failed(attempt, limits.INTERNAL, "The run was cancelled or its lease was lost")
        except Exception as e:  # CancelledError (shutdown) is not an Exception: it propagates
            if not isinstance(e, limits.ToolFailed | limits.RunTimedOut):
                logger.warning("Agent run failed", run_id=run.id, agent=run.agent_name, error=type(e).__name__)
            return RunOutcome.from_failure(
                limits.classify(e), output=attempt.output, usage=attempt.usage_dict(), tool_calls=attempt.tool_calls
            )
        return RunOutcome(runs.SUCCEEDED, output=output, usage=attempt.usage_dict(), tool_calls=attempt.tool_calls)

    async def on_final(self, run: ClaimedRun, outcome: RunOutcome) -> None:
        """The worker's hook once RUN has ended for good: a failed (or budget-refused) run of an agent whose output
        handler has a failure handler (hooks.FAILURE_HANDLERS) gets it, unless the access check refused the run (its
        principal may not touch what the run is about) or the run is a test run (an editor's draft writes nothing
        without a person's approval, and a failure handler writes directly). A failure here is logged; the run's end
        is already written."""
        if (
            outcome.status not in (runs.FAILED, runs.BUDGET_EXCEEDED)
            or outcome.refused
            or run.trigger_type == runs.TEST
        ):
            return
        handler = hooks.FAILURE_HANDLERS.get(run.definition.output_handler)
        if handler is None:
            return
        try:
            await handler(run, outcome, self.ctx)
        except Exception:
            logger.exception("An agent's failure handler failed", run_id=run.id, agent=run.agent_name)

    def _failed(self, attempt: _Attempt, kind: str, message: str) -> RunOutcome:
        return RunOutcome(
            runs.FAILED, error_kind=kind, error=message, usage=attempt.usage_dict(), tool_calls=attempt.tool_calls
        )

    async def _execute(self, run: ClaimedRun, attempt: _Attempt) -> Any:
        defn = run.definition
        lim = effective_limits(defn, self.settings)

        # 1. The principal may see what the run is about, before anything is read
        async with self.connect() as conn:
            await check_run_access(conn, run)

        builder = hooks.INPUT_BUILDERS.get(defn.input_builder)
        handler = hooks.OUTPUT_HANDLERS.get(defn.output_handler)
        if builder is None or handler is None:
            raise InputError(f"Unknown hook: {defn.input_builder!r} or {defn.output_handler!r}")
        if hooks.is_placeholder(handler):
            raise InputError(f"The output_handler {defn.output_handler!r} is not implemented yet")
        output_type = self._output_type(defn)

        # The handler's write tools: a token for this attempt, and web-api asked whether it offers them, before
        # anything is spent (the builder may write with them too)
        writes = await self._handler_tools(run, attempt, lim.timeout_seconds)
        ctx = replace(self.ctx, tools=writes) if writes is not None else self.ctx
        if writes is not None:
            await self._writing(run, writes, writes.check())

        # 2. The input: values, the prompt (or the pieces of it), and the call count checked before any call
        built = await self._writing(run, writes, builder(run, ctx)) or {}
        values, wrapped = self._values(run, built)
        prompts, combine = self._prompts(defn, values, wrapped)
        calls = len(prompts) + (1 if combine else 0)
        if calls > lim.max_requests:
            raise UsageLimitExceeded(
                f"The input needs {calls} model calls ({len(prompts)} pieces{' and a combining call' if combine else ''}), "
                f"more than this agent's max_requests of {lim.max_requests}"
            )

        # 3. The model, the tools (a token for this attempt) and the agent
        api_key = await self.keys.key_for(defn)
        model = self.model_factory(api_key, defn.model, attempt.meter)
        tools = await self._tools(run, attempt, lim.timeout_seconds)
        agent = self._agent(defn, model, output_type, lim.max_requests, tools)
        usage_limits = limits.usage_limits(lim)

        # 4/5. The calls, within the timeout
        async def calls() -> Any:
            outputs = []
            for prompt in prompts:
                outputs.append(await self._call(run, agent, prompt, attempt, usage_limits))
            if combine and len(outputs) > 1:
                final = self._combine_prompt(outputs)
                return await self._call(run, agent, final, attempt, usage_limits)
            return merge_outputs(outputs)

        async def drive() -> Any:
            if tools is None:
                return await calls()
            try:
                async with tools.mcp:  # one MCP session for the attempt: its calls, and every piece's
                    missing = await tools.missing()
                    if missing:
                        attempt.unavailable_tools = missing
                        attempt.notes.append(UNOFFERED_NOTE.format(tools=", ".join(missing)))
                    return await calls()
            except LostRun:
                raise
            except Exception as e:
                if tools.refusal is None:
                    failure = limits.classify(e)
                    if failure.retryable and tools.writes_made:
                        # A retry starts the conversation again and would make the same writes again
                        raise limits.ToolFailed(
                            f"{failure.message}. Not retried: this attempt had already made a write "
                            f"({', '.join(dict.fromkeys(tools.writes_made))}), which a retry would repeat"
                        ) from e
                    raise
                # The token was refused: because the run was cancelled or taken over (write nothing), or because
                # the run may not call tools any more (its agent disabled or paused, the assistants switched off)
                await self._check_still_mine(run)
                raise limits.ToolFailed(tools.refusal.describe()) from (
                    e.__cause__ if isinstance(e, ToolsRefused) else e
                )

        output = await limits.run_with_timeout(drive(), lim.timeout_seconds)

        # 6. The handler, if this run is still ours
        attempt.output = output
        await self._check_still_mine(run)
        if defn.output_handler != "none":
            try:
                record = await self._writing(run, writes, handler(run, output, ctx))
            except (UsageLimitExceeded, limits.ToolFailed, LostRun):
                raise
            except Exception as e:
                raise limits.ToolFailed(f"The output_handler {defn.output_handler!r} failed: {e}") from e
            if record:
                attempt.tool_calls.append(record)
        return output

    async def _writing(self, run: ClaimedRun, writes: HandlerTools | None, step: Any) -> Any:
        """Await STEP (the handler's tools' check, the builder or the handler): web-api refusing the token ends the
        run as `tool` (ToolFailed), unless the run was cancelled or its lease lost (LostRun: nothing is written)."""
        try:
            return await step
        except ToolsRefused as e:
            await self._check_still_mine(run)
            refusal = writes.refusal if writes is not None else None
            raise limits.ToolFailed(refusal.describe() if refusal is not None else str(e)) from e

    async def _handler_tools(self, run: ClaimedRun, attempt: _Attempt, timeout_seconds: float) -> HandlerTools | None:
        """The write tools of the definition's output handler (common.agent_policy.HANDLER_TOOLS) for this attempt, on
        a token minted at their first use, recording their calls into the attempt's tool_calls; None for a handler
        that writes nothing."""
        allowed = handler_tools(run.definition.output_handler)
        if not allowed:
            return None

        async def mint() -> str:
            async with self.connect() as conn:
                return await mint_run_token(conn, run, timeout_seconds)

        return HandlerTools(
            self.settings.nemesis_mcp_url,
            mint,
            allowed,
            attempt.tool_calls,
            timeout_seconds=timeout_seconds,
            transport=self.mcp_transport,
        )

    # --- input ---

    def _values(self, run: ClaimedRun, built: dict[str, str]) -> tuple[dict[str, str], set[str]]:
        """The placeholder values: the run's input (its own keys the input kind fills), its ids, and the builder's
        (which win, and are file-derived: the keys to wrap in untrusted-data fields are returned with them)."""
        kind = run.definition.input_kind
        allowed = PLACEHOLDERS[kind]
        values = {key: _as_text(value) for key, value in run.input.items() if key in allowed and value is not None}
        identity = {
            "object_id": run.object_id,
            "finding_id": run.finding_id,
            "project": run.project_name,
        }
        values.update({k: str(v) for k, v in identity.items() if v is not None and k in allowed})
        wrapped = {key for key in built if key not in hooks.TRUSTED_VALUES}
        values.update({key: _as_text(value) for key, value in built.items()})
        return values, wrapped

    def _prompts(self, defn: AgentDefinition, values: dict[str, str], wrapped: set[str]) -> tuple[list[str], bool]:
        """The user prompt of each call (one per piece when the definition chunks) and whether a combining call
        follows."""
        mode = defn.chunking.mode
        chunk_key = next((k for k in ("content", "text") if k in values), None)
        if mode != "none":
            if chunk_key is None:
                raise InputError("The agent chunks its input, but this run has no text ({content} or {text}) to split")
            pieces = split_text(values[chunk_key], defn.chunking.chunk_chars)
            if not pieces:
                raise InputError("There is no text to process")
        else:
            pieces = [values[chunk_key]] if chunk_key else [""]
        prompts = []
        for piece in pieces:
            piece_values = {**values, **({chunk_key: piece} if chunk_key else {})}
            piece_values = {k: data_block(v) if k in wrapped else v for k, v in piece_values.items()}
            prompts.append(self._render(defn, piece_values, chunk_key))
        return prompts, mode == "map_reduce"

    @staticmethod
    def _render(defn: AgentDefinition, values: dict[str, str], chunk_key: str | None) -> str:
        if defn.prompt_template.strip():
            return render_template(defn.prompt_template, values)
        if chunk_key is None:
            raise InputError("The agent has no prompt_template and its input has no text to send")
        return values[chunk_key]

    @staticmethod
    def _combine_prompt(outputs: list[Any]) -> str:
        parts = [f"Part {i} of {len(outputs)}:\n{data_block(_as_text(o))}" for i, o in enumerate(outputs, 1)]
        return COMBINE_PROMPT.format(n=len(outputs)) + "\n\n" + "\n\n".join(parts)

    # --- the model call ---

    @staticmethod
    def _output_type(defn: AgentDefinition) -> Any:
        """The agent's output type: a registered Pydantic class (`x-nemesis-output-type` in its schema), a
        StructuredDict built from the JSON Schema, or `str` when it has none."""
        schema = defn.output_schema
        if schema is None:
            return str
        type_name = schema.get(OUTPUT_TYPE_KEY)
        if type_name is not None:
            cls = hooks.OUTPUT_TYPES.get(type_name)
            if cls is None:
                raise InputError(f"The output type {type_name!r} is not registered")
            return cls
        return StructuredDict(json.loads(json.dumps(schema)), name=defn.name.replace("-", "_"))

    async def _tools(self, run: ClaimedRun, attempt: _Attempt, timeout_seconds: float) -> RunTools | None:
        """The attempt's tools: None for a single-shot agent (no token is minted). Otherwise a token minted now for
        this attempt, and web-api's MCP server offering the definition's allowlist there, recording each call into
        the attempt's tool_calls. RunRefused when the principal can't have a token (the run ends as `internal`)."""
        defn = run.definition
        if defn.single_shot:
            return None
        servers = {entry.server for entry in defn.toolsets}
        if servers - {NEMESIS_SERVER}:
            raise InputError(f"No MCP server to connect to for {sorted(servers - {NEMESIS_SERVER})}")
        async with self.connect() as conn:
            token = await mint_run_token(conn, run, timeout_seconds)
        allowed = frozenset(tool for server, tool in defn.allowed_tools() if server == NEMESIS_SERVER)
        return RunTools(
            self.settings.nemesis_mcp_url,
            token,
            allowed,
            attempt.tool_calls,
            timeout_seconds=timeout_seconds,
            transport=self.mcp_transport,
        )

    def _agent(
        self, defn: AgentDefinition, model: Model, output_type: Any, max_requests: int, tools: RunTools | None = None
    ) -> Agent:
        settings = ModelSettings()
        if defn.temperature is not None:
            settings["temperature"] = defn.temperature
        if defn.max_output_tokens is not None:
            settings["max_tokens"] = defn.max_output_tokens
        # Output retries must leave room within max_requests, or a malformed output would end as a limit, not `model`
        agent = Agent(
            model=model,
            system_prompt=PREAMBLE + "\n" + defn.system_prompt,
            output_type=output_type,
            capabilities=ModelManager.instrumentation_capabilities(),
            retries=max(0, min(3, max_requests - 1)),
            model_settings=settings,
            toolsets=[tools.toolset] if tools is not None else None,
        )
        if (
            defn.output_schema is not None
            and output_type is not str
            and not (isinstance(output_type, type) and issubclass(output_type, BaseModel))
        ):
            validator = Draft202012Validator(defn.output_schema)

            @agent.output_validator
            def _matches_schema(output: Any) -> Any:  # StructuredDict checks only that it is an object
                errors = sorted(validator.iter_errors(output), key=lambda e: list(e.path))
                if errors:
                    raise ModelRetry(
                        "The output does not match the schema: " + "; ".join(e.message for e in errors[:5])
                    )
                return output

        return agent

    async def _call(self, run: ClaimedRun, agent: Agent, prompt: str, attempt: _Attempt, usage_limits: Any) -> Any:
        """One model call (a run's, or one piece's): its steps checked against the lease and cancellation."""
        await self._check_still_mine(run)
        set_agent_metadata(
            agent_name=run.agent_name,
            run_id=str(run.id),
            object_id=str(run.object_id) if run.object_id else None,
            finding_id=run.finding_id,
            tags=["agent-run"],
        )
        async with agent.iter(prompt, usage=attempt.usage, usage_limits=usage_limits) as agent_run:
            async for _node in agent_run:
                # The node yielded is the next step, not yet run: stopping here lets the step in flight finish first
                await self._check_still_mine(run)
            result = agent_run.result
        assert result is not None
        output = result.output
        return output.model_dump(mode="json") if isinstance(output, BaseModel) else output

    async def _check_still_mine(self, run: ClaimedRun) -> None:
        async with self.connect() as conn:
            if not await runs.still_mine(conn, run.id, run.worker_id):
                raise LostRun


__all__ = ["COMBINE_PROMPT", "LostRun", "Runner", "merge_outputs", "render_template", "split_text"]
