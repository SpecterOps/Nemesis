"""get_action: what became of one of the caller's own writes (MCP write tools answer `pending_approval` with an
action_id when a write waits for a person).

Registered only while write tools are enabled (policy.TOOLS: with_writes). Reads through actions.own_action, which
finds only the caller's own action (same user; for an agent run, the same agent too) in a project the caller can
reach now: anything else is "not found", whoever's it is.

What the action holds (its summary, arguments, note, result and error) was written by a model, taken from files or
typed by an approver: it goes inside the data block, never into the header. Secret arguments are masked.
"""

import asyncio
import json
from collections.abc import Awaitable, Callable, Mapping
from typing import Annotated, Any

from pydantic import Field
from web_api.mcp import actions
from web_api.mcp.caller import current_caller
from web_api.mcp.formatting import cell, render
from web_api.mcp.server import NemesisMcp
from web_api.mcp.tools import agents, decompile, enrichment

from mcp.server.mcpserver.exceptions import ToolError

# tool name -> what its downstream_ref points at, now (a workflow's state, an agent run's outcome):
# a write tool that starts work adds its resolver here. A resolver reads as the caller and never raises for a
# reference that is gone (it says so).
DOWNSTREAM: dict[str, Callable[[Mapping[str, Any]], Awaitable[Mapping[str, Any]]]] = {
    "run_enrichment": enrichment.workflow_state,  # the workflow's state, from the workflows table
    "start_decompile": decompile.downstream,  # the status of the run's decompiler:<name> transform
    "run_agent": agents.run_state,  # the agent run: status, attempts, usage, output or error, the actions it made
}

# Parts of a tool's stored result that its downstream section shows as they are now: left out of `result` when the
# section has them, so a run's output is not shown twice (run_agent stores the output it waited for)
SHOWN_DOWNSTREAM: dict[str, tuple[str, ...]] = {
    "run_agent": ("status", "done", "error_kind", "error", "usage", "output")
}


def _what_next(action: actions.Action) -> str | None:
    if action.content_expired:
        return (
            "Its details expired: the arguments, summary, note, result and error were removed after the retention "
            "period. Its status, tool and times are kept."
        )
    if action.waiting:
        return "Waiting for a person to approve or reject it; call get_action again later."
    if action.running:
        return "Approved and running; call get_action again shortly."
    if action.status == actions.ActionStatus.AWAITING_UPLOAD:
        return "Waiting for the upload its tool asked for: PUT the content to the upload_url it returned."
    return None


async def get_action(
    action_id: Annotated[int, Field(ge=1, description="The action_id a write tool returned")],
) -> str:
    caller = current_caller()
    await actions.expire_and_publish()
    action = await asyncio.to_thread(actions.own_action, caller, action_id)
    if action is None:
        raise ToolError(f"No action {action_id} of yours was found.")
    data: dict[str, Any] = {"project_id": str(action.project_id)}
    if not action.content_expired:  # a stripped action keeps only a placeholder summary and no arguments
        data["summary"] = action.summary
        data["arguments"] = actions.shown_arguments(action.tool_name, action.arguments)
    if action.decided_by is not None:
        data["decided_by"] = action.decided_by
    if action.decision_note is not None:
        data["decision_note"] = action.decision_note
    downstream: Mapping[str, Any] | None = None
    resolver = DOWNSTREAM.get(action.tool_name)
    if action.downstream_ref is not None and resolver is not None:
        downstream = await resolver(action.downstream_ref)
    if action.result is not None:
        result = action.result
        if downstream is not None and "status" in downstream and isinstance(result, dict):
            result = {k: v for k, v in result.items() if k not in SHOWN_DOWNSTREAM.get(action.tool_name, ())}
        data["result"] = result
    if action.error is not None:
        data["error"] = action.error
    if downstream is not None:
        data["downstream"] = downstream
    meta = {
        "action_id": action.id,
        "tool": action.tool_name,
        "status": "running" if action.running else action.status,
        "policy": action.policy,
        "created_at": cell(action.created_at),
        # A pending action's decision deadline; an upload's (add_transform) deadline for the PUT
        "expires_at": cell(action.expires_at)
        if action.status in (actions.ActionStatus.PENDING, actions.ActionStatus.AWAITING_UPLOAD)
        else None,
        "decided_at": cell(action.decided_at),
        "executed_at": cell(action.executed_at),
        "content_expired_at": cell(action.content_expired_at),
    }
    next_step = _what_next(action)
    return render(
        meta,
        json.dumps(data, ensure_ascii=False, indent=1, default=str),
        notes=[next_step] if next_step else (),
    )


def register(server: NemesisMcp) -> None:
    server.add_tool(
        get_action,
        description=(
            "What became of one of your writes: a write tool that answered status pending_approval gave an "
            "action_id. Shows its status (pending, awaiting_upload, running, executed, failed, rejected, expired, "
            "denied), the decision and note, and the result or error; for run_agent, the run (status, usage, output "
            "or error) and the writes it made."
        ),
    )
