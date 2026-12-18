"""The approval queue's REST routes (`/mcp-actions`): people list, approve and reject MCP writes (docs/mcp.md).

Who sees what: every signed-in caller lists their own actions; in a project where they hold mcp:ApproveActions, also
other callers'. Either way only in the projects the caller can see for this request (their grants, their token's
project limit, the active project): an action anywhere else is "not found" (404), never 403.

Who decides: from a browser sign-in only (an API token, even the user's own, can't approve or reject: a client
holding one must not be able to approve its own queued writes), with the permission the action's tool needs in the
action's project, and the action is their own (self-approval is allowed) or they hold mcp:ApproveActions in that
project. Rejecting takes the same as approving. An action of a project that has ended can no longer be approved. A caller can't cancel their own action from a token either: they reject it from the web UI.

Arguments, summaries and notes are written by models, taken from files or typed by people: they are returned as JSON
fields, never put into a message. Secret arguments are masked.

Also here: `PUT /transform-uploads/{token}`, where a client sends the content of an add_transform call made with
upload=true. It is public (no bearer token): the single-use token in the URL is the authorization, and the action
says who asked (actions.receive_upload). Unknown, used and expired tokens all get the same 404.
"""

import asyncio
from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from common.auth.deps import public, require
from common.auth.principal import Principal
from common.auth.tokens import TokenKind
from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel, Field
from web_api.auth.deps import CurrentPrincipal
from web_api.mcp import actions
from web_api.settings import get_settings

router = APIRouter()

_ANY_USER = [Depends(require())]
MAX_PAGE = 200
MAX_BULK = 100

Status = Literal["pending", "awaiting_upload", "executed", "failed", "rejected", "expired", "denied"]


class ActionResponse(BaseModel):
    id: int
    created_at: datetime
    tool_name: str
    arguments: dict[str, Any]  # secret ones masked
    summary: str
    user_id: UUID
    username: str
    principal_kind: str
    credential_kind: str
    token_project_ids: list[UUID] | None
    token_project_names: list[str] | None  # display only
    client_label: str | None
    agent_name: str | None
    agent_run_id: UUID | None
    project_id: UUID
    project_name: str | None  # display only
    policy: str
    status: str
    running: bool  # approved (or auto) and not finished yet: status is still pending
    decided_by_user_id: UUID | None
    decided_by: str | None
    decided_at: datetime | None
    decision_note: str | None
    executed_at: datetime | None
    result: Any
    error: str | None
    downstream_ref: Any
    expires_at: datetime | None
    # When its content (arguments, summary, note, result, error, downstream_ref) was cleared by housekeeping,
    # DEFAULT_EXPIRATION_DAYS after the decision; null while it still has it
    content_expired_at: datetime | None = None
    can_decide: bool  # whether this caller may approve or reject it now
    # whether this caller may approve it now: can_decide, and this server runs its tool (always for an agent run's
    # action; an outside client's only with MCP_ENABLE_WRITE_TOOLS); one they may decide but not approve can only be
    # rejected
    can_approve: bool


class ActionListResponse(BaseModel):
    actions: list[ActionResponse]
    total: int  # how many match the filters in all
    next_before: int | None  # pass as `before` for the next page; null: this is the last


class DecisionRequest(BaseModel):
    note: Annotated[str | None, Field(max_length=actions.NOTE_MAX_CHARS)] = None


class BulkDecisionRequest(BaseModel):
    ids: Annotated[list[Annotated[int, Field(ge=1)]], Field(min_length=1, max_length=MAX_BULK)]
    note: Annotated[str | None, Field(max_length=actions.NOTE_MAX_CHARS)] = None


class BulkOutcome(BaseModel):
    id: int
    ok: bool
    status_code: int  # 200, or the code the single route would have answered
    detail: str | None = None  # why it failed (server-written)
    action: ActionResponse | None = None  # the action as it ended, when ok


class BulkDecisionResponse(BaseModel):
    results: list[BulkOutcome]


def _interactive(principal: Principal) -> None:
    """403 unless the caller signed in themselves: a client holding an API token (the user's own included) must not
    approve or reject queued writes, its own above all."""
    if principal.credential is not TokenKind.SESSION:
        raise HTTPException(status_code=403, detail=actions.SESSION_ONLY)


def _response(action: actions.Action, principal: Principal) -> ActionResponse:
    return ActionResponse(
        id=action.id,
        created_at=action.created_at,
        tool_name=action.tool_name,
        arguments=actions.shown_arguments(action.tool_name, action.arguments),
        summary=action.summary,
        user_id=action.user_id,
        username=action.username,
        principal_kind=action.principal_kind,
        credential_kind=action.credential_kind,
        token_project_ids=list(action.token_project_ids) if action.token_project_ids is not None else None,
        token_project_names=list(action.token_project_names) if action.token_project_names is not None else None,
        client_label=action.client_label,
        agent_name=action.agent_name,
        agent_run_id=action.agent_run_id,
        project_id=action.project_id,
        project_name=action.project_name,
        policy=action.policy,
        status=action.status,
        running=action.running,
        decided_by_user_id=action.decided_by_user_id,
        decided_by=action.decided_by,
        decided_at=action.decided_at,
        decision_note=action.decision_note,
        executed_at=action.executed_at,
        result=action.result,
        error=action.error,
        downstream_ref=action.downstream_ref,
        expires_at=action.expires_at,
        content_expired_at=action.content_expired_at,
        can_decide=actions.may_decide(principal, action),
        can_approve=actions.may_approve(principal, action),
    )


@router.get(
    "/mcp-actions",
    tags=["mcp"],
    summary="List MCP writes: your own, and everyone's in the projects where you hold mcp:ApproveActions",
    response_model=ActionListResponse,
    dependencies=_ANY_USER,
)
async def list_mcp_actions(
    principal: CurrentPrincipal,
    status: Status | None = None,
    user: Annotated[str | None, Query(max_length=255, description="A user id or username")] = None,
    agent: Annotated[str | None, Query(max_length=255)] = None,
    tool: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 50,
    before: Annotated[int | None, Query(ge=1, description="Only actions with a smaller id (paging)")] = None,
) -> ActionListResponse:
    await actions.expire_and_publish()
    filters = actions.ActionFilter(status=status, user=user, agent=agent, tool=tool)
    found, total, next_before = await asyncio.to_thread(actions.list_actions, principal, filters, limit, before)
    return ActionListResponse(actions=[_response(a, principal) for a in found], total=total, next_before=next_before)


@router.get(
    "/mcp-actions/{action_id}",
    tags=["mcp"],
    summary="One MCP write you may see",
    response_model=ActionResponse,
    dependencies=_ANY_USER,
)
async def get_mcp_action(action_id: Annotated[int, Path(ge=1)], principal: CurrentPrincipal) -> ActionResponse:
    await actions.expire_and_publish()
    action = await asyncio.to_thread(actions.visible_action, principal, action_id)
    if action is None:
        raise HTTPException(status_code=404, detail=actions.NOT_FOUND)
    return _response(action, principal)


async def _decide(action_id: int, principal: Principal, *, approve: bool, note: str | None) -> ActionResponse:
    try:
        action = await actions.decide(action_id, principal, approve=approve, note=note)
    except actions.DecisionError as e:
        raise HTTPException(status_code=e.status_code, detail=e.detail) from None
    return _response(action, principal)


@router.post(
    "/mcp-actions/{action_id}/approve",
    tags=["mcp"],
    summary="Approve a queued MCP write: it runs now, as the caller who asked",
    response_model=ActionResponse,
    dependencies=_ANY_USER,
)
async def approve_mcp_action(
    action_id: Annotated[int, Path(ge=1)], principal: CurrentPrincipal, body: DecisionRequest | None = None
) -> ActionResponse:
    _interactive(principal)
    return await _decide(action_id, principal, approve=True, note=body.note if body else None)


@router.post(
    "/mcp-actions/{action_id}/reject",
    tags=["mcp"],
    summary="Reject a queued MCP write",
    response_model=ActionResponse,
    dependencies=_ANY_USER,
)
async def reject_mcp_action(
    action_id: Annotated[int, Path(ge=1)], principal: CurrentPrincipal, body: DecisionRequest | None = None
) -> ActionResponse:
    _interactive(principal)
    return await _decide(action_id, principal, approve=False, note=body.note if body else None)


async def _bulk(body: BulkDecisionRequest, principal: Principal, *, approve: bool) -> BulkDecisionResponse:
    results: list[BulkOutcome] = []
    for action_id in dict.fromkeys(body.ids):  # each id once, in the order given
        try:
            action = await actions.decide(action_id, principal, approve=approve, note=body.note)
        except actions.DecisionError as e:
            results.append(BulkOutcome(id=action_id, ok=False, status_code=e.status_code, detail=e.detail))
        else:
            results.append(BulkOutcome(id=action_id, ok=True, status_code=200, action=_response(action, principal)))
    return BulkDecisionResponse(results=results)


@router.post(
    "/mcp-actions/approve",
    tags=["mcp"],
    summary="Approve several queued MCP writes (each on its own: one that can't be approved doesn't stop the rest)",
    response_model=BulkDecisionResponse,
    dependencies=_ANY_USER,
)
async def approve_mcp_actions(body: BulkDecisionRequest, principal: CurrentPrincipal) -> BulkDecisionResponse:
    _interactive(principal)
    return await _bulk(body, principal, approve=True)


@router.post(
    "/mcp-actions/reject",
    tags=["mcp"],
    summary="Reject several queued MCP writes (each on its own)",
    response_model=BulkDecisionResponse,
    dependencies=_ANY_USER,
)
async def reject_mcp_actions(body: BulkDecisionRequest, principal: CurrentPrincipal) -> BulkDecisionResponse:
    _interactive(principal)
    return await _bulk(body, principal, approve=False)


# --- add_transform uploads --------------------------------------------------------------------------------------------

UPLOAD_NOT_FOUND = "No upload is waiting at this URL: it is unknown, was already used, or has expired"


class TransformUploadResponse(BaseModel):
    action_id: int
    status: str  # executed
    result: Any  # object_id, transform_id, transform_object_id, module_name, replaced


@router.put(
    "/transform-uploads/{token}",
    tags=["mcp"],
    summary="Send the content of an MCP add_transform call made with upload=true (the URL it returned; no sign-in)",
    response_model=TransformUploadResponse,
)
@public
async def upload_transform(token: str, request: Request) -> TransformUploadResponse:
    from web_api.mcp.tools.transforms import UploadFailed, upload_effect  # noqa: PLC0415  (the tool's module)

    max_bytes = get_settings().mcp_max_transform_bytes
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.strip().isdigit():
            raise HTTPException(status_code=400, detail="Content-Length is not a number")
        if int(declared) > max_bytes:
            # Refused before the token is used, so it still works for a smaller body
            raise HTTPException(status_code=413, detail=f"The body is larger than max_bytes ({max_bytes})")
    failed = UploadFailed()
    action = await actions.receive_upload(token, upload_effect(request.stream(), max_bytes, failed))
    if action is None:
        raise HTTPException(status_code=404, detail=UPLOAD_NOT_FOUND)
    if action.status == actions.ActionStatus.EXECUTED:
        return TransformUploadResponse(action_id=action.id, status=action.status, result=action.result)
    if failed.too_large:
        code = 413
    elif failed.rejected:
        code = 422
    elif action.executed_at is None:
        code = 403  # refused before it ran: the caller who asked may no longer do this
    else:
        code = 500
    # The error is server-written (tools' ToolError messages, or a generic one); the URL can't be used again
    detail = f"The upload failed (action_id {action.id}): {action.error or 'unknown error'} Ask for a new upload URL."
    raise HTTPException(status_code=code, detail=detail)
