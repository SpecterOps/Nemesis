"""Cancelling a project's workflows (housekeeping's expunge)."""

from uuid import UUID

import grpc
import pytest

PROJECT_ID = UUID("a0000000-0000-4000-8000-000000000001")


class _RpcError(grpc.RpcError):
    def __init__(self, code, details):
        self._code, self._details = code, details

    def code(self):
        return self._code

    def details(self):
        return self._details


class _RowsPool:
    """An asyncpg pool whose connection answers fetch with fixed rows and records the call."""

    def __init__(self, rows):
        self.rows, self.calls = rows, []

    def acquire(self):
        pool = self

        class _Ctx:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def fetch(self, sql, *args):
                pool.calls.append((sql, args))
                return pool.rows

        return _Ctx()


def _state(status):
    from unittest.mock import MagicMock

    return MagicMock(runtime_status=status)


@pytest.mark.asyncio
async def test_cancel_project_workflows_terminates_running_and_purges_everything():
    from unittest.mock import AsyncMock, MagicMock

    from common.workflows.project_cancel import cancel_project_workflows
    from dapr.ext.workflow.workflow_state import WorkflowStatus

    states = {
        "W.p.1": _state(WorkflowStatus.RUNNING),
        "W.p.2": _state(WorkflowStatus.COMPLETED),
        "W.p.3": None,  # already purged by Dapr's retention
    }
    client = MagicMock(
        get_workflow_state=AsyncMock(side_effect=lambda wf_id, fetch_payloads: states[wf_id]),
        terminate_workflow=AsyncMock(),
        wait_for_workflow_completion=AsyncMock(),
        purge_workflow=AsyncMock(),
    )
    pool = _RowsPool([{"wf_id": w} for w in states])

    assert await cancel_project_workflows(pool, client, PROJECT_ID, ["W", "X"]) == 0  # ty: ignore[invalid-argument-type]
    sql, args = pool.calls[0]
    assert "project_id = $1" in sql and "UPDATE" not in sql  # a closed project's rows can't be changed
    assert args == (PROJECT_ID, ["W.%", "X.%"])
    client.terminate_workflow.assert_called_once_with("W.p.1", recursive=True)
    client.wait_for_workflow_completion.assert_awaited_once()
    assert [c.args for c in client.purge_workflow.call_args_list] == [("W.p.1",), ("W.p.2",)]
    assert all(c.kwargs == {"recursive": True} for c in client.purge_workflow.call_args_list)


@pytest.mark.asyncio
async def test_cancel_project_workflows_counts_what_it_could_not_purge():
    from unittest.mock import AsyncMock, MagicMock

    from common.workflows.project_cancel import cancel_project_workflows
    from dapr.ext.workflow.workflow_state import WorkflowStatus

    client = MagicMock(get_workflow_state=AsyncMock(return_value=_state(WorkflowStatus.COMPLETED)))
    client.purge_workflow = AsyncMock()
    client.purge_workflow.side_effect = [
        _RpcError(grpc.StatusCode.UNAVAILABLE, "sidecar down"),
        _RpcError(grpc.StatusCode.NOT_FOUND, "no such instance exists"),
        RuntimeError("boom"),
    ]
    pool = _RowsPool([{"wf_id": "W.p.1"}, {"wf_id": "W.p.2"}, {"wf_id": "W.p.3"}])
    assert await cancel_project_workflows(pool, client, PROJECT_ID, ["W"]) == 2  # ty: ignore[invalid-argument-type]


@pytest.mark.asyncio
async def test_cancel_workflow_instances_handles_named_instances():
    from unittest.mock import AsyncMock, MagicMock

    from common.workflows.project_cancel import cancel_workflow_instances
    from dapr.ext.workflow.workflow_state import WorkflowStatus

    states = {"archive_import.p.1": _state(WorkflowStatus.RUNNING), "archive_import.p.2": None}
    client = MagicMock(
        get_workflow_state=AsyncMock(side_effect=lambda wf_id, fetch_payloads: states[wf_id]),
        terminate_workflow=AsyncMock(),
        wait_for_workflow_completion=AsyncMock(side_effect=TimeoutError),
        purge_workflow=AsyncMock(side_effect=RuntimeError("still running")),
    )
    assert await cancel_workflow_instances(client, list(states)) == 1
    client.terminate_workflow.assert_called_once_with("archive_import.p.1", recursive=True)
    assert await cancel_workflow_instances(client, []) == 0
