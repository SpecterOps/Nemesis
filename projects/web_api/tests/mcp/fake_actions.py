"""An in-memory stand-in for the mcp_actions table, for unit tests of the action flow without Postgres (the
real-Postgres tests are test_mcp_integration_actions.py). It replaces actions.py's table functions only: policy,
validation, secrets, results and the call log run as they do for real."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from web_api.mcp import actions

_PROJECT_ID = UUID("00000000-0000-0000-0000-0000000000cc")


class FakeActions:
    def __init__(self) -> None:
        self.rows: dict[int, actions.Action] = {}
        self.published: list[dict[str, Any]] = []
        self.fail_publish = False
        # A project's lifecycle phase (actions.project_state); "active" unless a test ends one
        self.phases: dict[str, str] = {}

    def install(self, monkeypatch) -> "FakeActions":
        monkeypatch.setattr(actions, "_record", self._record)
        monkeypatch.setattr(actions, "_finish", self._finish)
        monkeypatch.setattr(actions, "_get", self.rows.get)
        monkeypatch.setattr(actions, "own_action", self._own)
        monkeypatch.setattr(actions, "expire_due", list)
        monkeypatch.setattr(actions, "_send", self._send)
        monkeypatch.setattr(actions, "project_state", lambda project: (self.phases.get(project, "active"), _PROJECT_ID))
        return self

    def _record(self, caller, tool, prepared, policy, ttl_hours, cap) -> int:
        principal = caller.principal
        waiting = sum(
            1
            for a in self.rows.values()
            if (a.waiting or a.status == "awaiting_upload") and a.user_id == principal.user_id
        )
        if policy is actions.Policy.APPROVE and waiting >= cap:
            raise actions.QueueFull(waiting)
        action_id = len(self.rows) + 1
        now = datetime.now(UTC)
        self.rows[action_id] = actions.Action(
            id=action_id,
            created_at=now,
            tool_name=tool,
            arguments=dict(prepared.arguments),
            summary=prepared.summary,
            user_id=principal.user_id,
            username=principal.username,
            principal_kind=principal.kind,
            credential_kind=principal.credential.name.lower(),
            token_projects=principal.token_projects,
            client_label=caller.client_label,
            agent_name=caller.agent_name,
            agent_run_id=caller.agent_run_id,
            project=prepared.project,
            policy=policy.value,
            status="denied" if policy is actions.Policy.DENY else "pending",
            decided_by_user_id=None,
            decided_by=None,
            decided_at=None,
            decision_note=None,
            executed_at=None,
            result=None,
            error=None,
            downstream_ref=None,
            expires_at=None if policy is actions.Policy.DENY else now + timedelta(hours=ttl_hours),
        )
        return action_id

    def _finish(self, action_id, status, *, ran, result=None, downstream_ref=None, error=None):
        current = self.rows.get(action_id)
        if current is None or current.status not in ("pending", "awaiting_upload"):
            return None
        done = replace(
            current,
            status=status.value,
            executed_at=datetime.now(UTC) if ran else None,
            result=result,
            downstream_ref=downstream_ref,
            error=error,
            arguments=actions._cleared_arguments(current.tool_name, current.arguments),
        )
        self.rows[action_id] = done
        return done

    def _own(self, caller, action_id):
        row = self.rows.get(action_id)
        return row if row is not None and row.user_id == caller.principal.user_id else None

    async def _send(self, event: dict[str, Any]) -> None:
        if self.fail_publish:
            raise ConnectionError("no sidecar")
        self.published.append(event)
