"""Finding triage workflows, recorded in the workflows table like the other services' workflows.

The row names the finding's project, so expunging the project finds the workflow and cancels it
(POST /internal/projects/expunge, common.project_expunge). The instance ID carries the project's ID, so every key Dapr
keeps the workflow's state under (dapr_state) names the project too.
"""

from typing import LiteralString
from uuid import UUID

import psycopg
import structlog
from common.project_gate import is_closed_project_error

logger = structlog.get_logger(module=__name__)

TRIAGE_WORKFLOW = "FindingTriage"

# Automated triage sends the finding to the AI assistants: only while that tool is switched on, for the deployment
# and in the finding's project (a missing switch is off)
_FINDING_PROJECT: LiteralString = """
    SELECT f.project_id, p.state, COALESCE(ts.enabled AND pt.enabled, FALSE)
    FROM findings f JOIN projects p ON p.id = f.project_id
    LEFT JOIN auth.tool_settings ts ON ts.tool = 'assistants'
    LEFT JOIN auth.project_tools pt ON pt.project_id = f.project_id AND pt.tool = 'assistants'
    WHERE f.finding_id = %s
"""

_REGISTER: LiteralString = """
    INSERT INTO workflows (wf_id, object_id, project_id, status, start_time)
    VALUES (%s, %s, %s, 'RUNNING', CURRENT_TIMESTAMP)
    ON CONFLICT (wf_id) DO UPDATE
        SET status = 'RUNNING', start_time = CURRENT_TIMESTAMP, runtime_seconds = NULL
"""

_FINISH: LiteralString = """
    UPDATE workflows
    SET status = %s, runtime_seconds = EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP - start_time))
    WHERE wf_id = %s
"""

FINISHED_STATUSES = frozenset({"COMPLETED", "FAILED", "TIMEOUT"})


def triage_instance_id(project_id: UUID, finding_id: int) -> str:
    return f"{TRIAGE_WORKFLOW}.{project_id}.{finding_id}"


def register_triage(conninfo: str, finding_id: int, object_id: UUID | str | None) -> str | None:
    """(blocking) Record the triage workflow of a finding as RUNNING and return its instance ID, or None when the
    finding is gone, its project is closed (its data is being deleted: nothing to triage), or the AI assistants are
    switched off for it."""
    try:
        with psycopg.connect(conninfo) as conn:
            row = conn.execute(_FINDING_PROJECT, (finding_id,)).fetchone()
            if row is None:
                return None
            project_id, state, assistants_on = row
            if state != "active" or not assistants_on:
                return None
            instance_id = triage_instance_id(project_id, finding_id)
            conn.execute(_REGISTER, (instance_id, object_id, project_id))
        return instance_id
    except Exception as e:
        if is_closed_project_error(e):
            return None
        raise


def finish_triage(conninfo: str, instance_id: str, status: str) -> None:
    """(blocking) Record how the triage workflow ended. A closed project's row can't change any more: left as is."""
    if status not in FINISHED_STATUSES:
        raise ValueError(f"not a finished workflow status: {status}")
    try:
        with psycopg.connect(conninfo) as conn:
            conn.execute(_FINISH, (status, instance_id))
    except Exception as e:
        if is_closed_project_error(e):
            return
        logger.exception("Could not record the end of a triage workflow", instance_id=instance_id)
