"""The envelope every worker activity input carries: which job, for which project and object, until when."""

from typing import Annotated, Self
from uuid import UUID

from pydantic import AfterValidator, Field, model_validator

from ..models2.api import UTCDatetime
from .base import NonNegativeInt, StrictModel, Violation, ViolationCode, no_nul
from .identity import WorkerActivity, derive_job_id
from .limits import MAX_WORKFLOW_ID_CHARS


class JobEnvelope(StrictModel):
    """One dispatch of a worker activity. Build it with ``JobEnvelope.create``: ``job_id`` must be the one
    derive_job_id gives for the other fields, so a retry (same input) is recognisably the same job.

    ``deadline``: the worker starts no new unit of work (a module, a member) after it. The coordinator sets it from
    the workflow's clock when it schedules the activity, so replays and retries carry the same deadline, and a retry
    that comes too late returns at once instead of running past the project's cutoff.
    """

    job_id: UUID
    activity: WorkerActivity
    workflow_id: Annotated[str, Field(min_length=1, max_length=MAX_WORKFLOW_ID_CHARS), AfterValidator(no_nul)]
    project_id: UUID
    # The file the job reads; None only for an archive import from a claimed mounted-folder input
    object_id: UUID | None
    # Which dispatch of this activity in the workflow: an archive import's batch number, 0 for everything else
    sequence: NonNegativeInt = 0
    deadline: UTCDatetime

    @model_validator(mode="after")
    def _job_id_matches(self) -> Self:
        expected = derive_job_id(self.workflow_id, self.activity, self.project_id, self.object_id, self.sequence)
        if self.job_id != expected:
            raise ValueError("job_id is not derived from the job's workflow, activity, project, object and sequence")
        return self

    @classmethod
    def create(
        cls,
        *,
        workflow_id: str,
        activity: WorkerActivity,
        project_id: UUID,
        object_id: UUID | None,
        deadline: UTCDatetime,
        sequence: int = 0,
    ) -> Self:
        return cls(
            job_id=derive_job_id(workflow_id, activity, project_id, object_id, sequence),
            activity=activity,
            workflow_id=workflow_id,
            project_id=project_id,
            object_id=object_id,
            sequence=sequence,
            deadline=deadline,
        )


def check_job_binding(
    job: JobEnvelope,
    *,
    job_id: UUID,
    project_id: UUID,
    object_id: UUID | None,
    where: str = "<root>",
) -> list[Violation]:
    """Violations when an output names another job, project or object than JOB."""
    violations = []
    if job_id != job.job_id:
        violations.append(Violation(ViolationCode.WRONG_JOB, f"{where}.job_id", "not this job"))
    if project_id != job.project_id:
        violations.append(Violation(ViolationCode.WRONG_JOB, f"{where}.project_id", "not this job's project"))
    if object_id != job.object_id:
        violations.append(Violation(ViolationCode.WRONG_JOB, f"{where}.object_id", "not this job's object"))
    return violations
