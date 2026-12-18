"""Who runs what, and the deterministic IDs both sides derive.

Every ID here is a UUIDv5 over a fixed namespace and an unambiguous encoding of its parts (a JSON array), so the
coordinator and a worker compute the same ID from the same job without talking to each other, and a repeated
dispatch of a job (a Dapr activity retry) yields the same IDs as the first attempt.

- **Job ID** (``derive_job_id``): the workflow instance, the activity, the project, the object and a sequence number
  (the batch number of an archive import, 0 otherwise). Workflow instance IDs are unique per run (a manual re-run is a
  new instance), so a job ID names exactly one dispatch and all of its retries.
- **Staged objects** (``staged_object_id`` and the helpers after it): the job ID, what the object holds, the module
  and a slot number. The coordinator knows before dispatch every ID a job may write, so it can refuse a reference to
  any other object, and delete everything a discarded job wrote without listing the store.
- **Submission ID** (``archive_submission_id``): the import ID and the member's identity inside its archive (not its
  name, which two members can share). A retried batch reports the same submission ID for the same member.
"""

import json
from enum import StrEnum
from uuid import UUID, uuid5

# The existing file-enrichment app is the coordinator: it owns the workflows and alone writes results
COORDINATOR_APP_ID = "file-enrichment"
ENRICHMENT_WORKER_APP_ID = "enrichment-worker"
ARCHIVE_WORKER_APP_ID = "archive-worker"


class WorkerActivity(StrEnum):
    """Activities the workers register: ctx.call_activity(name, input=..., app_id=ACTIVITY_APP_IDS[name])."""

    BASIC_ANALYSIS = "worker_basic_analysis"
    PREPARE_PLAINTEXT = "worker_prepare_plaintext"
    RUN_MODULES = "worker_run_modules"
    # A stored archive's listing: the run-modules contract with the archive listing module only
    LIST_ARCHIVE = "worker_list_archive"
    EXTRACT_ARCHIVE_BATCH = "worker_extract_archive_batch"


ACTIVITY_APP_IDS: dict[WorkerActivity, str] = {
    WorkerActivity.BASIC_ANALYSIS: ENRICHMENT_WORKER_APP_ID,
    WorkerActivity.PREPARE_PLAINTEXT: ENRICHMENT_WORKER_APP_ID,
    WorkerActivity.RUN_MODULES: ENRICHMENT_WORKER_APP_ID,
    WorkerActivity.LIST_ARCHIVE: ARCHIVE_WORKER_APP_ID,
    WorkerActivity.EXTRACT_ARCHIVE_BATCH: ARCHIVE_WORKER_APP_ID,
}

# Interactive ZIP reads for MCP are Dapr service invocations on the archive worker, not workflow activities: they
# answer within the caller's request
ZIP_LIST_METHOD = "internal/zip/list"
ZIP_READ_METHOD = "internal/zip/read"


class StagedKind(StrEnum):
    """What a staged object holds."""

    PROGRESS = "progress"  # a module run's progress record (the worker's own, for retries)
    MODULE_RESULT = "module_result"  # one module's StagedModuleResult
    MODULE_OUTPUT = "module_output"  # a file a module made: a transform or a derived file
    PLAINTEXT = "plaintext"  # the file's text, UTF-8
    ARCHIVE_MEMBER = "archive_member"  # an extracted member


_JOB_NAMESPACE = UUID("47c1acfa-4bbd-4b5d-b5f3-582069247895")
_STAGED_NAMESPACE = UUID("a48795ec-ab10-4393-ae6d-1824a1942f27")
_SUBMISSION_NAMESPACE = UUID("9f49c130-cac6-4eaa-8ecb-01904eed3f36")
_YARA_RULES_NAMESPACE = UUID("5ec28336-7d51-478c-b3a1-8013e487d5f5")


def _name(*parts: object) -> str:
    # A JSON array keeps the parts apart whatever characters they hold
    return json.dumps(["" if part is None else str(part) for part in parts], separators=(",", ":"))


def derive_job_id(
    workflow_id: str, activity: WorkerActivity, project_id: UUID, object_id: UUID | None, sequence: int = 0
) -> UUID:
    """The ID of one dispatch of ACTIVITY by workflow WORKFLOW_ID (and every retry of it)."""
    if sequence < 0:
        raise ValueError("sequence must be >= 0")
    return uuid5(_JOB_NAMESPACE, _name(workflow_id, activity.value, project_id, object_id, sequence))


def staged_object_id(job_id: UUID, kind: StagedKind, module_name: str = "", slot: int = 0) -> UUID:
    """The object ID a job stages KIND under (in the job's project). SLOT numbers a module's outputs or a batch's
    members from 0."""
    if slot < 0:
        raise ValueError("slot must be >= 0")
    return uuid5(_STAGED_NAMESPACE, _name(job_id, kind.value, module_name, slot))


def progress_object_id(job_id: UUID) -> UUID:
    return staged_object_id(job_id, StagedKind.PROGRESS)


def module_result_object_id(job_id: UUID, module_name: str) -> UUID:
    return staged_object_id(job_id, StagedKind.MODULE_RESULT, module_name)


def module_output_object_id(job_id: UUID, module_name: str, slot: int) -> UUID:
    return staged_object_id(job_id, StagedKind.MODULE_OUTPUT, module_name, slot)


def plaintext_object_id(job_id: UUID) -> UUID:
    return staged_object_id(job_id, StagedKind.PLAINTEXT)


def archive_member_object_id(job_id: UUID, slot: int) -> UUID:
    return staged_object_id(job_id, StagedKind.ARCHIVE_MEMBER, "", slot)


def archive_submission_id(import_id: UUID, member_key: str) -> UUID:
    """The stable submission ID of the member that MEMBER_KEY identifies in import IMPORT_ID."""
    if not member_key:
        raise ValueError("member_key must not be empty")
    return uuid5(_SUBMISSION_NAMESPACE, _name(import_id, member_key))


def yara_rules_object_id(project_id: UUID, version: int) -> UUID:
    """Where the coordinator stages a project's YARA rule set VERSION for the workers to read."""
    return uuid5(_YARA_RULES_NAMESPACE, _name(project_id, version))
