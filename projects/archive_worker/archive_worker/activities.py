"""The archive activities the coordinator calls across apps (WorkerActivity.EXTRACT_ARCHIVE_BATCH, LIST_ARCHIVE):
thin wrappers that parse the input with the contract's model, run the operation and return the contract's output.
The worker registers activities only; it hosts no workflows.
"""

from typing import Any

from common.logger import get_logger
from common.worker_contracts.archive import ArchiveBatchInput
from common.worker_contracts.identity import WorkerActivity
from common.worker_contracts.module_run import ModuleRunInput
from common.workflows.setup import workflow_activity
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext

from .service import WorkerService

logger = get_logger(__name__)

_service: WorkerService | None = None


def set_service(service: WorkerService | None) -> None:
    global _service
    _service = service


def _require_service() -> WorkerService:
    if _service is None:
        raise RuntimeError("archive-worker is not initialized")
    return _service


@workflow_activity(name=WorkerActivity.EXTRACT_ARCHIVE_BATCH.value)
async def extract_archive_batch(ctx: WorkflowActivityContext, activity_input: Any) -> dict:
    job = ArchiveBatchInput.model_validate(activity_input)
    output = await _require_service().extract_batch(job)
    return output.model_dump(mode="json")


@workflow_activity(name=WorkerActivity.LIST_ARCHIVE.value)
async def list_archive(ctx: WorkflowActivityContext, activity_input: Any) -> dict:
    job = ModuleRunInput.model_validate(activity_input)
    manifest = await _require_service().list_archive(job)
    return manifest.model_dump(mode="json")
