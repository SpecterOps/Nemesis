"""Enrichment module routes."""

from typing import TYPE_CHECKING
from uuid import UUID

import file_enrichment.global_vars as global_vars
from common.logger import get_logger
from common.models import SingleEnrichmentWorkflowInput
from common.models2.enrichments import EnrichmentRequest, EnrichmentResponse, ModulesListResponse
from fastapi import APIRouter, Body, HTTPException, Path

from ..activities.archive_listing import LISTING_MODULE_KEY
from .imports import ImportConflict, ImportUnavailable, ProjectClosed, start_stored_import

if TYPE_CHECKING:
    pass

logger = get_logger(__name__)

router = APIRouter(tags=["enrichments"])

# Modules that run on the archive worker, not in this process: the listing (an enrichment workflow's child, also run
# alone like any module) and the File Viewer's extraction (an archive import)
EXTRACTION_MODULE = "container_contents"
ARCHIVE_WORKER_MODULES = frozenset({LISTING_MODULE_KEY, EXTRACTION_MODULE})


async def _extract_stored_archive(object_id: UUID) -> EnrichmentResponse:
    try:
        status, started = await start_stored_import(object_id)
    except LookupError:
        raise HTTPException(status_code=404, detail=f"File {object_id} not found") from None
    except ProjectClosed:
        raise HTTPException(status_code=409, detail="The project takes no new data") from None
    except (ImportConflict, ImportUnavailable):
        raise HTTPException(status_code=503, detail="Could not start the extraction; try again") from None
    return EnrichmentResponse(
        status="started" if started else "running",
        message="Started extracting the container's contents"
        if started
        else "The container's contents are already being extracted",
        object_id=object_id,
        instance_id=status.workflow_id or "",
    )


@router.get("/enrichments", response_model=ModulesListResponse)
async def list_enrichments() -> ModulesListResponse:
    """List all available enrichment modules."""
    try:
        if not global_vars.global_module_map:
            raise HTTPException(status_code=503, detail="Modules not initialized")

        module_names = list(global_vars.global_module_map.keys()) + sorted(ARCHIVE_WORKER_MODULES)
        return ModulesListResponse(modules=module_names)

    except Exception as e:
        logger.exception(message="Error listing enrichment modules")
        raise HTTPException(status_code=500, detail=f"Internal server error: {str(e)}") from e


@router.post("/enrichments/{enrichment_name}", response_model=EnrichmentResponse)
async def run_enrichment(
    enrichment_name: str = Path(..., description="Name of the enrichment module to run"),
    enrichment_request: EnrichmentRequest = Body(..., description="The enrichment request containing the object ID"),
) -> EnrichmentResponse:
    """Start a run of one enrichment module on a file.

    Runs as a single_enrichment_workflow, like a bulk re-run: durable, with the module timeout, result storage,
    workflow tracking and alerting of the main pipeline. Returns once the workflow is scheduled.
    """
    if not global_vars.global_module_map:
        raise HTTPException(status_code=503, detail="Modules not initialized")
    if enrichment_name not in global_vars.global_module_map and enrichment_name not in ARCHIVE_WORKER_MODULES:
        raise HTTPException(status_code=404, detail=f"Enrichment module '{enrichment_name}' not found")

    object_id = enrichment_request.object_id
    if enrichment_name == EXTRACTION_MODULE:
        return await _extract_stored_archive(object_id)
    assert global_vars.asyncpg_pool is not None
    if not await global_vars.asyncpg_pool.fetchval("SELECT 1 FROM files_enriched WHERE object_id = $1", object_id):
        raise HTTPException(status_code=404, detail=f"File {object_id} not found")

    try:
        assert global_vars.workflow_manager is not None
        instance_id = await global_vars.workflow_manager.run_single_enrichment_workflow(
            SingleEnrichmentWorkflowInput(enrichment_name=enrichment_name, object_id=object_id)
        )
    except Exception as e:
        logger.exception(
            message="Error starting enrichment module run", enrichment_name=enrichment_name, object_id=object_id
        )
        raise HTTPException(status_code=500, detail=f"Could not start the enrichment: {str(e)}") from e

    return EnrichmentResponse(
        status="started",
        message=f"Started enrichment with module '{enrichment_name}'",
        object_id=object_id,
        instance_id=instance_id,
    )
