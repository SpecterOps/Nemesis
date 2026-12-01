"""Enrichment module routes."""

import os
from typing import TYPE_CHECKING

import file_enrichment.global_vars as global_vars
from common.logger import get_logger
from common.models import SingleEnrichmentWorkflowInput
from common.models2.enrichments import EnrichmentRequest, EnrichmentResponse, ModulesListResponse
from fastapi import APIRouter, Body, HTTPException, Path

if TYPE_CHECKING:
    pass

logger = get_logger(__name__)

router = APIRouter(tags=["enrichments"])


@router.get("/llm_enrichments", response_model=ModulesListResponse)
async def list_enabled_llm_enrichments() -> ModulesListResponse:
    """List the enabled LLM enrichments based on environment variables."""
    try:
        if not global_vars.global_module_map:
            raise HTTPException(status_code=503, detail="Modules not initialized")

        llm_enrichments = []
        if os.getenv("RIGGING_GENERATOR_CREDENTIALS"):
            llm_enrichments.append("llm_credential_analysis")
        if os.getenv("RIGGING_GENERATOR_SUMMARY"):
            llm_enrichments.append("text_summarizer")
        if os.getenv("RIGGING_GENERATOR_TRIAGE"):
            llm_enrichments.append("finding_triage")

        return ModulesListResponse(modules=llm_enrichments)

    except Exception as e:
        logger.exception(message="Error listing enabled LLM enrichment modules")
        raise HTTPException(status_code=500, detail=f"Internal server error: {str(e)}") from e


@router.get("/enrichments", response_model=ModulesListResponse)
async def list_enrichments() -> ModulesListResponse:
    """List all available enrichment modules."""
    try:
        if not global_vars.global_module_map:
            raise HTTPException(status_code=503, detail="Modules not initialized")

        module_names = list(global_vars.global_module_map.keys())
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
    if enrichment_name not in global_vars.global_module_map:
        raise HTTPException(status_code=404, detail=f"Enrichment module '{enrichment_name}' not found")

    object_id = enrichment_request.object_id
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
