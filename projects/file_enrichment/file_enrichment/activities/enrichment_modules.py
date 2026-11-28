"""Enrichment modules activity."""

import os
from uuid import UUID

import common.helpers as helpers
import file_enrichment.global_vars as global_vars
from common.logger import get_logger
from common.models import EnrichmentResult
from common.tracing import get_tracer, set_object_id_attribute
from common.workflows.setup import workflow_activity
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext
from file_enrichment.module_runner import (
    PROCESS_TIMEOUT_SECONDS,
    SHOULD_PROCESS_TIMEOUT_SECONDS,
    ModuleRunner,
    ModuleTimeoutError,
)

logger = get_logger(__name__)

# Put at the front of workflows.enrichments_failure while a module runs, and removed with its outcome. If the service
# dies mid-module (OOM, crash), Dapr replays the activity: the marker is still there, so the replay skips that
# module, and the modules that already finished, instead of running the poison file through them again.
INTERRUPTED_MARKER = "started, did not finish"


@workflow_activity
async def run_enrichment_modules(ctx: WorkflowActivityContext, activity_input: dict):
    """Activity that runs the enrichment modules for a file with a single file download.

    activity_input["modules"] (optional) restricts the run to those modules, in execution order: a bulk
    enrichment re-runs one module over many files.
    """

    object_id = helpers.as_uuid(activity_input["object_id"])
    execution_order = global_vars.module_execution_order
    if (selected := activity_input.get("modules")) is not None:
        if unknown := sorted(set(selected) - set(execution_order)):
            raise ValueError(f"Unknown enrichment module(s): {', '.join(unknown)}")
        execution_order = [name for name in execution_order if name in selected]

    tracer = get_tracer()

    logger.info("Executing activity: run_enrichment_modules", object_id=object_id)

    with tracer.start_as_current_span("run_enrichment_modules") as span:
        set_object_id_attribute(span, object_id)
        span.set_attribute("module_count", len(execution_order))

        results = []
        success_list = []
        failure_list = []

        if finished := await load_modules_finished_in_earlier_attempt(ctx.workflow_id):
            skipped = [name for name in execution_order if name in finished]
            execution_order = [name for name in execution_order if name not in finished]
            logger.warning(
                "Activity is being replayed: skipping the modules an earlier attempt started",
                object_id=object_id,
                skipped_modules=skipped,
            )

        try:
            # Download file as a separate span
            with tracer.start_as_current_span("download_file") as download_span:
                set_object_id_attribute(download_span, object_id)
                temp_file = await global_vars.storage.download_async(object_id)
                temp_file.__enter__()
                file_size = os.path.getsize(temp_file.name)
                download_span.set_attribute("file_size", file_size)

                logger.debug(
                    "Downloaded file for processing",
                    object_id=object_id,
                    temp_file=temp_file.name,
                    size=file_size,
                )

            try:
                # Determine modules to process as a separate span (sibling to download_file)
                with tracer.start_as_current_span("determine_modules_to_process") as determine_span:
                    set_object_id_attribute(determine_span, object_id)
                    determine_span.set_attribute("total_modules", len(execution_order))

                    should_process_failures: list[str] = []
                    modules_to_process = await determine_modules_to_process(
                        object_id, temp_file.name, execution_order, failures=should_process_failures
                    )
                    if should_process_failures:
                        await record_module_outcome(ctx.workflow_id, failure=should_process_failures)
                        failure_list.extend(should_process_failures)

                    determine_span.set_attribute("modules_to_process_count", len(modules_to_process))

                span.set_attribute("modules_to_process_count", len(modules_to_process))
                logger.info(
                    "Modules determined for processing",
                    object_id=object_id,
                    modules_to_process=modules_to_process,
                    module_count=len(modules_to_process),
                )

                for module_name in modules_to_process:
                    # Create a span for each module execution
                    with tracer.start_as_current_span(f"enrichment.{module_name}") as module_span:
                        module_span.set_attribute("module.name", module_name)
                        set_object_id_attribute(module_span, object_id)

                        await mark_module_started(ctx.workflow_id, module_name)
                        try:
                            result = await execute_enrichment_module(object_id, temp_file.name, module_name)

                            if result:
                                # Store enrichment result directly in database
                                await store_enrichment_results(object_id, module_name, result)

                                results.append((module_name, {"status": "success", "module": module_name}))
                                logger.debug("Module completed successfully with results", module_name=module_name)
                                module_span.set_attribute("module.status", "success")
                            else:
                                results.append((module_name, None))
                                logger.debug("Module completed successfully with no results", module_name=module_name)
                                module_span.set_attribute("module.status", "success_no_results")

                            # Track success immediately after module completes
                            # This ensures tracking is updated even if a later module fails
                            await record_module_outcome(ctx.workflow_id, module_name, success=[module_name])
                            success_list.append(module_name)  # Keep for logging

                        except Exception as e:
                            if isinstance(e, ModuleTimeoutError):
                                logger.error(
                                    "Enrichment module timed out",
                                    module_name=module_name,
                                    object_id=object_id,
                                    timeout_seconds=e.timeout,
                                )
                                module_span.set_attribute("module.status", "timeout")
                            else:
                                logger.exception(
                                    "Error in enrichment module",
                                    module_name=module_name,
                                    object_id=object_id,
                                    error=str(e),
                                )
                                module_span.set_attribute("module.status", "error")

                            # Track failure immediately
                            failure_msg = f"{module_name}:{str(e)[:100]}"
                            await record_module_outcome(ctx.workflow_id, module_name, failure=[failure_msg])
                            failure_list.append(failure_msg)  # Keep for logging

                            results.append((module_name, None))
                            module_span.set_attribute("module.error", str(e)[:200])
                            # Continue with other modules instead of raising
            finally:
                # Ensure temp_file is cleaned up
                temp_file.__exit__(None, None, None)

            # Tracking is now done incrementally inside the loop above
            logger.debug(
                "All enrichment modules processed",
                success_count=len(success_list),
                failure_count=len(failure_list),
            )

        except Exception as e:
            logger.exception("Error in run_enrichment_modules", object_id=object_id, error=str(e))
            span.set_attribute("error", True)
            span.set_attribute("error.message", str(e)[:200])
            raise

        logger.debug("Enrichment modules processing completed", object_id=object_id, total_modules=len(results))
        span.set_attribute("total_results", len(results))
        return results


def get_module_runner() -> ModuleRunner:
    if global_vars.module_runner is None:
        raise RuntimeError("Module runner is not initialized (set in the controller lifespan)")
    return global_vars.module_runner


async def run_should_process(module_name: str, object_id: UUID, temp_file_path: str | None = None) -> bool:
    """Run a module's should_process off the service loop, with a timeout (raises ModuleTimeoutError)."""
    module = global_vars.global_module_map[module_name]
    return await get_module_runner().run(
        f"{module_name}.should_process",
        lambda: module.should_process(object_id, temp_file_path),
        SHOULD_PROCESS_TIMEOUT_SECONDS,
    )


async def run_process(module_name: str, object_id: UUID, temp_file_path: str | None = None) -> EnrichmentResult | None:
    """Run a module's process off the service loop, with a timeout (raises ModuleTimeoutError)."""
    module = global_vars.global_module_map[module_name]
    return await get_module_runner().run(
        f"{module_name}.process",
        lambda: module.process(object_id, temp_file_path),
        PROCESS_TIMEOUT_SECONDS,
    )


async def determine_modules_to_process(
    object_id: UUID, temp_file_path: str, execution_order: list[str], failures: list[str] | None = None
) -> list[str]:
    """First pass: determine which modules should process this file.

    A should_process that times out is skipped and listed in `failures`; other errors are only logged.
    """
    modules_to_process = []

    for module_name in execution_order:
        if module_name not in global_vars.global_module_map:
            logger.warning("Module not found", module_name=module_name)
            continue

        try:
            should_process = await run_should_process(module_name, object_id, temp_file_path)

            if should_process:
                modules_to_process.append(module_name)
        except ModuleTimeoutError as e:
            logger.error("should_process timed out", module_name=module_name, object_id=object_id)
            if failures is not None:
                failures.append(f"{module_name}:{e}"[:150])
        except Exception as e:
            logger.exception("Error in should_process", module_name=module_name, error=str(e))

    return modules_to_process


async def execute_enrichment_module(object_id: UUID, temp_file_path: str, module_name: str) -> EnrichmentResult | None:
    """Second pass: process a single module and return its result."""

    logger.debug("Starting module processing", module_name=module_name)

    return await run_process(module_name, object_id, temp_file_path)


async def load_modules_finished_in_earlier_attempt(workflow_id: str) -> set[str]:
    """Modules an earlier attempt of this activity started, or none if this is the first attempt.

    Only a module that was still running when the attempt died leaves INTERRUPTED_MARKER behind, so without one this
    is the first attempt (or the earlier one died between modules) and every module runs.
    """
    if global_vars.asyncpg_pool is None:
        return set()
    try:
        row = await global_vars.asyncpg_pool.fetchrow(
            "SELECT enrichments_success, enrichments_failure FROM workflows WHERE wf_id = $1", workflow_id
        )
    except Exception:
        logger.warning("Could not read the workflow's earlier module results", instance_id=workflow_id)
        return set()
    if row is None:
        return set()
    failures = row["enrichments_failure"] or []
    if not any(entry.endswith(f":{INTERRUPTED_MARKER}") for entry in failures):
        return set()
    return set(row["enrichments_success"] or []) | {entry.split(":", 1)[0] for entry in failures}


async def mark_module_started(workflow_id: str, module_name: str) -> None:
    """Best-effort: record that the module is running (see INTERRUPTED_MARKER)."""
    if global_vars.asyncpg_pool is None:
        return
    try:
        await global_vars.asyncpg_pool.execute(
            "UPDATE workflows SET enrichments_failure = array_prepend($2::text, enrichments_failure) WHERE wf_id = $1",
            workflow_id,
            f"{module_name}:{INTERRUPTED_MARKER}",
        )
    except Exception:
        logger.warning("Could not mark module as started", module_name=module_name, instance_id=workflow_id)


async def record_module_outcome(
    workflow_id: str,
    module_name: str | None = None,
    *,
    success: list[str] | None = None,
    failure: list[str] | None = None,
) -> None:
    """Best-effort: append to the workflow's success/failure lists and clear the module's started marker."""
    if global_vars.asyncpg_pool is None:
        return
    try:
        await global_vars.asyncpg_pool.execute(
            """
            UPDATE workflows
            SET enrichments_success = enrichments_success || $2::text[],
                enrichments_failure = array_remove(enrichments_failure, $3::text) || $4::text[]
            WHERE wf_id = $1
            """,
            workflow_id,
            success or [],
            f"{module_name}:{INTERRUPTED_MARKER}" if module_name else None,
            failure or [],
        )
    except Exception:
        logger.warning("Could not record module outcome", module_name=module_name, instance_id=workflow_id)


async def store_enrichment_results(object_id: UUID, module_name: str, result: EnrichmentResult):
    """Store enrichment results, transforms, and findings in the database."""
    assert global_vars.asyncpg_pool is not None
    async with global_vars.asyncpg_pool.acquire() as conn:
        async with conn.transaction():
            # Store enrichment
            results_escaped = helpers.jsonb_dumps(
                result, column="enrichments.result_data", object_id=object_id, module=module_name
            )
            await conn.execute(
                """
                INSERT INTO enrichments (object_id, module_name, result_data)
                VALUES ($1, $2, $3)
            """,
                object_id,
                module_name,
                results_escaped,
            )

            # Store any transforms
            if result.transforms:
                for transform in result.transforms:
                    await conn.execute(
                        """
                        INSERT INTO transforms (object_id, type, transform_object_id, metadata)
                        VALUES ($1, $2, $3, $4)
                    """,
                        object_id,
                        transform.type,
                        transform.object_id,
                        helpers.jsonb_dumps(
                            transform.metadata, column="transforms.metadata", object_id=object_id, module=module_name
                        )
                        if transform.metadata
                        else None,
                    )

            # Store any findings
            if result.findings:
                for finding in result.findings:
                    await conn.execute(
                        """
                        INSERT INTO findings (
                            finding_name, category, severity, object_id,
                            origin_type, origin_name, raw_data, data
                        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                    """,
                        finding.finding_name,
                        finding.category,
                        finding.severity,
                        object_id,
                        finding.origin_type,
                        finding.origin_name,
                        helpers.jsonb_dumps(
                            finding.raw_data,
                            column="findings.raw_data",
                            object_id=object_id,
                            finding_name=finding.finding_name,
                        ),
                        # findings.data is an array of objects (one per FileObject)
                        helpers.jsonb_dumps(
                            [obj.model_dump(mode="json") for obj in finding.data],
                            column="findings.data",
                            object_id=object_id,
                            finding_name=finding.finding_name,
                        ),
                    )
