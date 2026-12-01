"""Enrichment modules activity."""

import asyncio
import os
import time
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


class _ShouldProcessProgress:
    """Shared between a should_process batch on a worker thread and the activity waiting for it."""

    def __init__(self):
        self.current: str | None = None
        self.started = time.monotonic()
        self.results: dict[str, tuple[str, object]] = {}  # module -> ("ok", bool) | ("timeout", None) | ("error", exc)


async def _should_process_batch(
    module_names: list[str], object_id: UUID, temp_file_path: str | None, progress: _ShouldProcessProgress
) -> None:
    """Run each module's should_process in turn on this (worker) loop, recording each outcome in `progress`."""
    for module_name in module_names:
        progress.current = module_name
        progress.started = time.monotonic()
        module = global_vars.global_module_map[module_name]
        try:
            # Stops a check stuck in an await; a check blocking the thread is caught by the activity's deadline
            result = await asyncio.wait_for(
                module.should_process(object_id, temp_file_path), SHOULD_PROCESS_TIMEOUT_SECONDS
            )
            progress.results[module_name] = ("ok", bool(result))
        except TimeoutError:
            progress.results[module_name] = ("timeout", None)
        except Exception as e:
            progress.results[module_name] = ("error", e)
    progress.current = None


async def determine_modules_to_process(
    object_id: UUID, temp_file_path: str, execution_order: list[str], failures: list[str] | None = None
) -> list[str]:
    """First pass: determine which modules should process this file.

    All checks run in one call to a worker thread (one round trip instead of one per module: each hop between the
    service loop and a worker costs up to several GIL switch intervals when other threads are busy). Each check has
    its own deadline; when one blocks past it, its worker is abandoned and the checks after it run on another one.
    A should_process that times out is skipped and listed in `failures`; other errors are only logged.
    """
    remaining = []
    for module_name in execution_order:
        if module_name in global_vars.global_module_map:
            remaining.append(module_name)
        else:
            logger.warning("Module not found", module_name=module_name)

    outcomes: dict[str, tuple[str, object]] = {}
    while remaining:
        progress = _ShouldProcessProgress()
        batch = list(remaining)
        try:
            await get_module_runner().run(
                "should_process",
                lambda batch=batch, progress=progress: _should_process_batch(
                    batch, object_id, temp_file_path, progress
                ),
                SHOULD_PROCESS_TIMEOUT_SECONDS,
                # Half a timeout of grace: a check stuck in an await is stopped by its own wait_for inside the worker
                # (which keeps the worker); this deadline only has to catch checks that block the worker's thread
                deadline=lambda progress=progress: progress.started + SHOULD_PROCESS_TIMEOUT_SECONDS * 1.5,
            )
            outcomes.update(progress.results)
        except ModuleTimeoutError:
            # Snapshot first: the abandoned worker may still record results for later modules
            outcomes.update(dict(progress.results))
            stuck = progress.current
            if stuck is not None and stuck not in outcomes:
                outcomes[stuck] = ("timeout", None)
        except Exception as e:
            logger.exception("Error running should_process checks", object_id=object_id, error=str(e))
            break
        remaining = [m for m in batch if m not in outcomes]

    modules_to_process = []
    for module_name in execution_order:
        kind, value = outcomes.get(module_name, ("missing", None))
        if kind == "ok" and value:
            modules_to_process.append(module_name)
        elif kind == "timeout":
            logger.error("should_process timed out", module_name=module_name, object_id=object_id)
            if failures is not None:
                error = ModuleTimeoutError(f"{module_name}.should_process", SHOULD_PROCESS_TIMEOUT_SECONDS)
                failures.append(f"{module_name}:{error}"[:150])
        elif kind == "error":
            logger.error("Error in should_process", module_name=module_name, error=str(value)[:300])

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
                ON CONFLICT (object_id, module_name)
                DO UPDATE SET result_data = EXCLUDED.result_data, updated_at = CURRENT_TIMESTAMP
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
                        ON CONFLICT DO NOTHING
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
