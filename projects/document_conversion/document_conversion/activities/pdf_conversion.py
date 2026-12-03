"""PDF conversion activities."""

import asyncio
import os
from typing import BinaryIO

import document_conversion.global_vars as global_vars
import httpx
from common.dapr_auth import dapr_api_headers
from common.helpers import as_uuid, can_convert_to_pdf
from common.log_safety import mask
from common.logger import get_logger
from common.models import Transform
from common.state_helpers import get_file_enriched_async
from common.storage import StorageS3
from common.workflows.setup import workflow_activity
from dapr.ext.workflow.workflow_activity_context import WorkflowActivityContext
from document_conversion.activities.storage_io import downloaded

logger = get_logger(__name__)

storage = StorageS3()


@workflow_activity
async def convert_to_pdf(ctx: WorkflowActivityContext, file_input: dict) -> dict | None:
    """Convert file to PDF using Gotenberg."""
    assert global_vars.gotenberg_url is not None, "gotenberg_url must be initialized"
    assert global_vars.tracking_service is not None, "tracking_service must be initialized"

    object_id = as_uuid(file_input.get("object_id"))
    result = None

    try:
        file_enriched = await get_file_enriched_async(object_id, global_vars.asyncpg_pool)

        if not can_convert_to_pdf(file_enriched.file_name):
            return None

        # excel docs need to be shown in landscape
        landscape = f"{file_enriched.extension}".lower() in [
            ".xls",
            ".xlsb",
            ".xlsm",
            ".xlsx",
            ".xlt",
            ".xltm",
            ".xltx",
            ".xlw",
        ]

        async with downloaded(storage, file_enriched.object_id) as temp_file:
            temp_file_with_ext = f"{temp_file.name}.{file_enriched.extension}"
            file_data = await asyncio.to_thread(_open_renamed, temp_file.name, temp_file_with_ext)

            try:
                files = {"file": file_data}
                data = {}

                if landscape:
                    data["landscape"] = "true"

                # Use httpx async client instead of requests
                async with httpx.AsyncClient(timeout=180.0) as client:
                    response = await client.post(
                        global_vars.gotenberg_url,
                        files=files,
                        data=data,
                        headers=dapr_api_headers(),
                    )

                if response.status_code == 200:
                    object_id = await asyncio.to_thread(storage.upload, response.content)

                    transform = Transform(
                        type="converted_pdf",
                        object_id=object_id,
                        metadata={
                            "file_name": f"{file_enriched.file_name}.pdf",
                            "display_type_in_dashboard": "pdf",
                            "display_title": "Converted PDF",
                        },
                    )

                    # Record success in database
                    await global_vars.tracking_service.update_enrichment_results(
                        instance_id=ctx.workflow_id,
                        success_list=["convert_to_pdf"],
                    )

                    logger.debug("File successfully converted to PDF with Gotenberg", object_id=file_enriched.object_id)

                    result = transform.model_dump()
                    return result
                else:
                    logger.error(
                        "Error calling Gotenberg",
                        status_code=response.status_code,
                        response_text=mask(response.text),
                    )

                    # Record failure in database due to Gotenberg error
                    await global_vars.tracking_service.update_enrichment_results(
                        instance_id=ctx.workflow_id,
                        failure_list=[f"convert_to_pdf:Gotenberg returned status code {response.status_code}"],
                    )

                    return None

            finally:
                await asyncio.to_thread(_close_and_rename, file_data, temp_file_with_ext, temp_file.name)

    except Exception as e:
        logger.exception(message="Error in PDF conversion", object_id=object_id)

        # Record failure in database
        try:
            await global_vars.tracking_service.update_enrichment_results(
                instance_id=ctx.workflow_id,
                failure_list=[f"convert_to_pdf:{str(e)[:100]}"],
            )
        except Exception as db_error:
            logger.exception(f"Failed to update convert_to_pdf failure in database: {str(db_error)}")

        raise


def _open_renamed(path: str, new_path: str) -> BinaryIO:
    """Rename `path` to `new_path` (Gotenberg goes by the extension) and open it. Blocking."""
    os.rename(path, new_path)
    try:
        return open(new_path, "rb")
    except BaseException:
        os.rename(new_path, path)
        raise


def _close_and_rename(file_data: BinaryIO, path: str, original_path: str) -> None:
    """Close the file and give it back its original name, so the download's temp file is deleted. Blocking."""
    try:
        file_data.close()
    finally:
        os.rename(path, original_path)
