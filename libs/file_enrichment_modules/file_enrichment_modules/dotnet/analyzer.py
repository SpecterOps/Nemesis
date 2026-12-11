# enrichment_modules/dotnet_analyzer/analyzer.py
import hashlib
import json
from pathlib import Path
from typing import ClassVar
from uuid import UUID

import dnfile
from common.logger import get_logger
from common.models import DotNetInput, EnrichmentResult
from common.queues import DOTNET_INPUT_TOPIC, DOTNET_PUBSUB
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from dapr.aio.clients import DaprClient
from file_enrichment_modules.module_loader import EnrichmentModule

logger = get_logger(__name__)


def get_typerefs(assembly):
    """Extract TypeRef information from .NET assembly."""
    tr = assembly.net.mdtables.TypeRef
    if not tr or tr.num_rows < 1 or not tr.rows:
        return {}

    typerefs = {}
    for row in tr:
        if row.TypeNamespace.value in typerefs:
            typerefs[row.TypeNamespace.value].append(row.TypeName.value)
        else:
            typerefs[row.TypeNamespace.value] = [row.TypeName.value]

    return typerefs


def _hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def process_resources(assembly):
    """Process and hash .NET assembly resources.

    Plain resources are keyed by their manifest name. Each entry of a .resources ResourceSet gets its own key,
    "<resource name>/<entry name>", so one set's entries no longer overwrite each other.
    """
    resources = {}

    def add(key: str, data: bytes) -> None:
        unique_key = key
        n = 2
        while unique_key in resources:  # duplicate names in crafted metadata: keep every entry
            unique_key = f"{key}#{n}"
            n += 1
        resources[unique_key] = _hashes(data)

    for r in assembly.net.resources:
        if isinstance(r.data, bytes):
            add(str(r.name), r.data)
        elif isinstance(r.data, dnfile.resource.ResourceSet):
            if not r.data.entries:
                continue
            for index, entry in enumerate(r.data.entries):
                if isinstance(entry.data, bytes) and entry.data:
                    entry_name = entry.name if entry.name is not None else f"<entry {index}>"
                    add(f"{r.name}/{entry_name}", entry.data)

    return resources


def parse_dotnet_assembly(filename: str | Path) -> dict:
    """
    Parses a .NET assembly file and returns a dictionary of .NET specific data.
    """
    result = {
        "dotnet_version": None,
        "impl_map_entries": [],
        "resources": {},
        "typerefs": {},
    }

    try:
        assembly = dnfile.dnPE(str(filename))

        if assembly.net:
            # .NET version
            if assembly.net.metadata and assembly.net.metadata.struct:
                result["dotnet_version"] = str(assembly.net.metadata.struct.Version)

            # P/Invoke type signatures
            try:
                mdtables = assembly.net.mdtables
                if mdtables and mdtables.ImplMap:
                    for row in mdtables.ImplMap:
                        entry = {
                            "module_name": str(row.ImportScope.row.Name) if row.ImportScope.row else None,
                            "function_name": str(row.ImportName),
                        }
                        result["impl_map_entries"].append(entry)
            except Exception:
                logger.exception("Exception parsing impl entries")

            # Resources
            try:
                result["resources"] = process_resources(assembly)
            except Exception as e:
                logger.exception(f"Exception parsing resources: {type(e).__name__}")

            # TypeRefs
            try:
                result["typerefs"] = get_typerefs(assembly)
            except Exception as e:
                logger.exception(f"Exception parsing typerefs: {type(e).__name__}")

    except Exception as e:
        logger.exception(f"Error parsing .NET assembly file: {type(e).__name__}")
        return result

    return result


class DotNetAnalyzer(EnrichmentModule):
    name: str = "dotnet_analyzer"
    dependencies: ClassVar[list[str]] = ["pe"]

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None
        # the workflows this module should automatically run in
        self.workflows = ["default"]

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Determine if this module should run."""
        # get the current `file_enriched` from the database backend
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
        should_run = "mono/.net assembly" in file_enriched.magic_type.lower()

        return should_run

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process file using the dotnet service."""
        try:
            # get the current `file_enriched` FileEnriched object from the database backend
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

            # publish a `dotnet-input` message for the process-heavy decompilation and InspectAssembly analysis in `dotnet_service`
            dotnet_input = DotNetInput(
                object_id=object_id, file_name=file_enriched.file_name, project_id=file_enriched.project_id
            )
            async with DaprClient() as client:
                await client.publish_event(
                    pubsub_name=DOTNET_PUBSUB,
                    topic_name=DOTNET_INPUT_TOPIC,
                    data=json.dumps(dotnet_input.model_dump()),
                    data_content_type="application/json",
                )

            enrichment = EnrichmentResult(module_name=self.name, dependencies=self.dependencies)

            # Get results from local parsing
            if file_path:
                enrichment.results = {"parsed": parse_dotnet_assembly(file_path)}
            else:
                async with self.storage.download(
                    file_enriched.object_id, project_id=file_enriched.project_id
                ) as temp_file:
                    enrichment.results = {"parsed": parse_dotnet_assembly(temp_file.name)}

            return enrichment

        except Exception:
            logger.exception(message="Error processing file", file_object_id=object_id)


def create_enrichment_module() -> EnrichmentModule:
    return DotNetAnalyzer()
