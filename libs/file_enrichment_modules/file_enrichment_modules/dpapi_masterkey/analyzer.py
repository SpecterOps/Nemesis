# enrichment_modules/dpapi_masterkey/analyzer.py
import posixpath
import re
from typing import TYPE_CHECKING, ClassVar
from uuid import UUID

from common.helpers import get_drive_from_path
from common.logger import get_logger
from common.models import EnrichmentResult
from common.models2.api import is_known_source
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.dpapi_masterkey.conflicts import masterkey_conflict_details, masterkey_conflict_finding
from file_enrichment_modules.module_loader import EnrichmentModule
from file_linking.helpers import add_file_linking
from nemesis_dpapi import DpapiManager, MasterKey, MasterKeyFile, MasterKeyType
from nemesis_dpapi.exceptions import WriteOnceViolationError

if TYPE_CHECKING:
    import asyncpg
    from nemesis_dpapi import DpapiManager


logger = get_logger(__name__)


class DPAPIMasterkeyAnalyzer(EnrichmentModule):
    name: str = "dpapi_masterkey"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None
        self.dpapi_manager: DpapiManager = None  # ty: ignore[invalid-assignment]  # set by file_enrichment at startup
        self.asyncpg_pool: asyncpg.Pool | None = None

        # the workflows this module should automatically run in
        self.workflows = ["default"]

        # GUID regex pattern
        self.guid_pattern = re.compile(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            re.IGNORECASE,
        )

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Check if this file should be processed as a DPAPI masterkey file.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file
        """
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

        # Check file size - masterkey files are typically small (usually less than 2KB)
        if file_enriched.size > 2048:
            return False

        if file_enriched.is_plaintext:
            return False

        # Check if filename matches GUID pattern
        file_name_lower = file_enriched.file_name.lower() if file_enriched.file_name else ""
        return self.guid_pattern.match(file_name_lower) is not None

    async def _find_existing_hive(self, file_enriched, target_hive_path: str) -> UUID | None:
        """Find an existing hive by path, in the masterkey file's project and source only."""
        if not self.asyncpg_pool:
            logger.warning("No connection pool available, cannot find existing hive")
            return None
        if not is_known_source(file_enriched.source):
            # Hives from an unknown origin may come from different machines: never pair them
            return None

        try:
            async with self.asyncpg_pool.acquire() as conn:
                # Look for existing hive by path
                result = await conn.fetchrow(
                    """
                    SELECT object_id
                    FROM files_enriched
                    WHERE source = $1
                    AND project_id = $3
                    AND LOWER(path) = LOWER($2)
                    ORDER BY timestamp DESC
                    LIMIT 1
                """,
                    file_enriched.source,
                    target_hive_path,
                    file_enriched.project_id,
                )

                if result:
                    return result["object_id"]

                # Fallback query: look for registry files by magic_type and enrichment results
                # Extract the hive type from the target path (e.g., SECURITY from .../Windows/System32/Config/SECURITY)
                target_hive_type = posixpath.basename(target_hive_path).upper()

                result = await conn.fetchrow(
                    """
                    SELECT fe.object_id
                    FROM files_enriched fe
                    JOIN enrichments e ON fe.object_id = e.object_id
                    WHERE fe.source = $1
                    AND fe.project_id = $3
                    AND fe.magic_type = 'MS Windows registry file, NT/2000 or above'
                    AND e.module_name = 'registry_hive'
                    AND e.result_data->'results'->'hive_type' = $2
                    ORDER BY fe.timestamp DESC
                    LIMIT 1
                """,
                    file_enriched.source,
                    f'"{target_hive_type}"',
                    file_enriched.project_id,
                )

                if result:
                    return result["object_id"]

        except Exception as e:
            logger.exception(f"Failed to find existing hive: {type(e).__name__}")

        return None

    async def _get_existing_hive_path(self, file_enriched, standard_path: str) -> str:
        """Get the actual path of an existing hive, or return the standard path if not found."""
        # First try to find an existing hive
        object_id = await self._find_existing_hive(file_enriched, standard_path)

        if object_id and self.asyncpg_pool:
            # Found an existing hive, get its actual path from the database
            try:
                async with self.asyncpg_pool.acquire() as conn:
                    result = await conn.fetchrow(
                        """
                        SELECT path
                        FROM files_enriched
                        WHERE object_id = $1
                        LIMIT 1
                    """,
                        object_id,
                    )

                    if result and result["path"]:
                        logger.debug("Found existing hive at a path other than the standard one", object_id=object_id)
                        return result["path"]
            except Exception as e:
                logger.exception(f"Failed to get path for existing hive {object_id}: {type(e).__name__}")

        # Fall back to standard path if not found or on error
        return standard_path

    async def _create_proactive_file_linkings(self, file_enriched):
        """Create proactive file linkings for the related registry hives."""
        if not is_known_source(file_enriched.source) or not file_enriched.path:
            return

        drive = get_drive_from_path(file_enriched.path) or ""
        # if not drive:
        #     logger.warning("Could not extract drive from path", object_id=file_enriched.object_id)
        #     return

        try:
            # Link to SYSTEM and SECURITY hives, needed to decrypt the SYSTEM masterkeys
            system_standard_path = f"{drive}/Windows/System32/Config/SYSTEM"
            security_standard_path = f"{drive}/Windows/System32/Config/SECURITY"

            system_path = await self._get_existing_hive_path(file_enriched, system_standard_path)
            security_path = await self._get_existing_hive_path(file_enriched, security_standard_path)

            await add_file_linking(
                project_id=file_enriched.project_id,
                source=file_enriched.source,
                source_file_path=file_enriched.path,
                linked_file_path=system_path,
                link_type="system_hive",
                collection_reason="Needed to decrypt the DPAPI_SYSTEM secret",
                connection_pool=self.asyncpg_pool,
            )

            await add_file_linking(
                project_id=file_enriched.project_id,
                source=file_enriched.source,
                source_file_path=file_enriched.path,
                linked_file_path=security_path,
                link_type="security_hive",
                collection_reason="Needed to decrypt the DPAPI_SYSTEM secret",
                connection_pool=self.asyncpg_pool,
            )

        except Exception as e:
            logger.exception(f"Failed to create proactive file linkings: {type(e).__name__}")

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process masterkey file and add to DPAPI manager.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file
        """

        try:
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
            enrichment_result = EnrichmentResult(module_name=self.name)

            # Parse the masterkey file
            if file_path:
                # Use provided file path
                masterkey_file = MasterKeyFile.from_file(file_path)
            else:
                # Download the file and parse it
                async with self.storage.download(
                    file_enriched.object_id, project_id=file_enriched.project_id
                ) as temp_file:
                    masterkey_file = MasterKeyFile.from_file(temp_file.name)

            # Policy bit 2: a system (LSA-protected) masterkey, decrypted with DPAPI_SYSTEM from SYSTEM/SECURITY
            if masterkey_file.policy and masterkey_file.policy.value & 2:
                await self._create_proactive_file_linkings(file_enriched)

            backup_key = masterkey_file.domain_backup_key
            mk = MasterKey(
                guid=masterkey_file.masterkey_guid,
                encrypted_key_usercred=masterkey_file.master_key,
                encrypted_key_backup=backup_key.raw_bytes if backup_key else None,
                backup_key_guid=backup_key.guid_key if backup_key else None,
                masterkey_type=MasterKeyType.from_path(file_enriched.path),
            )

            # The DPAPI manager handles all decryption automatically
            try:
                await self.dpapi_manager.upsert_masterkey(mk, project_id=file_enriched.project_id)
            except WriteOnceViolationError as e:
                # Another file already supplied different data for this GUID: one of them is corrupted or planted
                logger.exception(
                    "Masterkey file conflicts with the stored masterkey",
                    masterkey_guid=str(masterkey_file.masterkey_guid),
                    fields=e.fields,
                )
                enrichment_result.findings = [
                    masterkey_conflict_finding(self.name, file_enriched.object_id, [masterkey_conflict_details(e)])
                ]

            # Check if it was decrypted
            stored_mks = await self.dpapi_manager.get_masterkeys(
                guid=masterkey_file.masterkey_guid, project_id=file_enriched.project_id
            )
            was_decrypted = len(stored_mks) > 0 and stored_mks[0].is_decrypted

            if was_decrypted:
                logger.info(f"Successfully processed and decrypted masterkey {masterkey_file.masterkey_guid}")
            else:
                logger.debug(
                    f"Successfully processed masterkey {masterkey_file.masterkey_guid} (not decrypted - may need additional keys)"
                )

            # Prepare results data
            results_data = {
                "masterkey_guid": str(masterkey_file.masterkey_guid),
                "version": masterkey_file.version,
                "policy": masterkey_file.policy.value if masterkey_file.policy else 0,
                "has_master_key": masterkey_file.master_key is not None,
                "has_local_key": masterkey_file.local_key is not None,
                "has_backup_key": masterkey_file.backup_key is not None,
                "has_domain_backup_key": masterkey_file.domain_backup_key is not None,
            }

            enrichment_result.results = results_data
            return enrichment_result

        except Exception:
            logger.exception(message="Error in DPAPI masterkey process()")


def create_enrichment_module() -> EnrichmentModule:
    """Factory function that creates the analyzer."""
    return DPAPIMasterkeyAnalyzer()
