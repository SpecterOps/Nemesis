"""CNG file enrichment module.

This module processes Windows CNG (Cryptography Next Generation) key files,
parsing their structure and attempting to decrypt DPAPI-protected components.
"""

from typing import TYPE_CHECKING, ClassVar
from uuid import UUID

import yara_x
from chromium.cng_parser import (
    check_bcrypt_key_blob,
    extract_dpapi_blob_from_cng_property,
    extract_final_key_material,
    parse_cng_stream,
)
from chromium.local_state import retry_decrypt_state_keys_for_chromekey
from common.logger import get_logger
from common.models import EnrichmentResult
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.module_loader import EnrichmentModule
from nemesis_dpapi import Blob, BlobDecryptionError, DpapiManager, MasterKeyNotDecryptedError, MasterKeyNotFoundError

if TYPE_CHECKING:
    import asyncpg

logger = get_logger(__name__)


# One Chrome key per host (source) and masterkey; a decrypted key is never replaced by one that isn't (audit #27)
CHROME_KEY_UPSERT_SQL = """
INSERT INTO chromium.chrome_keys (
    originating_object_id,
    agent_id,
    source,
    project_id,
    key_masterkey_guid,
    key_bytes_enc,
    key_bytes_dec,
    key_is_decrypted
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
ON CONFLICT (project_id, source, key_masterkey_guid) DO UPDATE SET
    originating_object_id = EXCLUDED.originating_object_id,
    agent_id = EXCLUDED.agent_id,
    key_bytes_enc = EXCLUDED.key_bytes_enc,
    key_bytes_dec = EXCLUDED.key_bytes_dec,
    key_is_decrypted = EXCLUDED.key_is_decrypted
-- One key per host (source); a decrypted key is never replaced by one that isn't (audit #27)
WHERE chromium.chrome_keys.key_is_decrypted IS NOT TRUE OR EXCLUDED.key_is_decrypted IS TRUE
"""


# Identifies CNG key files (e.g. %ProgramData%\Microsoft\Crypto\SystemKeys\*, Chrome's "Google Chromekey1") by their
# structure rather than by one key's name length. Header (44 bytes, as in mimikatz's KULL_M_KEY_CNG_BLOB):
#   DWORD version (1), DWORD unk (0), DWORD name_len (bytes of the UTF-16LE key name), DWORD type,
#   DWORD public_properties_len, DWORD private_properties_len, DWORD private_key_len, BYTE unk[16]
# followed by the name, the public properties, then the DPAPI-protected private properties and private key.
# To keep false positives low the sizes must fit the file and a DPAPI blob (version 1 + the DPAPI provider GUID) must
# start exactly where the private properties or the private key section begins.
CNG_KEY_FILE_RULE = """
rule is_cng_file
{
    strings:
        // DPAPI blob header: dwVersion 1 + guidProvider {df9d8cd0-1501-11d1-8c7a-00c04fc297eb}
        $dpapi_blob = { 01 00 00 00 D0 8C 9D DF 01 15 D1 11 8C 7A 00 C0 4F C2 97 EB }

        // UTF-16LE description of the DPAPI blobs ("Private Key", "Private Key Properties")
        $priv_key = "Private Key" wide

    condition:
        filesize >= 44 and filesize < 0x100000 and
        uint32(0) == 1 and uint32(4) == 0 and
        uint32(8) >= 2 and uint32(8) <= 0x400 and uint32(8) % 2 == 0 and
        uint32(20) + uint32(24) > 0 and
        44 + uint32(8) + uint32(16) + uint32(20) + uint32(24) <= filesize and
        (
            $dpapi_blob at (44 + uint32(8) + uint32(16)) or
            $dpapi_blob at (44 + uint32(8) + uint32(16) + uint32(20))
        ) and
        $priv_key
}
"""


class CngFileAnalyzer(EnrichmentModule):
    name: str = "cng_analyzer"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None
        self.dpapi_manager: DpapiManager = None  # ty: ignore[invalid-assignment]  # set by file_enrichment at startup
        self.workflows = ["default"]
        self.asyncpg_pool: asyncpg.Pool | None = None  # Connection pool for database operations

        # Yara rule to identify CNG files
        self.yara_rule = yara_x.compile(CNG_KEY_FILE_RULE)

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Check if this file should be processed as a CNG file.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file
        """
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

        # CNG files are typically small (< 10KB)
        if file_enriched.size > 10000:
            return False

        if file_path:
            with open(file_path, "rb") as f:
                file_bytes = f.read()
        else:
            file_bytes = await self.storage.download_bytes(file_enriched.object_id, project_id=file_enriched.project_id)

        should_run = len(self.yara_rule.scan(file_bytes).matching_rules) > 0
        return should_run

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process CNG file.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file
        """

        try:
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
            enrichment_result = EnrichmentResult(module_name=self.name)

            logger.info("Processing CNG file", object_id=file_enriched.object_id)

            # Parse the CNG file
            if file_path:
                with open(file_path, "rb") as f:
                    cng_file = parse_cng_stream(f)
            else:
                async with self.storage.download(
                    file_enriched.object_id, project_id=file_enriched.project_id
                ) as temp_file:
                    with open(temp_file.name, "rb") as f:
                        cng_file = parse_cng_stream(f)

            if not cng_file:
                logger.error("Failed to parse CNG file", object_id=file_enriched.object_id)
                return None

            logger.info(
                "Parsed CNG file: "
                f"version={cng_file.version}, type={cng_file.type}, "
                f"has_public_key={cng_file.public_key is not None}, "
                f"has_private_key={cng_file.private_key is not None}, "
                f"has_private_props={cng_file.private_properties is not None}"
            )

            # Display public properties
            if cng_file.public_properties:
                logger.info(f"Found {len(cng_file.public_properties)} public properties:")

            # Attempt to decrypt private properties (DPAPI blob)
            if cng_file.private_properties:
                logger.info("Attempting to decrypt private properties DPAPI blob...")
                await self._decrypt_private_properties(cng_file.private_properties, file_enriched.project_id)

            # Attempt to decrypt private key
            private_key_result = None
            if cng_file.private_key:
                logger.info("Attempting to decrypt private key...")
                private_key_result = await self._decrypt_private_key(file_enriched, cng_file.private_key, cng_file.name)

            enrichment_result.results = {
                "cng_file_name": cng_file.name,
                "version": cng_file.version,
                "type": cng_file.type,
                "has_public_key": cng_file.public_key is not None,
                "has_private_key": cng_file.private_key is not None,
                "has_private_properties": cng_file.private_properties is not None,
                "public_properties_count": len(cng_file.public_properties),
            }

            # Add private key decryption results if available
            if private_key_result:
                enrichment_result.results["private_key_masterkey_guid"] = private_key_result["masterkey_guid"]
                enrichment_result.results["private_key_is_decrypted"] = private_key_result["is_decrypted"]
                if private_key_result.get("decrypted_key_hex"):
                    enrichment_result.results["private_key_decrypted_hex"] = private_key_result["decrypted_key_hex"]

            return enrichment_result

        except Exception:
            logger.exception("Error in CNG file processing", object_id=object_id)
            return None

    async def _decrypt_private_properties(self, private_props_blob: bytes, project_id: UUID) -> None:
        """Attempt to decrypt private properties DPAPI blob.

        Args:
            private_props_blob: Raw DPAPI blob bytes
        """

        # ref https://github.com/gentilkiwi/mimikatz/blob/152b208916c27d7d1fc32d10e64879721c4d06af/modules/kull_m_key.h#L12
        #   can't forget the null terminator ;)
        cng_key_properties_entropy = b"6jnkd5J3ZdQDtrsu\x00"

        try:
            # Parse as DPAPI blob
            blob = Blob.from_bytes(private_props_blob)
            logger.info(f"Private properties blob uses masterkey: {blob.masterkey_guid}")

            # Attempt decryption
            try:
                decrypted_props = await self.dpapi_manager.decrypt_blob(
                    blob, entropy=cng_key_properties_entropy, project_id=project_id
                )
                logger.info(f"Successfully decrypted private properties! Size: {len(decrypted_props)} bytes")

                # Try to parse decrypted properties
                from chromium.cng_parser import parse_cng_properties

                properties = parse_cng_properties(decrypted_props)
                if properties:
                    logger.info(f"Found {len(properties)} decrypted private properties:")
                    for prop in properties:
                        logger.info(f"  - {prop.name}: {len(prop.data)} bytes")

            except (MasterKeyNotDecryptedError, MasterKeyNotFoundError) as e:
                logger.debug(
                    f"Cannot decrypt private properties: masterkey {blob.masterkey_guid} not available",
                    reason=type(e).__name__,
                )
            except BlobDecryptionError as e:
                logger.warning(
                    f"Failed to decrypt private properties blob: {type(e).__name__}", masterkey_guid=blob.masterkey_guid
                )

        except Exception as e:
            logger.warning(f"Error processing private properties as DPAPI blob: {type(e).__name__}")

    async def _store_chrome_key(
        self, file_enriched, masterkey_guid: UUID, encrypted_bytes: bytes, decrypted_bytes: bytes | None = None
    ) -> None:
        """Store Chrome key data in the database.

        Args:
            file_enriched: File enrichment metadata
            masterkey_guid: GUID of the masterkey used to encrypt the key
            encrypted_bytes: Raw DPAPI blob bytes
            decrypted_bytes: Final 32-byte decrypted key material (if available)
        """
        if not self.asyncpg_pool:
            logger.warning("No asyncpg pool available, cannot store Chrome key")
            return

        try:
            async with self.asyncpg_pool.acquire() as conn:
                await conn.execute(
                    CHROME_KEY_UPSERT_SQL,
                    file_enriched.object_id,
                    file_enriched.agent_id,
                    file_enriched.source,
                    file_enriched.project_id,
                    masterkey_guid,
                    encrypted_bytes,
                    decrypted_bytes,
                    decrypted_bytes is not None,
                )

            logger.info(
                "Stored Chrome key",
                object_id=file_enriched.object_id,
                masterkey_guid=str(masterkey_guid),
                decrypted=decrypted_bytes is not None,
            )

            # If we successfully decrypted the chromekey, try to decrypt any waiting state_keys
            if decrypted_bytes is not None:
                try:
                    state_keys_result = await retry_decrypt_state_keys_for_chromekey(
                        file_enriched.source,
                        decrypted_bytes,
                        self.asyncpg_pool,
                        project_id=file_enriched.project_id,
                    )
                    logger.info(
                        "Completed retroactive state_key decryption for newly decrypted chromekey",
                        object_id=file_enriched.object_id,
                        masterkey_guid=str(masterkey_guid),
                        attempted=state_keys_result.get("state_keys_attempted"),
                        decrypted=state_keys_result.get("state_keys_decrypted"),
                    )
                except Exception as e:
                    logger.warning(
                        "Error retrying state_keys after chromekey decryption in CNG analyzer",
                        object_id=file_enriched.object_id,
                        error=type(e).__name__,
                    )

        except Exception as e:
            logger.exception(f"Failed to store Chrome key: {type(e).__name__}")

    async def _decrypt_private_key(
        self, file_enriched, private_key_data: bytes, cng_file_name: str = ""
    ) -> dict | None:
        """Attempt to decrypt private key data and store in database.

        Args:
            file_enriched: File enrichment metadata
            private_key_data: Raw private key bytes (direct DPAPI blob)
            cng_file_name: Name of the CNG file (to check if it's "Google Chromekey1")

        Returns:
            Dict with masterkey_guid, is_decrypted, and decrypted_key_hex (if decrypted)
        """
        try:
            # ref https://github.com/gentilkiwi/mimikatz/blob/152b208916c27d7d1fc32d10e64879721c4d06af/modules/kull_m_key.h#L13
            #   can't forget the null terminator ;)
            cng_key_blob_entropy = b"xT5rZW5qVVbrvpuA\x00"

            # Try to parse as DPAPI blob directly (CNG private keys are direct DPAPI blobs)
            try:
                blob = Blob.from_bytes(private_key_data)
                logger.debug(f"Private key is DPAPI encrypted with masterkey: {blob.masterkey_guid}")

                # Attempt decryption
                decrypted_key = None
                final_key_material = None

                try:
                    decrypted_key = await self.dpapi_manager.decrypt_blob(
                        blob, entropy=cng_key_blob_entropy, project_id=file_enriched.project_id
                    )
                    logger.info(f"Successfully decrypted private key! Size: {len(decrypted_key)} bytes")

                    # Check for BCRYPT_KEY_DATA_BLOB_HEADER
                    if check_bcrypt_key_blob(decrypted_key):
                        # Extract final 32-byte key material
                        final_key_material = extract_final_key_material(decrypted_key)
                        if final_key_material:
                            logger.debug("Extracted final 32-byte key material for database storage")

                except (MasterKeyNotDecryptedError, MasterKeyNotFoundError) as e:
                    logger.debug(
                        f"Cannot decrypt private key: masterkey {blob.masterkey_guid} not available",
                        reason=type(e).__name__,
                    )
                except BlobDecryptionError as e:
                    logger.warning(
                        f"Failed to decrypt private key blob: {type(e).__name__}", masterkey_guid=blob.masterkey_guid
                    )

                # Store in database only if this is Google Chromekey1
                if cng_file_name == "Google Chromekey1":
                    await self._store_chrome_key(
                        file_enriched=file_enriched,
                        masterkey_guid=blob.masterkey_guid,
                        encrypted_bytes=private_key_data,
                        decrypted_bytes=final_key_material,
                    )

                # Return results
                result = {"masterkey_guid": str(blob.masterkey_guid), "is_decrypted": final_key_material is not None}
                if final_key_material:
                    result["decrypted_key_hex"] = final_key_material.hex()

                return result

            except Exception as e:
                # If direct parsing fails, try extracting from property wrapper
                logger.debug(f"Direct DPAPI parsing failed ({type(e).__name__}), trying property extraction...")
                dpapi_blob_data = extract_dpapi_blob_from_cng_property(private_key_data)

                if dpapi_blob_data and dpapi_blob_data != private_key_data:
                    logger.debug(f"Extracted {len(dpapi_blob_data)} bytes from property wrapper")
                    try:
                        blob = Blob.from_bytes(dpapi_blob_data)
                        logger.debug(f"Extracted blob uses masterkey: {blob.masterkey_guid}")

                        # Attempt decryption
                        final_key_material = None
                        try:
                            decrypted_key = await self.dpapi_manager.decrypt_blob(
                                blob, entropy=cng_key_blob_entropy, project_id=file_enriched.project_id
                            )
                            logger.info(
                                f"Successfully decrypted extracted private key! Size: {len(decrypted_key)} bytes"
                            )

                            if check_bcrypt_key_blob(decrypted_key):
                                # Extract final 32-byte key material
                                final_key_material = extract_final_key_material(decrypted_key)
                                if final_key_material:
                                    logger.info("Extracted final 32-byte key material for database storage")

                        except Exception as decrypt_error:
                            logger.warning(f"Failed to decrypt extracted blob: {type(decrypt_error).__name__}")

                        # Store in database only if this is Google Chromekey1
                        if cng_file_name == "Google Chromekey1":
                            await self._store_chrome_key(
                                file_enriched=file_enriched,
                                masterkey_guid=blob.masterkey_guid,
                                encrypted_bytes=dpapi_blob_data,
                                decrypted_bytes=final_key_material,
                            )

                        # Return results
                        result = {
                            "masterkey_guid": str(blob.masterkey_guid),
                            "is_decrypted": final_key_material is not None,
                        }
                        if final_key_material:
                            result["decrypted_key_hex"] = final_key_material.hex()

                        return result

                    except Exception as e2:
                        logger.warning(f"Failed to process extracted blob: {type(e2).__name__}")

        except Exception as e:
            logger.warning(f"Error processing private key: {type(e).__name__}")

        return None


def create_enrichment_module() -> EnrichmentModule:
    """Factory function that creates the analyzer."""
    return CngFileAnalyzer()
