# enrichment_modules/lsass_dump/analyzer.py
import os
import tempfile
import textwrap
from typing import TYPE_CHECKING, ClassVar
from uuid import UUID

from common.logger import get_logger
from common.models import EnrichmentResult, FileObject, Finding, FindingCategory, FindingOrigin, Transform
from common.settings import cached_settings
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.dpapi_masterkey.conflicts import masterkey_conflict_details, masterkey_conflict_finding
from file_enrichment_modules.isolation import IsolatedCallError, run_isolated
from file_enrichment_modules.lsass_dump import parsing
from file_enrichment_modules.module_loader import EnrichmentModule
from file_enrichment_modules.settings import LsassSettings
from nemesis_dpapi import DpapiManager, MasterKey, MasterKeyType
from nemesis_dpapi.core import PlaintextSource
from nemesis_dpapi.exceptions import WriteOnceViolationError

if TYPE_CHECKING:
    from nemesis_dpapi import DpapiManager

logger = get_logger(__name__)

# Dumps larger than this are not parsed
_settings = cached_settings(LsassSettings)
LSASS_DUMP_MAX_FILE_SIZE = _settings.lsass_dump_max_file_size
# pypykatz runs in a child process that is killed after this many seconds (keep below ENRICHMENT_MODULE_TIMEOUT_SECONDS)
LSASS_PARSE_TIMEOUT_SECONDS = _settings.lsass_parse_timeout_seconds
# Address-space limit of that child process
LSASS_PARSE_MEMORY_LIMIT_BYTES = _settings.lsass_parse_memory_limit_bytes


# Severity of the LSASS finding by what was extracted
SEVERITY_SECRETS = 9  # plaintext passwords, NT/LM hashes, Kerberos AES keys or valid TGTs
SEVERITY_KEYS_OR_TICKETS = 7  # only DPAPI masterkeys or Kerberos service/expired tickets


def _session_has_kerberos_keys(session: dict) -> bool:
    return any(
        cred.get("aes128") or cred.get("aes256")
        for cred in session.get("credentials_by_ssp", {}).get("kerberos_creds", [])
    )


def credential_severity(logon_sessions: list, credentials: list, ticket_count: int, masterkeys: list) -> int | None:
    """Severity for what a dump yielded, or None when nothing sensitive was extracted.

    `credentials` (from parsing.parse_lsass_dump) holds password/hash entries, DPAPI masterkey entries and valid TGTs.
    """
    if any(c.get("password") or c.get("nthash") or c.get("lmhash") or c.get("ticket") for c in credentials):
        return SEVERITY_SECRETS
    if any(_session_has_kerberos_keys(s) for s in logon_sessions):
        return SEVERITY_SECRETS
    if masterkeys or ticket_count or any(c.get("masterkey") for c in credentials):
        return SEVERITY_KEYS_OR_TICKETS
    return None


# adapted from/inspired by https://github.com/login-securite/lsassy/blob/9682127364f6f64ce190e8b7f03cdfa1dd457066/lsassy/parser.py (MIT License)
class LsassDumpParser(EnrichmentModule):
    name: str = "lsass_dump"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None
        # the workflows this module should automatically run in
        self.workflows = ["default"]
        self.dpapi_manager: DpapiManager = None  # ty: ignore[invalid-assignment]  # set by file_enrichment at startup
        self.size_limit = LSASS_DUMP_MAX_FILE_SIZE

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Determine if this module should run based on file type."""
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
        if file_enriched.size > self.size_limit:
            return False
        return "mini dump crash report" in file_enriched.magic_type.lower()

    async def _parse_lsass_dump(
        self, dump_file_path: str, target_hostname: str = "unknown", *, project_id: UUID
    ) -> dict | None:
        """Parse an LSASS dump with pypykatz in a resource-limited child process.

        Extracted DPAPI masterkeys are added to the DPAPI store, for project `project_id` only; conflicts with stored
        masterkeys are returned in the result's "masterkey_conflicts".
        Returns the result of parsing.parse_lsass_dump, or None if the dump is too large or cannot be parsed in time.
        """
        file_size = os.path.getsize(dump_file_path)
        if file_size > self.size_limit:
            logger.warning("Skipping oversized LSASS dump", size=file_size, max_size=self.size_limit)
            return None

        try:
            parsed = await run_isolated(
                parsing.__name__,
                parsing.parse_lsass_dump.__name__,
                dump_file_path,
                target_hostname,
                timeout=LSASS_PARSE_TIMEOUT_SECONDS,
                memory_limit=LSASS_PARSE_MEMORY_LIMIT_BYTES,
            )
        except (TimeoutError, IsolatedCallError) as e:
            logger.warning("LSASS dump parsing failed or timed out", error=type(e).__name__)
            return None

        parsed["masterkey_conflicts"] = await self._store_masterkeys(parsed.get("dpapi_masterkeys", []), project_id)
        return parsed

    async def _store_masterkeys(self, dpapi_masterkeys: list[dict], project_id: UUID) -> list[dict]:
        """Add the masterkeys extracted from a dump to the DPAPI store.

        A plaintext from a dump cannot be checked against the masterkey file without the user's credential, so it is
        stored unverified (source 'lsass'); a credential or DPAPI_SYSTEM decryption later verifies or replaces it.

        Returns:
            One masterkey_conflict_details() entry per masterkey that disagrees with the stored record.
        """
        conflicts: list[dict] = []
        for entry in dpapi_masterkeys:
            if not self.dpapi_manager:
                logger.warning("self.dpapi_manager not initialized!")
                return conflicts
            try:
                plaintext_key = bytes.fromhex(entry["masterkey"]) if entry.get("masterkey") else None
                plaintext_key_sha1 = bytes.fromhex(entry["sha1_masterkey"]) if entry.get("sha1_masterkey") else None
                mk = MasterKey(
                    guid=UUID(entry["guid"]),
                    masterkey_type=MasterKeyType.UNKNOWN,
                    plaintext_key=plaintext_key,
                    plaintext_key_sha1=plaintext_key_sha1,
                    plaintext_source=PlaintextSource.LSASS if plaintext_key or plaintext_key_sha1 else None,
                )
                await self.dpapi_manager.upsert_masterkey(mk, project_id=project_id)
                logger.info("Inserted masterkey from lsass dump into DPAPI manager", masterkey_guid=entry["guid"])
            except WriteOnceViolationError as e:
                # The store already holds a different key for this GUID (merging fills NULL fields, so only a
                # genuine disagreement lands here)
                logger.exception(
                    "LSASS masterkey conflicts with the stored masterkey", masterkey_guid=entry["guid"], fields=e.fields
                )
                conflicts.append(masterkey_conflict_details(e))
            except Exception as e:
                logger.warning(
                    f"Inserting master key failed, skipping masterkey database update. Error: {type(e).__name__}"
                )
        return conflicts

    async def _create_finding_summary(
        self, logon_sessions: list, credentials: list, ticket_count: int, masterkeys: list
    ) -> str:
        """Creates a markdown summary for the LSASS dump findings."""
        summary = "# LSASS Dump Analysis Results\n\n"

        # Summary statistics
        summary += f"**Total Logon Sessions**: {len(logon_sessions)}\n\n"
        summary += f"**Total Credentials Found**: {len(credentials)}\n\n"
        summary += f"**Total Tickets Found**: {ticket_count}\n\n"
        summary += f"**Total DPAPI Masterkeys**: {len(masterkeys)}\n\n\n"

        # Process each logon session
        for i, session in enumerate(logon_sessions, 1):
            summary += f"## Logon Session {i}\n\n"

            # Session metadata
            summary += f"* **Authentication ID**: `{session.get('authentication_id', 'N/A')}`\n"
            summary += f"* **Session ID**: `{session.get('session_id', 'N/A')}`\n"
            summary += f"* **Username**: `{session.get('username', 'N/A')}`\n"
            summary += f"* **Domain**: `{session.get('domainname', 'N/A')}`\n"
            summary += f"* **Logon Server**: `{session.get('logon_server', 'N/A')}`\n"
            summary += f"* **Logon Time**: `{session.get('logon_time', 'N/A')}`\n"
            summary += f"* **SID**: `{session.get('sid', 'N/A')}`\n"
            summary += f"* **LUID**: `{session.get('luid', 'N/A')}`\n\n"

            # Credentials by SSP
            creds_by_ssp = session.get("credentials_by_ssp", {})
            if creds_by_ssp:
                for ssp, creds in creds_by_ssp.items():
                    if creds:
                        summary += f"### {ssp.upper().replace('_', ' ')}\n\n"

                        for j, cred in enumerate(creds, 1):
                            summary += f"**Credential {j}:**\n"

                            for key, value in cred.items():
                                if value is not None and value != "":
                                    if key in [
                                        "NThash",
                                        "LMHash",
                                        "SHAHash",
                                        "DPAPI",
                                        "aes128",
                                        "aes256",
                                        "masterkey",
                                        "sha1_masterkey",
                                    ]:
                                        summary += f"* **{key}**: `{value}`\n"
                                    elif key == "tickets" and isinstance(value, list) and value:
                                        summary += f"* **Tickets**: {len(value)} found\n"
                                        for i, ticket in enumerate(value, 1):
                                            summary += f"  * **Ticket {i}**: Service=`{ticket.get('service_name', 'N/A')}`, Client=`{ticket.get('client_name', 'N/A')}`, Domain=`{ticket.get('domain_name', 'N/A')}`, EndTime=`{ticket.get('end_time', 'N/A')}`\n"
                                    else:
                                        summary += f"* **{key.title()}**: `{value}`\n"
                            summary += "\n"
            else:
                summary += "*No credentials found for this session.*\n\n"

            summary += "---\n\n"

        return summary

    async def _analyze_lsass_dump_file(self, file_path: str, file_enriched) -> EnrichmentResult | None:
        """Analyze LSASS dump file and generate enrichment result.

        Args:
            file_path: Path to the LSASS dump file to analyze
            file_enriched: File enrichment data

        Returns:
            EnrichmentResult or None if analysis fails
        """
        enrichment_result = EnrichmentResult(module_name=self.name, dependencies=self.dependencies)

        parsed = await self._parse_lsass_dump(file_path, file_enriched.file_name, project_id=file_enriched.project_id)
        if parsed is None:
            return None

        logon_sessions = parsed["logon_sessions"]
        credentials_data = parsed["credentials"]
        ticket_count = parsed["ticket_count"]
        masterkeys = parsed["masterkeys"]

        if not len(logon_sessions):
            logger.error("Failed to parse LSASS dump file")
            return None

        severity = credential_severity(logon_sessions, credentials_data, ticket_count, masterkeys)

        masterkey_conflicts = parsed.get("masterkey_conflicts") or []
        if masterkey_conflicts:
            enrichment_result.findings = [
                masterkey_conflict_finding(self.name, file_enriched.object_id, masterkey_conflicts)
            ]

        if logon_sessions:
            if severity is not None:
                summary_markdown = await self._create_finding_summary(
                    logon_sessions, credentials_data, ticket_count, masterkeys
                )
                display_data = FileObject(type="finding_summary", metadata={"summary": summary_markdown})
                finding = Finding(
                    category=FindingCategory.CREDENTIAL,
                    finding_name="lsass_credentials_detected",
                    origin_type=FindingOrigin.ENRICHMENT_MODULE,
                    origin_name=self.name,
                    object_id=file_enriched.object_id,
                    severity=severity,
                    raw_data={
                        "logon_sessions": logon_sessions,
                        "credentials": credentials_data,
                        "ticket_count": ticket_count,
                        "masterkey_count": len(masterkeys),
                    },
                    data=[display_data],
                )
                enrichment_result.findings = [finding, *(enrichment_result.findings or [])]
            enrichment_result.results = {
                "logon_sessions": logon_sessions,
                "credentials": credentials_data,
                "ticket_count": ticket_count,
                "masterkey_count": len(masterkeys),
            }

            # Create a displayable version of the results
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as tmp_display_file:
                yaml_output = []
                yaml_output.append("LSASS Dump Analysis Results")
                yaml_output.append("===========================\n")

                yaml_output.append(f"Total Logon Sessions: {len(logon_sessions)}")
                yaml_output.append(f"Total Credentials: {len(credentials_data)}")
                yaml_output.append(f"Total Tickets: {ticket_count}")
                yaml_output.append(f"Total Masterkeys: {len(masterkeys)}\n")

                for i, session in enumerate(logon_sessions, 1):
                    yaml_output.append(f"Logon Session {i}:")
                    yaml_output.append(f"   Authentication ID: {session.get('authentication_id', 'N/A')}")
                    yaml_output.append(f"   Username: {session.get('username', 'N/A')}")
                    yaml_output.append(f"   Domain: {session.get('domainname', 'N/A')}")
                    yaml_output.append(f"   Logon Server: {session.get('logon_server', 'N/A')}")
                    yaml_output.append(f"   Logon Time: {session.get('logon_time', 'N/A')}")
                    yaml_output.append(f"   SID: {session.get('sid', 'N/A')}")
                    yaml_output.append(f"   LUID: {session.get('luid', 'N/A')}")

                    creds_by_ssp = session.get("credentials_by_ssp", {})
                    if creds_by_ssp:
                        for ssp, creds in creds_by_ssp.items():
                            yaml_output.append(f"   {ssp.upper()}:")
                            for j, cred in enumerate(creds, 1):
                                yaml_output.append(f"      Credential {j}:")
                                for key, value in cred.items():
                                    if value is not None and value != "":
                                        if key == "tickets" and isinstance(value, list) and value:
                                            yaml_output.append(f"         {key}: {len(value)} tickets found")
                                            for k, ticket in enumerate(value, 1):
                                                yaml_output.append(
                                                    f"            Ticket {k}: Service={ticket.get('service_name', 'N/A')}, Client={ticket.get('client_name', 'N/A')}, Domain={ticket.get('domain_name', 'N/A')}, EndTime={ticket.get('end_time', 'N/A')}"
                                                )
                                        else:
                                            yaml_output.append(f"         {key}: {value}")
                    yaml_output.append("")  # Add empty line between sessions

                display = textwrap.indent("\n".join(yaml_output), "   ")
                tmp_display_file.write(display)
                tmp_display_file.flush()

                object_id = await self.storage.upload_file(tmp_display_file.name, project_id=file_enriched.project_id)

                displayable_parsed = Transform(
                    type="displayable_parsed",
                    object_id=object_id,
                    metadata={
                        "file_name": f"{file_enriched.file_name}_lsass_analysis.txt",
                        "display_type_in_dashboard": "monaco",
                        "default_display": True,
                    },
                )
                enrichment_result.transforms = [displayable_parsed]

        return enrichment_result

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Async helper for process method."""

        logger.debug("Starting async processing of LSASS dump", object_id=object_id)
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

        # Use provided file_path if available, otherwise download
        if file_path:
            return await self._analyze_lsass_dump_file(file_path, file_enriched)
        else:
            # Download the file to a temporary location
            async with self.storage.download(file_enriched.object_id, project_id=file_enriched.project_id) as temp_file:
                return await self._analyze_lsass_dump_file(temp_file.name, file_enriched)


def create_enrichment_module() -> EnrichmentModule:
    return LsassDumpParser()
