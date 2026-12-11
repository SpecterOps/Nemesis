# enrichment_modules/registry_hive/analyzer.py
import posixpath
import tempfile
import textwrap
from typing import TYPE_CHECKING, Any, ClassVar
from uuid import UUID

from common.helpers import get_drive_from_path
from common.log_safety import mask
from common.logger import get_logger
from common.models import EnrichmentResult, FileObject, Finding, FindingCategory, FindingOrigin, Transform
from common.models2.api import is_known_source
from common.settings import cached_settings
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.isolation import IsolatedCallError, run_isolated
from file_enrichment_modules.module_loader import EnrichmentModule
from file_enrichment_modules.registry_hive import parsing
from file_enrichment_modules.settings import RegistrySettings
from file_linking.helpers import add_file_linking
from nemesis_dpapi import DpapiSystemCredential

if TYPE_CHECKING:
    import asyncpg
    from nemesis_dpapi import DpapiManager


logger = get_logger(__name__)

# pypykatz/regipy run in a child process that is killed after this many seconds. A hive can take several such calls
# (type detection, then SYSTEM, SAM and SECURITY parsing), all within ENRICHMENT_MODULE_TIMEOUT_SECONDS.
_settings = cached_settings(RegistrySettings)
REGISTRY_PARSE_TIMEOUT_SECONDS = _settings.registry_parse_timeout_seconds
# Address-space limit of that child process (regipy reads the whole hive into memory)
REGISTRY_PARSE_MEMORY_LIMIT_BYTES = _settings.registry_parse_memory_limit_bytes

# Maximum number of characters to display before truncating LSA secret values
HEX_BLOB_TRUNCATE_CHARS = 200
GENERIC_SECRET_TRUNCATE_CHARS = 200


def _normalize_hive_path(path: str | None) -> str:
    """Forward slashes and lower case, for comparing Windows paths recorded either way."""
    return (path or "").replace("\\", "/").lower()


def _parent_dir(path: str | None) -> str | None:
    """Normalized parent directory of ``path``, or None if it has none."""
    normalized = _normalize_hive_path(path).rstrip("/")
    if "/" not in normalized:
        return None
    return normalized.rsplit("/", 1)[0]


def dcc_hashes(entry: dict) -> list[tuple[str, str]]:
    """Crackable forms of a cached domain credential, as (label, hash) pairs.

    DCC1 (MS-Cache, XP/2003) is MD4(NT hash || lowercase UTF-16LE username), salted only by the username: hashcat
    mode 1100 takes `hash:username` and John's mscash format `M$username#hash`. DCC2 (MS-Cache v2, Vista+) adds
    PBKDF2 and is `$DCC2$iterations#username#hash` for both hashcat mode 2100 and John's mscash2.
    """
    username = entry.get("username", "")
    hash_value = entry.get("hash_value", "")
    if not hash_value:
        return []
    if entry.get("version") == 1:
        return [
            ("Hash (DCC1, hashcat -m 1100)", f"{hash_value}:{username}"),
            ("Hash (DCC1, john mscash)", f"M${username}#{hash_value}"),
        ]
    iteration = entry.get("iteration", 0)
    if iteration:
        return [("Hash (DCC2, hashcat -m 2100)", f"$DCC2${iteration}#{username}#{hash_value}")]
    return [("Hash", hash_value)]


def _secret_label(secret: dict) -> str:
    """An LSA secret's key name plus the account and service it belongs to, when known."""
    label = secret.get("name", "Unknown")
    details = [f"{field}: {secret[field]}" for field in ("username", "service") if secret.get(field)]
    if secret.get("history"):
        details.append("previous value")
    return f"{label} ({', '.join(details)})" if details else label


class RegistryHiveAnalyzer(EnrichmentModule):
    name: str = "registry_hive"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None
        self.workflows = ["default"]
        self.dpapi_manager: DpapiManager = None  # ty: ignore[invalid-assignment]  # set by file_enrichment at startup
        self.asyncpg_pool: asyncpg.Pool | None = None

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Determine if this module should run based on file type."""
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
        magic_type = file_enriched.magic_type.lower()
        mime_type = file_enriched.mime_type.lower()

        # This is because the "strings.txt" of a registry hive
        #   has a matching magic type of the registry hive itself
        if mime_type != "application/octet-stream":
            return False

        if file_enriched.is_plaintext:
            return False

        # Check if it's a Windows registry hive
        return any(
            hive_type in magic_type
            for hive_type in [
                "ms windows registry file",
                "windows registry file",
                "registry hive",
                "windows nt registry hive",
            ]
        )

    async def _run_parser(self, function, *args):
        """Run a function of the parsing module in a resource-limited child process; None if it fails or times out."""
        try:
            return await run_isolated(
                parsing.__name__,
                function.__name__,
                *args,
                timeout=REGISTRY_PARSE_TIMEOUT_SECONDS,
                memory_limit=REGISTRY_PARSE_MEMORY_LIMIT_BYTES,
            )
        except (TimeoutError, IsolatedCallError) as e:
            logger.warning(
                "Registry hive parsing failed or timed out", function=function.__name__, error=type(e).__name__
            )
            return None

    async def _identify_hive_type(self, file_path: str) -> str | None:
        """Identify the type of registry hive with regipy."""
        return await self._run_parser(parsing.identify_hive_type, file_path)

    async def _process_system_hive(self, system_file: str) -> dict:
        """Extract the bootkey and system information from a SYSTEM hive."""
        results = await self._run_parser(parsing.process_system_hive, system_file)
        if results is None:
            results = {
                "bootkey": None,
                "error": "Could not parse SYSTEM hive",
                "computer_name": None,
                "current_control_set": None,
                "services": [],
            }
        return results

    async def _process_sam_hive(self, sam_file: str, system_file: str | None) -> dict:
        """Extract local accounts from a SAM hive (hashes need the SYSTEM hive)."""
        if not system_file:
            # Nothing to parse: pypykatz needs the SYSTEM hive
            return parsing.process_sam_hive(sam_file, None)
        results = await self._run_parser(parsing.process_sam_hive, sam_file, system_file)
        if results is None:
            results = {"accounts": [], "bootkey_available": True, "error": "Could not parse SAM hive"}
        return results

    async def _process_security_hive(self, security_file: str, system_file: str | None, *, project_id: UUID) -> dict:
        """Extract LSA secrets from a SECURITY hive and register DPAPI_SYSTEM keys for project `project_id`."""
        if not system_file:
            # Nothing to parse: pypykatz needs the SYSTEM hive
            return parsing.process_security_hive(security_file, None)
        results = await self._run_parser(parsing.process_security_hive, security_file, system_file)
        if results is None:
            return {
                "lsa_secrets": [],
                "cached_credentials": [],
                "bootkey_available": True,
                "error": "Could not parse SECURITY hive",
            }

        for secret in results.get("lsa_secrets", []):
            if secret.get("secret_type") == "dpapi_system" and secret.get("machine_key") and secret.get("user_key"):
                try:
                    machine_key = bytes.fromhex(secret["machine_key"])
                    user_key = bytes.fromhex(secret["user_key"])
                except ValueError:
                    continue
                await self._register_dpapi_system_credential(machine_key, user_key, project_id)
        return results

    async def _find_existing_hive(self, file_enriched, target_hive_path: str) -> UUID | None:
        """Find a hive to pair with ``file_enriched``: same project and source, never across projects.

        First match the expected path exactly (case-insensitive, either slash style). Failing that, take a registry
        file of the target hive type that sits in the same directory as ``file_enriched`` (e.g. SAM and SYSTEM
        dumped side by side). A hive elsewhere on the source is never used, since it may come from another system
        image or snapshot.
        """
        if not self.asyncpg_pool:
            logger.warning("No connection pool available, cannot find existing hive")
            return None
        if not is_known_source(file_enriched.source):
            # Hives from an unknown origin may come from different machines: never pair them
            return None

        try:
            async with self.asyncpg_pool.acquire() as conn:
                result = await conn.fetchrow(
                    """
                    SELECT object_id
                    FROM files_enriched
                    WHERE source = $1
                    AND project_id = $2
                    AND LOWER(REPLACE(path, '\\', '/')) = LOWER($3)
                    ORDER BY timestamp DESC
                    LIMIT 1
                """,
                    file_enriched.source,
                    file_enriched.project_id,
                    _normalize_hive_path(target_hive_path),
                )

                if result:
                    return result["object_id"]

                # Fallback: a registry file of the target hive type in the same directory as this hive.
                own_dir = _parent_dir(getattr(file_enriched, "path", None))
                if not own_dir:
                    return None
                target_hive_type = posixpath.basename(_normalize_hive_path(target_hive_path)).upper()

                rows = await conn.fetch(
                    """
                    SELECT fe.object_id, fe.path
                    FROM files_enriched fe
                    JOIN enrichments e ON fe.object_id = e.object_id
                    WHERE fe.source = $1
                    AND fe.project_id = $2
                    AND fe.magic_type = 'MS Windows registry file, NT/2000 or above'
                    AND e.module_name = 'registry_hive'
                    AND e.result_data->'results'->'hive_type' = $3
                    ORDER BY fe.timestamp DESC
                    LIMIT 100
                """,
                    file_enriched.source,
                    file_enriched.project_id,
                    f'"{target_hive_type}"',
                )
                for row in rows:
                    if _parent_dir(row["path"]) == own_dir:
                        return row["object_id"]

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
                        logger.debug("Found existing hive at a path other than the standard one")
                        return result["path"]
            except Exception as e:
                logger.exception(f"Failed to get path for existing hive {object_id}: {type(e).__name__}")

        # Fall back to standard path if not found or on error
        return standard_path

    async def _create_proactive_file_linkings(self, file_enriched, hive_type: str):
        """Create proactive file linkings based on hive type."""
        if not is_known_source(file_enriched.source) or not file_enriched.path:
            return

        drive = get_drive_from_path(file_enriched.path) or ""
        # if not drive:
        #     logger.warning("Could not extract drive from path", object_id=file_enriched.object_id)
        #     return

        try:
            if hive_type == "SYSTEM":
                # Link to SAM and SECURITY hives
                # First check if they exist at non-standard locations
                sam_standard_path = f"{drive}/Windows/System32/Config/SAM"
                security_standard_path = f"{drive}/Windows/System32/Config/SECURITY"

                sam_path = await self._get_existing_hive_path(file_enriched, sam_standard_path)
                security_path = await self._get_existing_hive_path(file_enriched, security_standard_path)

                await add_file_linking(
                    project_id=file_enriched.project_id,
                    source=file_enriched.source,
                    source_file_path=file_enriched.path,
                    linked_file_path=sam_path,
                    link_type="registry_system",
                    collection_reason="SYSTEM hive can decrypt SAM accounts",
                    connection_pool=self.asyncpg_pool,
                )

                await add_file_linking(
                    project_id=file_enriched.project_id,
                    source=file_enriched.source,
                    source_file_path=file_enriched.path,
                    linked_file_path=security_path,
                    link_type="registry_system",
                    collection_reason="SYSTEM hive required to decrypt SECURITY data",
                    connection_pool=self.asyncpg_pool,
                )

            elif hive_type in ["SAM", "SECURITY"]:
                # Link to SYSTEM hive
                # First check if it exists at a non-standard location
                system_standard_path = f"{drive}/Windows/System32/Config/SYSTEM"
                system_path = await self._get_existing_hive_path(file_enriched, system_standard_path)

                await add_file_linking(
                    project_id=file_enriched.project_id,
                    source=file_enriched.source,
                    source_file_path=file_enriched.path,
                    linked_file_path=system_path,
                    link_type="registry_system",
                    collection_reason=f"SYSTEM hive required to decrypt {hive_type} data",
                    connection_pool=self.asyncpg_pool,
                )

        except Exception as e:
            logger.exception(f"Failed to create proactive file linkings: {type(e).__name__}")

    def _format_sam_accounts_markdown(self, accounts: list[dict], limit: int = 10) -> str:
        """Format SAM accounts as detailed markdown."""
        output = ""
        for account in accounts[:limit]:
            username = account.get("username", "Unknown")
            rid = account.get("rid", "?")
            disabled = account.get("account_disabled", False)
            status_tag = " (DISABLED)" if disabled else ""
            output += f"### RID {rid}: {username}{status_tag}\n\n"

            if account.get("full_name"):
                output += f"- **Full Name**: {account['full_name']}\n"
            if account.get("comment"):
                output += f"- **Comment**: {account['comment']}\n"

            if account.get("nt_hash_empty"):
                output += "- **NT Hash**: `" + (account.get("nt_hash") or "") + "` (empty password)\n"
            elif account.get("nt_hash"):
                output += f"- **NT Hash**: `{account['nt_hash']}`\n"
            if account.get("lm_hash_empty"):
                output += "- **LM Hash**: Empty (no LM hash stored)\n"
            elif account.get("lm_hash"):
                output += f"- **LM Hash**: `{account['lm_hash']}`\n"

            account_expires = account.get("account_expires")
            output += f"- **Account Expires**: {account_expires or 'Never'}\n"

            pw_last_set = account.get("password_last_set")
            output += f"- **Password Last Set**: {pw_last_set or 'Never'}\n"

            if account.get("pw_doesnt_expire"):
                output += "- **Password Expires**: Never (password set to not expire)\n"
            else:
                pw_expires = account.get("password_expires")
                output += f"- **Password Expires**: {pw_expires or 'N/A'}\n"

            output += "\n"

        if len(accounts) > limit:
            output += f"*... and {len(accounts) - limit} more accounts*\n\n"
        return output

    def _format_sam_accounts_text(self, accounts: list[dict], indent: str = "  ") -> list[str]:
        """Format SAM accounts as detailed plain text lines."""
        lines: list[str] = []
        for account in accounts:
            username = account.get("username", "Unknown")
            rid = account.get("rid", "?")
            disabled = account.get("account_disabled", False)
            status_tag = "  [DISABLED]" if disabled else ""
            lines.append(f"\n{indent}RID {rid}: {username}{status_tag}")

            if account.get("full_name"):
                lines.append(f"{indent}  Full Name: {account['full_name']}")
            if account.get("comment"):
                lines.append(f"{indent}  Comment: {account['comment']}")

            if account.get("nt_hash_empty"):
                lines.append(f"{indent}  NT Hash: {account.get('nt_hash', '')} (empty password)")
            elif account.get("nt_hash"):
                lines.append(f"{indent}  NT Hash: {account['nt_hash']}")
            if account.get("lm_hash_empty"):
                lines.append(f"{indent}  LM Hash: (empty)")
            elif account.get("lm_hash"):
                lines.append(f"{indent}  LM Hash: {account['lm_hash']}")

            account_expires = account.get("account_expires")
            lines.append(f"{indent}  Account Expires: {account_expires or 'Never'}")

            pw_last_set = account.get("password_last_set")
            lines.append(f"{indent}  Password Last Set: {pw_last_set or 'Never'}")

            if account.get("pw_doesnt_expire"):
                lines.append(f"{indent}  Password Expires: Never (password set to not expire)")
            else:
                pw_expires = account.get("password_expires")
                lines.append(f"{indent}  Password Expires: {pw_expires or 'N/A'}")
        return lines

    def _format_lsa_secrets_text(self, secrets: list[dict], indent: str = "    ") -> list[str]:
        """Format LSA secrets as detailed plain text lines for displayable parsed output."""
        lines: list[str] = []
        for secret in secrets:
            name = secret.get("name", "Unknown")
            secret_type = secret.get("secret_type", "generic")

            if secret_type == "dcc":
                entries = secret.get("entries", [])
                lines.append(f"\n{indent}Cached Domain Credentials: {len(entries)} account(s)")
                for entry in entries:
                    domain = entry.get("domain", "")
                    username = entry.get("username", "")
                    lastwrite = entry.get("lastwrite", "")
                    lines.append(f"{indent}  {domain}\\{username}")
                    for label, hash_string in dcc_hashes(entry):
                        lines.append(f"{indent}    {label}: {hash_string}")
                    if lastwrite:
                        lines.append(f"{indent}    Last Write: {lastwrite}")

            elif secret_type == "dpapi_system":
                machine_key = secret.get("machine_key", "")
                user_key = secret.get("user_key", "")
                lines.append(f"\n{indent}{name}:")
                lines.append(f"{indent}  Machine Key: {machine_key}")
                lines.append(f"{indent}  User Key: {user_key}")

            elif secret_type == "hex_blob" or name in ("NK$LM", "NL$KM", "lsa_key"):
                value = secret.get("value", "")
                lines.append(f"\n{indent}{name}:")
                if value and len(value) > HEX_BLOB_TRUNCATE_CHARS:
                    lines.append(f"{indent}  {value[:HEX_BLOB_TRUNCATE_CHARS]}...")
                    lines.append(f"{indent}  ({len(value) // 2} bytes)")
                elif value:
                    lines.append(f"{indent}  {value}")
                else:
                    lines.append(f"{indent}  (empty)")

            else:
                # Generic secret
                value = secret.get("value", "")
                name = _secret_label(secret)
                if not secret.get("decrypted", False):
                    lines.append(f"\n{indent}{name}: (encrypted)")
                elif value and len(value) > GENERIC_SECRET_TRUNCATE_CHARS:
                    lines.append(f"\n{indent}{name}:")
                    lines.append(f"{indent}  {value[:GENERIC_SECRET_TRUNCATE_CHARS]}...")
                elif value:
                    lines.append(f"\n{indent}{name}: {value}")
                else:
                    lines.append(f"\n{indent}{name}: (no value)")

        return lines

    def _format_lsa_secrets_markdown(self, secrets: list[dict], limit: int = 10) -> str:
        """Format LSA secrets as markdown for finding summary."""
        output = ""
        for secret in secrets[:limit]:
            name = secret.get("name", "Unknown")
            secret_type = secret.get("secret_type", "generic")

            if secret_type == "dcc":
                entries = secret.get("entries", [])
                output += "### Cached Domain Credentials\n\n"
                output += f"**{len(entries)}** cached account(s):\n\n"
                for entry in entries:
                    domain = entry.get("domain", "")
                    username = entry.get("username", "")
                    lastwrite = entry.get("lastwrite", "")
                    output += f"- **{domain}\\\\{username}**\n"
                    for label, hash_string in dcc_hashes(entry):
                        output += f"  - {label}: `{hash_string}`\n"
                    if lastwrite:
                        output += f"  - Last Write: {lastwrite}\n"
                output += "\n"

            elif secret_type == "dpapi_system":
                machine_key = secret.get("machine_key", "")
                user_key = secret.get("user_key", "")
                output += f"### {name}\n\n"
                output += f"- **Machine Key**: `{machine_key}`\n"
                output += f"- **User Key**: `{user_key}`\n\n"

            elif secret_type == "hex_blob" or name in ("NK$LM", "NL$KM", "lsa_key"):
                value = secret.get("value", "")
                output += f"### {name}\n\n"
                if value and len(value) > HEX_BLOB_TRUNCATE_CHARS:
                    output += f"`{value[:HEX_BLOB_TRUNCATE_CHARS]}...` ({len(value) // 2} bytes)\n\n"
                elif value:
                    output += f"`{value}`\n\n"
                else:
                    output += "(empty)\n\n"

            else:
                # Generic secret
                value = secret.get("value", "")
                name = _secret_label(secret)
                if not secret.get("decrypted", False):
                    output += f"- **{name}**: *(encrypted)*\n"
                elif value and len(value) > GENERIC_SECRET_TRUNCATE_CHARS:
                    output += f"- **{name}**: `{value[:GENERIC_SECRET_TRUNCATE_CHARS]}...`\n"
                elif value:
                    output += f"- **{name}**: `{value}`\n"
                else:
                    output += f"- **{name}**: *(no value)*\n"

        if len(secrets) > limit:
            output += f"\n*... and {len(secrets) - limit} more secrets*\n\n"

        return output

    def _create_finding_summary(self, hive_type: str, analysis_results: dict, file_enriched) -> str:
        """Create markdown summary for registry hive analysis."""
        summary = f"# Windows Registry Hive Analysis: {hive_type}\n\n"
        summary += f"**File**: `{file_enriched.file_name}`\n\n"
        summary += f"**Hive Type**: {hive_type}\n\n"

        if hive_type == "SYSTEM":
            if analysis_results.get("bootkey"):
                summary += f"**Bootkey**: `{analysis_results['bootkey']}`\n\n"
            if analysis_results.get("computer_name"):
                summary += f"**Computer Name**: `{analysis_results['computer_name']}`\n\n"
            if analysis_results.get("current_control_set"):
                summary += f"**Current Control Set**: {analysis_results['current_control_set']}\n\n"

            services = analysis_results.get("services", [])
            if services:
                summary += "## System Services\n\n"
                for service in services:
                    summary += f"* **{service['name']}**: {service.get('display_name', 'N/A')} (Start: {service.get('start_type', 'N/A')})\n"
                summary += "\n"

            # Include SAM analysis if processed
            sam_analysis = analysis_results.get("sam_analysis")
            if sam_analysis:
                accounts = sam_analysis.get("accounts", [])
                summary += "## Paired SAM Analysis\n\n"
                summary += f"**Local Accounts Found**: {len(accounts)}\n\n"
                if sam_analysis.get("machine_sid"):
                    summary += f"**Machine SID**: `{sam_analysis['machine_sid']}`\n\n"
                if accounts:
                    summary += self._format_sam_accounts_markdown(accounts, limit=10)

            # Include SECURITY analysis if processed
            security_analysis = analysis_results.get("security_analysis")
            if security_analysis:
                secrets = security_analysis.get("lsa_secrets", [])
                summary += "## Paired SECURITY Analysis\n\n"
                summary += f"**LSA Secrets Found**: {len(secrets)}\n\n"
                if secrets:
                    summary += self._format_lsa_secrets_markdown(secrets, limit=10)

                if security_analysis.get("cached_credentials_key_present"):
                    summary += "**Cached Domain Credentials**: Key present (NL$KM)\n\n"

        elif hive_type == "SAM":
            accounts = analysis_results.get("accounts", [])
            summary += f"**Local Accounts Found**: {len(accounts)}\n\n"
            if analysis_results.get("machine_sid"):
                summary += f"**Machine SID**: `{analysis_results['machine_sid']}`\n\n"
            if analysis_results.get("bootkey_available"):
                summary += "**Note**: Linked SYSTEM hive found - password decryption possible\n\n"
            else:
                summary += "**Note**: No linked SYSTEM hive - password hashes encrypted\n\n"

            if accounts:
                summary += "## Local User Accounts\n\n"
                summary += self._format_sam_accounts_markdown(accounts, limit=30)
                summary += "\n"

        elif hive_type == "SECURITY":
            secrets = analysis_results.get("lsa_secrets", [])
            summary += f"**LSA Secrets Found**: {len(secrets)}\n\n"
            if analysis_results.get("bootkey_available"):
                summary += "**Note**: Linked SYSTEM hive found - LSA secret decryption possible\n\n"
            else:
                summary += "**Note**: No linked SYSTEM hive - LSA secrets encrypted\n\n"

            if secrets:
                summary += "## LSA Secrets\n\n"
                summary += self._format_lsa_secrets_markdown(secrets, limit=10)

            if analysis_results.get("cached_credentials_key_present"):
                summary += "**Cached Domain Credentials**: Key present (NL$KM)\n\n"

        return summary

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process registry hive file and extract relevant information."""
        try:
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

            # Use provided file_path if available, otherwise download
            if file_path:
                return await self._analyze_registry_hive_file(file_path, file_enriched)
            else:
                # Download the file to a temporary location
                async with self.storage.download(
                    file_enriched.object_id, project_id=file_enriched.project_id
                ) as temp_file:
                    return await self._analyze_registry_hive_file(temp_file.name, file_enriched)

        except Exception:
            logger.exception(message="Error processing registry hive file")
            return None

    async def _analyze_registry_hive_file(self, hive_file_path: str, file_enriched) -> EnrichmentResult | None:
        """Analyze registry hive file and generate enrichment result."""
        enrichment_result = EnrichmentResult(module_name=self.name, dependencies=self.dependencies)

        # Identify hive type
        hive_type = await self._identify_hive_type(hive_file_path)
        if not hive_type:
            logger.warning("Could not identify registry hive type", object_id=file_enriched.object_id)
            return None

        analysis_results: dict[str, Any] = {}
        linked_system_object_id = None

        # Create proactive file linkings
        await self._create_proactive_file_linkings(file_enriched, hive_type)

        # Process based on hive type
        if hive_type == "SYSTEM":
            # Process SYSTEM hive first
            analysis_results = await self._process_system_hive(hive_file_path)

            # Also check for and process existing SAM/SECURITY hives
            drive = get_drive_from_path(file_enriched.path) or ""
            # if drive:
            sam_path = f"{drive}/Windows/System32/Config/SAM"
            security_path = f"{drive}/Windows/System32/Config/SECURITY"

            sam_object_id = await self._find_existing_hive(file_enriched, sam_path)
            security_object_id = await self._find_existing_hive(file_enriched, security_path)

            # Process SAM if found
            if sam_object_id:
                try:
                    async with self.storage.download(
                        sam_object_id, project_id=file_enriched.project_id
                    ) as sam_temp_file:
                        sam_results = await self._process_sam_hive(sam_temp_file.name, hive_file_path)
                        analysis_results["sam_analysis"] = sam_results
                        logger.debug("Processed paired SAM hive for SYSTEM", object_id=file_enriched.object_id)
                except Exception as e:
                    logger.exception(f"Failed to process paired SAM hive: {type(e).__name__}")

            # Process SECURITY if found
            if security_object_id:
                try:
                    async with self.storage.download(
                        security_object_id, project_id=file_enriched.project_id
                    ) as security_temp_file:
                        sam_results = await self._process_security_hive(
                            security_temp_file.name, hive_file_path, project_id=file_enriched.project_id
                        )
                        analysis_results["security_analysis"] = sam_results
                        logger.debug("Processed paired SECURITY hive for SYSTEM", object_id=file_enriched.object_id)
                except Exception as e:
                    logger.exception(f"Failed to process paired SECURITY hive: {type(e).__name__}")

        elif hive_type in ["SAM", "SECURITY"]:
            # Look for SYSTEM hive
            drive = get_drive_from_path(file_enriched.path) or ""
            system_object_id = None

            # if drive:
            system_path = f"{drive}/Windows/System32/Config/SYSTEM"
            system_object_id = await self._find_existing_hive(file_enriched, system_path)

            if system_object_id:
                # Download the SYSTEM hive
                try:
                    async with self.storage.download(
                        system_object_id, project_id=file_enriched.project_id
                    ) as system_temp_file:
                        if hive_type == "SAM":
                            analysis_results = await self._process_sam_hive(hive_file_path, system_temp_file.name)
                        else:  # SECURITY
                            analysis_results = await self._process_security_hive(
                                hive_file_path, system_temp_file.name, project_id=file_enriched.project_id
                            )
                        logger.debug(f"Processed {hive_type} hive with SYSTEM bootkey")

                except Exception as e:
                    logger.exception(f"Error downloading SYSTEM hive: {type(e).__name__}")
                    # Process without SYSTEM hive
                    if hive_type == "SAM":
                        analysis_results = await self._process_sam_hive(hive_file_path, None)
                    else:  # SECURITY
                        analysis_results = await self._process_security_hive(
                            hive_file_path, None, project_id=file_enriched.project_id
                        )
                    logger.debug(f"Processed {hive_type} hive without SYSTEM bootkey (download error)")

            else:
                # Process without SYSTEM hive
                if hive_type == "SAM":
                    analysis_results = await self._process_sam_hive(hive_file_path, None)
                else:  # SECURITY
                    analysis_results = await self._process_security_hive(
                        hive_file_path, None, project_id=file_enriched.project_id
                    )
                logger.debug(f"Processed {hive_type} hive without SYSTEM bootkey")

            # Store reference to system hive if found
            if system_object_id:
                linked_system_object_id = system_object_id

        else:
            # For other hive types, just note the type
            analysis_results = {"hive_type": hive_type, "processed": False}

        # Create finding if we have results
        if analysis_results:
            summary_markdown = self._create_finding_summary(hive_type, analysis_results, file_enriched)

            # Determine finding category and severity
            if hive_type == "SYSTEM" and analysis_results.get("bootkey"):
                category = FindingCategory.CREDENTIAL
                severity = 6
                finding_name = "system_hive_bootkey_extracted"
            elif hive_type == "SAM" and analysis_results.get("accounts"):
                category = FindingCategory.CREDENTIAL
                severity = 7 if analysis_results.get("bootkey_available") else 3
                finding_name = "sam_hive_accounts_detected"
            elif hive_type == "SECURITY" and analysis_results.get("lsa_secrets"):
                category = FindingCategory.CREDENTIAL
                severity = 7 if analysis_results.get("bootkey_available") else 3
                finding_name = "security_hive_secrets_detected"
            else:
                category = FindingCategory.INFORMATIONAL
                severity = 1
                finding_name = f"registry_hive_{hive_type.lower()}_processed"

            # Create display data
            display_data = FileObject(type="finding_summary", metadata={"summary": summary_markdown})

            # Create finding
            finding = Finding(
                category=category,
                finding_name=finding_name,
                origin_type=FindingOrigin.ENRICHMENT_MODULE,
                origin_name=self.name,
                object_id=file_enriched.object_id,
                severity=severity,
                raw_data={
                    "hive_type": hive_type,
                    "analysis_results": analysis_results,
                    "linked_system_hive": linked_system_object_id is not None,
                },
                data=[display_data],
            )

            enrichment_result.findings = [finding]
            enrichment_result.results = {
                "hive_type": hive_type,
                "analysis_results": analysis_results,
            }

            # Create displayable transform
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as tmp_file:
                yaml_output = []
                yaml_output.append(f"Registry Hive Analysis: {hive_type}")
                yaml_output.append("=" * (25 + len(hive_type)))
                yaml_output.append("")
                yaml_output.append(f"File: {file_enriched.file_name}")
                yaml_output.append(f"Hive Type: {hive_type}")
                yaml_output.append("")

                if hive_type == "SYSTEM":
                    if analysis_results.get("bootkey"):
                        yaml_output.append(f"Bootkey: {analysis_results['bootkey']}")
                    if analysis_results.get("computer_name"):
                        yaml_output.append(f"Computer Name: {analysis_results['computer_name']}")
                    if analysis_results.get("services"):
                        yaml_output.append("\nSystem Services:")
                        for service in analysis_results["services"]:
                            yaml_output.append(f"  {service['name']}: {service.get('display_name', 'N/A')}")

                    # Include paired SAM analysis
                    sam_analysis = analysis_results.get("sam_analysis")
                    if sam_analysis:
                        accounts = sam_analysis.get("accounts", [])
                        yaml_output.append("\nPaired SAM Analysis:")
                        yaml_output.append(f"  Local Accounts Found: {len(accounts)}")
                        if sam_analysis.get("machine_sid"):
                            yaml_output.append(f"  Machine SID: {sam_analysis['machine_sid']}")
                        if accounts:
                            yaml_output.append("  Local User Accounts:")
                            yaml_output.extend(self._format_sam_accounts_text(accounts, indent="    "))

                    # Include paired SECURITY analysis
                    security_analysis = analysis_results.get("security_analysis")
                    if security_analysis:
                        secrets = security_analysis.get("lsa_secrets", [])
                        yaml_output.append("\nPaired SECURITY Analysis:")
                        yaml_output.append(f"  LSA Secrets Found: {len(secrets)}")
                        if secrets:
                            yaml_output.append("  LSA Secrets:")
                            yaml_output.extend(self._format_lsa_secrets_text(secrets, indent="    "))

                elif hive_type == "SAM":
                    accounts = analysis_results.get("accounts", [])
                    yaml_output.append(f"Local Accounts Found: {len(accounts)}")
                    if analysis_results.get("machine_sid"):
                        yaml_output.append(f"Machine SID: {analysis_results['machine_sid']}")
                    yaml_output.append(f"Bootkey Available: {analysis_results.get('bootkey_available', False)}")
                    if accounts:
                        yaml_output.append("\nLocal User Accounts:")
                        yaml_output.extend(self._format_sam_accounts_text(accounts, indent="  "))

                elif hive_type == "SECURITY":
                    secrets = analysis_results.get("lsa_secrets", [])
                    yaml_output.append(f"LSA Secrets Found: {len(secrets)}")
                    yaml_output.append(f"Bootkey Available: {analysis_results.get('bootkey_available', False)}")
                    if secrets:
                        yaml_output.append("\nLSA Secrets:")
                        yaml_output.extend(self._format_lsa_secrets_text(secrets, indent="    "))

                display_content = textwrap.indent("\n".join(yaml_output), "   ")
                tmp_file.write(display_content)
                tmp_file.flush()

                display_object_id = await self.storage.upload_file(tmp_file.name, project_id=file_enriched.project_id)

                displayable_parsed = Transform(
                    type="displayable_parsed",
                    object_id=display_object_id,
                    metadata={
                        "file_name": f"{file_enriched.file_name}_{hive_type.lower()}_analysis.txt",
                        "display_type_in_dashboard": "monaco",
                        "default_display": True,
                    },
                )
                enrichment_result.transforms = [displayable_parsed]

        return enrichment_result

    async def _register_dpapi_system_credential(self, machine_key: bytes, user_key: bytes, project_id: UUID):
        """Register a DPAPI_SYSTEM credential with the DPAPI manager, scoped to the hive's project.

        Args:
            machine_key: The machine key component (20 bytes)
            user_key: The user key component (20 bytes)
            project_id: ID of the SECURITY hive's project; the credential only decrypts this project's masterkeys
        """

        try:
            # Create DPAPI system credential from the machine and user keys
            logger.debug(
                "Registering DPAPI_SYSTEM credential with DPAPI manager",
                machine_key=mask(machine_key.hex()),
                user_key=mask(user_key.hex()),
            )
            dpapi_system_cred = DpapiSystemCredential(machine_key=machine_key, user_key=user_key)

            # Register with the DPAPI manager - it will automatically decrypt compatible masterkeys
            await self.dpapi_manager.upsert_system_credential(dpapi_system_cred, project_id=project_id)

            logger.info("Successfully registered DPAPI_SYSTEM credential with DPAPI manager")

        except Exception as e:
            logger.exception(f"Failed to register DPAPI_SYSTEM credential: {type(e).__name__}")


def create_enrichment_module() -> EnrichmentModule:
    return RegistryHiveAnalyzer()
