# enrichment_modules/sysprep/analyzer.py
import tempfile
import textwrap
from pathlib import Path
from typing import ClassVar
from uuid import UUID

import yara_x
from common.logger import get_logger
from common.models import EnrichmentResult, FileObject, Finding, FindingCategory, FindingOrigin, Transform
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.module_loader import EnrichmentModule

logger = get_logger(__name__)

# Port of https://github.com/NetSPI/PowerHuntShares/blob/46238ba37dc85f65f2c1d7960f551ea3d80c236a/Scripts/ConfigParsers/parser-sysprep.inf.ps1
#   Original Author: Scott Sutherland, NetSPI (@_nullbind / nullbind)
#   License: BSD 3-clause


class SysprepParser(EnrichmentModule):
    name: str = "sysprep_parser"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None

        # the workflows this module should automatically run in
        self.workflows = ["default"]

        self.size_limit = 5_000_000  # 5MB size limit

        # Yara rule for sysprep.inf detection
        self.yara_rule = yara_x.compile("""
rule Windows_Unattended_Answer_File {
    meta:
        description = "Detects Windows unattended installation answer files"
        reference = "Windows unattended installation documentation"
        filetype = "INF"

    strings:
        // Section headers that hold credentials (or that only appear in answer files)
        $section_unattended = "[Unattended]" nocase
        $section_gui = "[GuiUnattended]" nocase
        $section_userdata = "[UserData]" nocase
        $section_identification = "[Identification]" nocase
        $section_setup = "[SetupMgr]" nocase

        // Password keys (EncryptedAdminPassword= also contains AdminPassword=)
        $password_admin = "AdminPassword=" nocase
        $password_domain = "DomainAdminPassword=" nocase

    condition:
        1 of ($section_*) and 1 of ($password_*)
}
        """)

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Determine if this module should run based on file type."""
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

        # Check basic conditions first
        if not (file_enriched.is_plaintext and file_enriched.file_name.lower() == "sysprep.inf"):
            return False

        if file_path:
            # Use provided file path - read only the needed bytes
            with open(file_path, "rb") as f:
                num_bytes = min(file_enriched.size, self.size_limit)
                file_bytes = f.read(num_bytes)
        else:
            # Fallback to downloading the file itself
            num_bytes = file_enriched.size if file_enriched.size < self.size_limit else self.size_limit
            file_bytes = await self.storage.download_bytes(
                file_enriched.object_id, length=num_bytes, project_id=file_enriched.project_id
            )

        should_run = len(self.yara_rule.scan(file_bytes).matching_rules) > 0
        return should_run

    def _parse_sysprep_config(self, config_content: str) -> dict:
        """Parse the sysprep configuration file content."""
        config = {}
        current_section = None

        for line in config_content.splitlines():
            line = line.strip()

            # Skip empty lines and comments
            if not line or line.startswith((";", "#")):
                continue

            # Check for section headers
            if line.startswith("[") and line.endswith("]"):
                current_section = line[1:-1]
                config.setdefault(current_section, {})
                continue

            # Parse key-value pairs
            if "=" in line and current_section:
                key, value = line.split("=", 1)
                config[current_section][key.strip()] = value.strip()

        return config

    @staticmethod
    def _section(config: dict, name: str) -> dict[str, str]:
        """A section's keys, matched case-insensitively (keys lowercased, values unquoted)."""
        merged: dict[str, str] = {}
        for section, values in config.items():
            if section.lower() == name.lower():
                for key, value in values.items():
                    value = value.strip()
                    if len(value) >= 2 and value[0] == value[-1] == '"':
                        value = value[1:-1]
                    merged[key.lower()] = value
        return merged

    def _credentials(self, config: dict) -> dict:
        """The credentials in a sysprep.inf, with the admin password marked as a hash when it is one.

        With EncryptedAdminPassword=Yes, [GuiUnattended] AdminPassword holds the LM and NT hashes of the password
        (32 hex digits each) instead of the password.
        """
        gui_unattended = self._section(config, "GuiUnattended")
        identification = self._section(config, "Identification")

        creds: dict = {}
        admin_password = gui_unattended.get("adminpassword", "")
        if admin_password:
            if gui_unattended.get("encryptedadminpassword", "").lower() == "yes":
                creds["admin_password_hash"] = admin_password
                if len(admin_password) == 64 and all(c in "0123456789abcdefABCDEF" for c in admin_password):
                    creds["admin_lm_hash"] = admin_password[:32]
                    creds["admin_nt_hash"] = admin_password[32:]
            else:
                creds["admin_password"] = admin_password
        for field, key in (
            ("join_domain", "joindomain"),
            ("domain_admin", "domainadmin"),
            ("domain_admin_password", "domainadminpassword"),
        ):
            if identification.get(key):
                creds[field] = identification[key]
        return creds

    def _create_finding_summary(self, config: dict) -> str:
        """Creates a markdown summary for the sysprep credentials finding."""
        summary = "# Sysprep Credentials Detected\n\n"
        creds = self._credentials(config)

        if creds.get("admin_password"):
            summary += f"* **Local Admin Password**: `{creds['admin_password']}`\n"
        if creds.get("admin_password_hash"):
            summary += (
                f"* **Local Admin Password Hash** (EncryptedAdminPassword=Yes): `{creds['admin_password_hash']}`\n"
            )
            if creds.get("admin_nt_hash"):
                summary += f"  * **LM hash**: `{creds['admin_lm_hash']}`\n"
                summary += f"  * **NT hash**: `{creds['admin_nt_hash']}`\n"
        if creds.get("join_domain"):
            summary += f"* **Domain**: `{creds['join_domain']}`\n"
        if creds.get("domain_admin"):
            summary += f"* **Domain Admin**: `{creds['domain_admin']}`\n"
        if creds.get("domain_admin_password"):
            summary += f"* **Domain Admin Password**: `{creds['domain_admin_password']}`\n"

        return summary

    def _has_real_credentials(self, config: dict) -> bool:
        """Check if the config contains actual credentials (not placeholder or asterisks)."""

        def is_placeholder(value: str) -> bool:
            return value.strip("*") == "" or value.lower() in ["yourpassword", "password"]

        creds = self._credentials(config)
        credentials = [
            creds.get("admin_password"),
            creds.get("admin_password_hash"),
            creds.get("domain_admin"),
            creds.get("domain_admin_password"),
        ]

        # Return True if any credential is present and not a placeholder
        return any(cred for cred in credentials if cred and not is_placeholder(cred))

    async def _analyze_sysprep(self, file_path: str, file_enriched) -> EnrichmentResult | None:
        """Analyze sysprep config file and generate enrichment result.

        Args:
            file_path: Path to the sysprep config file to analyze
            file_enriched: File enrichment data

        Returns:
            EnrichmentResult or None if analysis fails
        """
        enrichment_result = EnrichmentResult(module_name=self.name, dependencies=self.dependencies)

        try:
            content = Path(file_path).read_text(encoding="utf-8")

            # Parse the configuration
            config = self._parse_sysprep_config(content)

            # Only create finding if real credentials are present
            if self._has_real_credentials(config):
                # Create finding summary
                summary_markdown = self._create_finding_summary(config)

                # Create display data
                display_data = FileObject(type="finding_summary", metadata={"summary": summary_markdown})

                # Create finding
                finding = Finding(
                    category=FindingCategory.CREDENTIAL,
                    finding_name="sysprep_credentials_detected",
                    origin_type=FindingOrigin.ENRICHMENT_MODULE,
                    origin_name=self.name,
                    object_id=file_enriched.object_id,
                    severity=8,
                    raw_data={"config": config, "credentials": self._credentials(config)},
                    data=[display_data],
                )

                # Add finding to enrichment result
                enrichment_result.findings = [finding]

            enrichment_result.results = config

            # Create a displayable version of the results
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as tmp_display_file:
                # Convert config to YAML with custom formatting
                yaml_output = []
                yaml_output.append("Sysprep Configuration Analysis")
                yaml_output.append("===========================\n")

                for section, values in config.items():
                    yaml_output.append(f"{section}:")
                    for key, value in values.items():
                        # Highlight sensitive fields
                        if key.lower() in ("adminpassword", "domainadmin", "domainadminpassword"):
                            yaml_output.append(f"   {key}: !!! {value} !!!")
                        else:
                            yaml_output.append(f"   {key}: {value}")
                    yaml_output.append("")  # Add empty line between sections

                display = textwrap.indent("\n".join(yaml_output), "   ")
                tmp_display_file.write(display)
                tmp_display_file.flush()

                object_id = await self.storage.upload_file(tmp_display_file.name, project_id=file_enriched.project_id)

                displayable_parsed = Transform(
                    type="displayable_parsed",
                    object_id=object_id,
                    metadata={
                        "file_name": f"{file_enriched.file_name}_analysis.txt",
                        "display_type_in_dashboard": "monaco",
                        "default_display": True,
                    },
                )

            enrichment_result.transforms = [displayable_parsed]
            return enrichment_result

        except Exception:
            logger.exception("Error analyzing sysprep config", object_id=file_enriched.object_id)
            return None

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process sysprep config file and extract credentials.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file

        Returns:
            EnrichmentResult or None if processing fails
        """
        try:
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

            # Use provided file_path if available, otherwise download
            if file_path:
                return await self._analyze_sysprep(file_path, file_enriched)
            else:
                async with self.storage.download(
                    file_enriched.object_id, project_id=file_enriched.project_id
                ) as temp_file:
                    return await self._analyze_sysprep(temp_file.name, file_enriched)

        except Exception:
            logger.exception(message="Error processing sysprep config file")
            return None


def create_enrichment_module() -> EnrichmentModule:
    return SysprepParser()
