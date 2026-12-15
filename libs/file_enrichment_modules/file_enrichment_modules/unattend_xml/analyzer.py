# enrichment_modules/unattend_xml/analyzer.py
import base64
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import ClassVar
from uuid import UUID

import defusedxml.ElementTree as SafeET
import yara_x
from common.logger import get_logger
from common.models import EnrichmentResult, FileObject, Finding, FindingCategory, FindingOrigin, Transform
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.module_loader import EnrichmentModule
from file_enrichment_modules.xml_limits import xml_file_too_large

logger = get_logger(__name__)

# Port of https://github.com/NetSPI/PowerHuntShares/blob/46238ba37dc85f65f2c1d7960f551ea3d80c236a/Scripts/ConfigParsers/parser-unattend.xml.ps1
#   Original Author: Scott Sutherland, NetSPI (@_nullbind / nullbind)
#   License: BSD 3-clause

NS = {
    "unattend": "urn:schemas-microsoft-com:unattend",
    "wcm": "http://schemas.microsoft.com/WMIConfig/2002/State",
}


class UnattendParser(EnrichmentModule):
    name: str = "unattend_parser"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None

        # the workflows this module should automatically run in
        self.workflows = ["default"]

        self.size_limit = 1_000_000  # 1MB size limit

        # Yara rule to detect unattend.xml files
        self.yara_rule = yara_x.compile("""
rule Detect_Windows_Unattend_XML {
    meta:
        description = "Detects Windows unattend.xml files that may contain sensitive data"
        author = "Claude"
        severity = "High"

    strings:
        // Basic structure identifiers
        $xml_header = "<?xml" nocase
        $unattend_ns = "schemas-microsoft-com:unattend" nocase

        $component = "<component" nocase

        // Credential containers
        $autologon = "<AutoLogon" nocase
        $user_accounts = "<UserAccounts" nocase
        $unattended_join = "<Identification" nocase
        $password = "<Password>" nocase
        $admin_password = "<AdministratorPassword>" nocase

    condition:
        $xml_header and $unattend_ns and $component and
        1 of ($password, $admin_password) and
        1 of ($autologon, $user_accounts, $unattended_join)
}
        """)

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Determine if this module should run based on file type."""
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

        # ensure we only look at plaintext XMLs
        if (not file_enriched.is_plaintext) or "text/xml" not in file_enriched.mime_type.lower():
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

    def _decode_password(self, password_value: str, is_plaintext: bool, suffix: str = "Password") -> str | None:
        """Decode a hidden (PlainText=false) password.

        Windows SIM stores base64(UTF-16LE(password + suffix)), where the suffix is the element name: "Password", or
        "AdministratorPassword" for UserAccounts/AdministratorPassword.
        """
        if is_plaintext:
            return password_value
        try:
            decoded = base64.b64decode(password_value, validate=True).decode("utf-16-le")
        except Exception as e:
            logger.exception(f"Error decoding password: {type(e).__name__}")
            return None
        if decoded.endswith(suffix):
            decoded = decoded[: -len(suffix)]
        return decoded

    def _read_password(self, password_elem: ET.Element | None, suffix: str) -> str | None:
        if password_elem is None:
            return None
        password_value = password_elem.findtext("unattend:Value", "", NS)
        if password_elem.find("unattend:Value", NS) is None:
            # UnattendedJoin/Identification/Credentials/Password holds the password as text
            password_value = password_elem.text or ""
        is_plaintext = password_elem.findtext("unattend:PlainText", "true", NS).strip().lower() == "true"
        password = self._decode_password(password_value.strip(), is_plaintext, suffix)
        if not password or password == "***" or password == "*SENSITIVE*DATA*DELETED*":
            return None
        return password

    def _parse_unattend_xml(self, xml_content: str) -> list[dict]:
        """Parse the unattend.xml content and extract credentials."""
        credentials = []
        seen: set[tuple[str, str, str, str]] = set()
        ns = NS

        def add(source: str, username: str, password: str | None, domain: str = "") -> None:
            if not password:
                return
            key = (source, username, password, domain)
            if key in seen:
                return
            seen.add(key)
            entry = {"username": username, "password": password, "source": source}
            if domain:
                entry["domain"] = domain
            credentials.append(entry)

        try:
            root = SafeET.fromstring(xml_content)

            # Parse AutoLogon credentials
            for autologon in root.findall(".//unattend:AutoLogon", ns):
                username = autologon.findtext("unattend:Username", "", ns).strip()
                domain = autologon.findtext("unattend:Domain", "", ns).strip()
                password = self._read_password(autologon.find("unattend:Password", ns), "Password")
                if username:
                    add("AutoLogon", username, password, domain)

            # Parse LocalAccounts credentials
            for account in root.findall(".//unattend:LocalAccounts/unattend:LocalAccount", ns):
                username = account.findtext("unattend:Name", "", ns).strip()
                password = self._read_password(account.find("unattend:Password", ns), "Password")
                if username:
                    add("LocalAccount", username, password)

            # Built-in Administrator password
            for user_accounts in root.findall(".//unattend:UserAccounts", ns):
                password = self._read_password(
                    user_accounts.find("unattend:AdministratorPassword", ns), "AdministratorPassword"
                )
                add("AdministratorPassword", "Administrator", password)

            # Domain accounts (normally only name and group, but report any password stored with them)
            for account_list in root.findall(".//unattend:DomainAccounts/unattend:DomainAccountList", ns):
                domain = account_list.findtext("unattend:Domain", "", ns).strip()
                for account in account_list.findall("unattend:DomainAccount", ns):
                    username = account.findtext("unattend:Name", "", ns).strip()
                    password = self._read_password(account.find("unattend:Password", ns), "Password")
                    if username:
                        add("DomainAccount", username, password, domain)

            # Domain join credentials
            for creds in root.findall(".//unattend:Identification/unattend:Credentials", ns):
                username = creds.findtext("unattend:Username", "", ns).strip()
                domain = creds.findtext("unattend:Domain", "", ns).strip()
                password = self._read_password(creds.find("unattend:Password", ns), "Password")
                add("UnattendedJoin", username, password, domain)

            return credentials

        except Exception as e:
            logger.exception(f"Error parsing unattend.xml: {type(e).__name__}")
            return []

    def _create_finding_summary(self, credentials: list[dict]) -> str:
        """Creates a markdown summary for the credentials finding."""
        summary = "# Windows Unattend.xml Credentials Detected\n\n"

        for cred in credentials:
            summary += f"## {cred['source']}\n"
            if cred.get("domain"):
                summary += f"* **Domain**: `{cred['domain']}`\n"
            summary += f"* **Username**: `{cred['username']}`\n"
            summary += f"* **Password**: `{cred['password']}`\n\n"

        return summary

    async def _analyze_unattend_xml(self, file_path: str, file_enriched) -> EnrichmentResult | None:
        """Analyze unattend.xml file and generate enrichment result.

        Args:
            file_path: Path to the unattend.xml file to analyze
            file_enriched: File enrichment data

        Returns:
            EnrichmentResult or None if analysis fails
        """
        enrichment_result = EnrichmentResult(module_name=self.name, dependencies=self.dependencies)

        try:
            content = Path(file_path).read_text(encoding="utf-8")

            # Parse the XML and extract credentials
            credentials = self._parse_unattend_xml(content)

            if credentials:
                # Create finding summary
                summary_markdown = self._create_finding_summary(credentials)

                # Create display data
                display_data = FileObject(type="finding_summary", metadata={"summary": summary_markdown})

                # Create finding
                finding = Finding(
                    category=FindingCategory.CREDENTIAL,
                    finding_name="unattend_credentials_detected",
                    origin_type=FindingOrigin.ENRICHMENT_MODULE,
                    origin_name=self.name,
                    object_id=file_enriched.object_id,
                    severity=8,
                    raw_data={"credentials": credentials},
                    data=[display_data],
                )

                enrichment_result.findings = [finding]
                enrichment_result.results = {"credentials": credentials}

                # Create a displayable version of the results
                with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as tmp_display_file:
                    display = "Windows Unattend.xml Analysis\n"
                    display += "==========================\n\n"

                    for cred in credentials:
                        display += f"Source: {cred['source']}\n"
                        if cred.get("domain"):
                            display += f"Domain: {cred['domain']}\n"
                        display += f"Username: {cred['username']}\n"
                        display += f"Password: {cred['password']}\n"
                        display += "-" * 40 + "\n"

                    tmp_display_file.write(display)
                    tmp_display_file.flush()

                    object_id = await self.storage.upload_file(
                        tmp_display_file.name, project_id=file_enriched.project_id
                    )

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
            logger.exception("Error analyzing unattend.xml", object_id=file_enriched.object_id)
            return None

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process unattend.xml file and extract credentials.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file

        Returns:
            EnrichmentResult or None if processing fails
        """
        try:
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
            if xml_file_too_large(file_enriched, self.name):
                return None

            # Use provided file_path if available, otherwise download
            if file_path:
                return await self._analyze_unattend_xml(file_path, file_enriched)
            else:
                async with self.storage.download(
                    file_enriched.object_id, project_id=file_enriched.project_id
                ) as temp_file:
                    return await self._analyze_unattend_xml(temp_file.name, file_enriched)

        except Exception:
            logger.exception(message="Error processing unattend.xml file")
            return None


def create_enrichment_module() -> EnrichmentModule:
    return UnattendParser()
