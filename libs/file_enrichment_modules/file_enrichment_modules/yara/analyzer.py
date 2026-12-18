import base64
import binascii
from typing import ClassVar
from uuid import UUID

from common.logger import get_logger
from common.models import EnrichmentResult, FileObject, Finding, FindingCategory, FindingOrigin
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.module_loader import EnrichmentModule
from file_enrichment_modules.yara.yara_manager import ProjectRules, YaraRuleManager

logger = get_logger(__name__)

# Bounds on what is stored per matching rule; the scan itself still sees every match
MAX_PATTERNS_PER_RULE = 50
MAX_INSTANCES_PER_PATTERN = 20
MAX_MATCH_DATA_LENGTH = 1000


def yara_match_to_markdown(match):
    markdown = [
        f"# Yara Rule: {match['rule_name']}",
    ]
    try:
        if match.get("rule_description"):
            markdown.append(f"{match['rule_description']}\n")

        if match["rule_string_matches"]:
            markdown.append('### Matches\nMatching strings in the form of "<offset>: <matched data>".')
            for string_match in match["rule_string_matches"]:
                markdown.append(f"\n**Yara Rule Identifier:** `{string_match['identifier']}`\n```text")
                for instance in string_match["yara_string_match_instances"]:
                    if "matched_data_text" in instance:
                        data = instance["matched_data_text"]
                    elif "matched_data_hex" in instance:
                        data = instance["matched_data_hex"]
                    else:
                        data = instance.get("matched_data_b64", f"<{instance['length']} bytes, not stored>")
                    markdown.append(f"0x{instance['offset']:08x}: {data}")
                markdown.append("```\n")
            if match.get("truncated"):
                markdown.append("*Some matches are not shown.*\n")
        else:
            markdown.append("### Matches\nThe rule matched on its condition alone; no strings matched.\n")

        if match.get("rule_text"):
            markdown.extend(["# Rule Text", f"```yara\n{match['rule_text']}"])
        else:
            markdown.extend(["# Rule Text", "```text\n*Rule text not available*"])

        markdown.append("```")
    except Exception as e:
        markdown.append(f"\n**Error in building markdown from Yara-x match in `yara` file_enrichment module:** {e}")
    return "\n".join(markdown)


def format_hex_like_xxd(data):
    """Format binary data as hex string similar to xxd output."""
    hex_str = binascii.hexlify(data).decode("ascii")
    # Group hex bytes in pairs of 4 (8 characters)
    return " ".join(hex_str[i : i + 8] for i in range(0, len(hex_str), 8))


class YaraScanner(EnrichmentModule):
    name: str = "yara_scanner"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None
        self.rule_manager = YaraRuleManager()
        # the workflows this module should automatically run in
        self.workflows = ["default"]

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Every file: process() scans it with its project's rules while the YARA tool is on there."""
        return True

    def _match_instance(self, f, match, is_plaintext: bool) -> dict:
        """Describe one pattern match, including the matched bytes when they are short enough."""
        instance = {"offset": match.offset, "length": match.length}
        if match.length >= MAX_MATCH_DATA_LENGTH:
            return instance

        f.seek(match.offset)
        matched_data = f.read(match.length)

        # Always include base64 representation for compatibility
        instance["matched_data_b64"] = base64.b64encode(matched_data).decode("utf-8")

        if is_plaintext:
            try:
                instance["matched_data_text"] = matched_data.decode("utf-8")
            except UnicodeDecodeError:
                try:
                    instance["matched_data_text"] = matched_data.decode("unicode_escape")
                except Exception:
                    instance["matched_data_hex"] = format_hex_like_xxd(matched_data)
        else:
            instance["matched_data_hex"] = format_hex_like_xxd(matched_data)
        return instance

    async def _analyze_yara(
        self, file_path: str, file_enriched, project_rules: ProjectRules
    ) -> EnrichmentResult | None:
        """Analyze file using its project's Yara rules and generate enrichment result.

        Every matching rule yields one finding, whether it matched through its strings or by condition alone.

        Args:
            file_path: Path to the file to analyze with Yara
            file_enriched: File enrichment data
            project_rules: The compiled rules of the file's project

        Returns:
            EnrichmentResult or None if no rule matched
        """
        scan_results = self.rule_manager.match(project_rules, file_path)
        if not scan_results:
            return None

        enrichment_result = EnrichmentResult(module_name=self.name)
        enrichment_result.findings = []
        is_plaintext = bool(getattr(file_enriched, "is_plaintext", False))

        yara_matches = []
        with open(file_path, "rb") as f:
            for rule in scan_results:
                rule_text = project_rules.texts.get(rule.identifier)
                yara_match = {"rule_name": rule.identifier, "rule_string_matches": [], "rule_text": rule_text}

                metadata_dict = dict(rule.metadata)
                if "description" in metadata_dict:
                    yara_match["rule_description"] = metadata_dict["description"]

                # Patterns (strings in yara-x) that matched; condition-only rules have none
                for pattern in rule.patterns:
                    if not pattern.matches:
                        continue
                    if len(yara_match["rule_string_matches"]) >= MAX_PATTERNS_PER_RULE:
                        yara_match["truncated"] = True
                        break

                    matches = pattern.matches
                    string_match = {
                        "identifier": pattern.identifier,
                        "match_count": len(matches),
                        "yara_string_match_instances": [
                            self._match_instance(f, match, is_plaintext)
                            for match in matches[:MAX_INSTANCES_PER_PATTERN]
                        ],
                    }
                    if len(matches) > MAX_INSTANCES_PER_PATTERN:
                        yara_match["truncated"] = True
                    yara_match["rule_string_matches"].append(string_match)

                summary_markdown = yara_match_to_markdown(yara_match)
                display_data = FileObject(type="finding_summary", metadata={"summary": summary_markdown})
                enrichment_result.findings.append(
                    Finding(
                        category=FindingCategory.YARA_MATCH,
                        finding_name="yara_match",
                        origin_type=FindingOrigin.ENRICHMENT_MODULE,
                        origin_name=self.name,
                        object_id=file_enriched.object_id,
                        severity=6,
                        raw_data={"match": yara_match},
                        data=[display_data],
                    )
                )
                yara_matches.append(yara_match)

        enrichment_result.results = {"yara_matches": yara_matches}
        return enrichment_result

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Scan the file with its project's Yara rules; nothing while the YARA tool is off in the project.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file

        Returns:
            EnrichmentResult or None if processing fails
        """
        try:
            # Get the current file_enriched from the database backend
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
            project_rules = await self.rule_manager.rules_for(file_enriched.project_id)
            if project_rules is None or project_rules.rules is None:
                return None

            # Use provided file_path if available, otherwise download
            if file_path:
                return await self._analyze_yara(file_path, file_enriched, project_rules)
            else:
                async with self.storage.download(
                    file_enriched.object_id, project_id=file_enriched.project_id
                ) as temp_file:
                    return await self._analyze_yara(temp_file.name, file_enriched, project_rules)

        except Exception:
            logger.exception(message="Error in process()")


def create_enrichment_module() -> EnrichmentModule:
    return YaraScanner()
