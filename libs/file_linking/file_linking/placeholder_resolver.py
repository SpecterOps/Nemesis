"""
Placeholder resolution for file paths in file_listings and file_linkings tables.

Provides bidirectional resolution between placeholder paths (e.g., containing <WINDOWS_USERNAME>)
and real file paths, handling files arriving in any order.
"""

import re
from dataclasses import dataclass

from common.logger import get_logger
from common.models2.api import is_known_source

from file_linking.database_service import FileLinkingDatabaseService

logger = get_logger(__name__)


@dataclass
class PlaceholderDefinition:
    """Definition of a placeholder with its regex pattern."""

    name: str  # e.g., '<WINDOWS_USERNAME>'
    pattern: str  # Regex pattern with exactly one capture group (any inner groups must be non-capturing)
    description: str
    # The pattern can match a variable amount of text that is not bounded by literal characters,
    # so it is only accepted when it fills a whole path segment ('/' on both sides). This keeps every
    # template unambiguous: each capture can match a given path in exactly one way, so matching is linear.
    whole_segment: bool = False


# Registry of known placeholders - single source of truth
# Add new placeholders here to automatically support them throughout the system
PLACEHOLDERS = [
    PlaceholderDefinition(
        name="<WINDOWS_USERNAME>",
        pattern=r'([^"\\/\[\]:;|=,+*?<>]+)',
        description="Windows username (excludes forbidden characters)",
        whole_segment=True,
    ),
    PlaceholderDefinition(
        name="<WINDOWS_SECURITY_IDENTIFIER>",
        pattern=r"(S-1-5-(?:18|19|20|21-\d+-\d+-\d+-\d+))",
        description="Windows SID (supports user and system SIDs)",
    ),
    PlaceholderDefinition(
        name="<WINDOWS_MACHINE_GUID>",
        pattern=r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
        description="Windows Machine GUID (8-4-4-4-12 hex digits)",
    ),
]

_PLACEHOLDERS_BY_NAME = {p.name: p for p in PLACEHOLDERS}

# Splits a template into literal text and known placeholder tokens (tokens land at odd indexes)
_PLACEHOLDER_SPLIT_RE = re.compile("(" + "|".join(re.escape(p.name) for p in PLACEHOLDERS) + ")")

# Upper bound on placeholder tokens in one template; real templates use one or two
MAX_PLACEHOLDERS_PER_TEMPLATE = 4


def _split_template(template_path: str) -> list[str]:
    """Split a template into alternating literal pieces (even indexes) and placeholder tokens (odd indexes)."""
    return _PLACEHOLDER_SPLIT_RE.split(template_path)


class PlaceholderResolver:
    """
    Resolves placeholders in file paths bidirectionally.

    Supports two resolution modes:
    1. Forward: Real file arrives → update existing placeholder entries
    2. Backward: Placeholder path needed → check if real file already exists
    """

    def __init__(self, db_service: FileLinkingDatabaseService):
        """
        Initialize the placeholder resolver.

        Args:
            db_service: FileLinkingDatabaseService instance for database operations
        """
        self.db_service = db_service

    def _convert_placeholder_to_regex(self, template_path: str) -> re.Pattern | None:
        """
        Convert a placeholder template path to a compiled regex pattern.

        Only known placeholder tokens become regex (one capture group each, in template order);
        all other text is escaped and matched literally, and the pattern is anchored at the end.
        Returns None for templates that would make matching ambiguous (too many placeholders, or a
        whole-segment placeholder that does not fill a path segment).

        Args:
            template_path: Path containing placeholders (e.g., '/C:/Users/<WINDOWS_USERNAME>/...')

        Returns:
            Compiled case-insensitive regex pattern, or None if no placeholders found

        Example:
            Input:  '/C:/Users/<WINDOWS_USERNAME>/AppData/Roaming/file.txt'
            Output: Pattern matching '/C:/Users/john.doe/AppData/Roaming/file.txt' (case-insensitive)
        """
        if not template_path or ("<" not in template_path and ">" not in template_path):
            return None

        parts = _split_template(template_path)
        found_placeholders = parts[1::2]

        if not found_placeholders:
            return None

        if len(found_placeholders) > MAX_PLACEHOLDERS_PER_TEMPLATE:
            logger.warning(
                "Too many placeholders in template, ignoring",
                template=template_path,
                count=len(found_placeholders),
            )
            return None

        # Only the known placeholder tokens become regex; everything else (including any
        # parentheses or regex metacharacters in the path) is matched literally.
        regex_parts = []
        for i, part in enumerate(parts):
            if i % 2 == 0:
                regex_parts.append(re.escape(part))
                continue

            placeholder_def = _PLACEHOLDERS_BY_NAME[part]
            if placeholder_def.whole_segment:
                # An empty literal is only a boundary at the start/end of the template, not between two tokens
                before_ok = parts[i - 1].endswith("/") or (i == 1 and not parts[0])
                after_ok = parts[i + 1].startswith("/") or (i == len(parts) - 2 and not parts[-1])
                if not (before_ok and after_ok):
                    logger.warning(
                        "Placeholder must be a whole path segment, ignoring template",
                        template=template_path,
                        placeholder=part,
                    )
                    return None
            regex_parts.append(placeholder_def.pattern)

        # \Z anchors the end so callers' .match() requires the whole path to match
        regex_str = "".join(regex_parts) + r"\Z"

        # Compile with case-insensitive flag for Windows paths
        try:
            pattern = re.compile(regex_str, re.IGNORECASE)
            logger.debug(
                "Converted placeholder template to regex",
                template=template_path,
                placeholders=found_placeholders,
            )
            return pattern
        except re.error as e:
            logger.warning("Failed to compile regex pattern", template=template_path, error=str(e))
            return None

    def _replace_placeholders_with_captures(self, template_path: str, match: re.Match) -> str:
        """
        Replace placeholders in template with captured values from regex match.

        Args:
            template_path: Original path with placeholders
            match: Regex match object with captured groups

        Returns:
            Path with placeholders replaced by actual values

        Example:
            Input:  template='/C:/Users/<WINDOWS_USERNAME>/file.txt', match with group='john.doe'
            Output: '/C:/Users/john.doe/file.txt'
        """
        captured_values = match.groups()

        if not captured_values:
            return template_path

        # Capture groups appear in the same order as the placeholder tokens in the template
        parts = _split_template(template_path)
        placeholder_count = len(parts) // 2
        if placeholder_count != len(captured_values):
            logger.warning(
                "Captured value count does not match placeholders in template",
                template=template_path,
                placeholders=placeholder_count,
                captures=len(captured_values),
            )
            return template_path

        for group_index, token_index in enumerate(range(1, len(parts), 2)):
            captured_value = captured_values[group_index]
            logger.debug("Replaced placeholder", placeholder=parts[token_index], value=captured_value)
            parts[token_index] = captured_value

        return "".join(parts)

    async def resolve_placeholders_for_file(self, file_path: str, project: str, source: str) -> int:
        """
        Forward resolution: Match a real file against placeholder entries and update them.

        Called when a real file arrives to resolve any existing placeholder entries
        that match this file's path.

        Args:
            file_path: Real file path that was just collected
            project: Project the file belongs to
            source: Source identifier

        Returns:
            Number of placeholder entries resolved

        Example:
            Placeholder entry: '/C:/Users/<WINDOWS_USERNAME>/AppData/.../abc123'
            Real file arrives: '/C:/Users/john.doe/AppData/.../abc123'
            → Updates placeholder entry to use real path
        """
        if not file_path or not is_known_source(source):
            return 0

        # Query for placeholder entries for this source
        placeholder_entries = await self.db_service.get_placeholder_entries(project, source)

        if not placeholder_entries:
            logger.debug("No placeholder entries found for source", source=source)
            return 0

        resolved_count = 0

        for entry in placeholder_entries:
            table_name = entry["table_name"]
            placeholder_path = entry["path"]

            # Convert placeholder path to regex
            pattern = self._convert_placeholder_to_regex(placeholder_path)
            if not pattern:
                continue

            # Try to match against the real file path
            match = pattern.match(file_path)

            if match:
                # Resolve the placeholder path using captured values
                resolved_path = self._replace_placeholders_with_captures(placeholder_path, match)

                logger.info(
                    "Matched placeholder entry with real file",
                    placeholder_path=placeholder_path,
                    real_path=file_path,
                    resolved_path=resolved_path,
                    table=table_name,
                    source=source,
                )

                # Update the database
                if table_name == "file_listings":
                    await self.db_service.update_file_listing_path(project, source, placeholder_path, resolved_path)
                elif table_name == "file_linkings":
                    await self.db_service.update_file_linking_path(project, source, placeholder_path, resolved_path)

                resolved_count += 1

        if resolved_count > 0:
            logger.info(
                "Resolved placeholder entries",
                file_path=file_path,
                source=source,
                count=resolved_count,
            )

        return resolved_count

    async def try_resolve_placeholder_path(self, project: str, source: str, placeholder_path: str) -> str | None:
        """
        Backward resolution: Try to find a real file that matches a placeholder path.

        Called before inserting a new placeholder path to check if a matching
        real file already exists.

        Args:
            project: Project the file belongs to
            source: Source identifier
            placeholder_path: Path containing placeholders

        Returns:
            Real file path if match found, None otherwise

        Example:
            Placeholder needed: '/C:/Users/<WINDOWS_USERNAME>/AppData/.../abc123'
            Real file exists:   '/C:/Users/john.doe/AppData/.../abc123'
            → Returns the real path instead of creating placeholder entry
        """
        if not placeholder_path or not is_known_source(source):
            return None

        # Only process if path contains placeholders
        if "<" not in placeholder_path or ">" not in placeholder_path:
            return None

        # Convert placeholder path to regex pattern
        pattern = self._convert_placeholder_to_regex(placeholder_path)
        if not pattern:
            return None

        # Get all collected files for this source
        collected_files = await self.db_service.get_collected_files(project, source)

        if not collected_files:
            logger.debug("No collected files found for backward resolution", source=source)
            return None

        # Try to match each collected file against the placeholder pattern
        for real_path in collected_files:
            match = pattern.match(real_path)

            if match:
                logger.info(
                    "Found existing file matching placeholder path (backward resolution)",
                    placeholder_path=placeholder_path,
                    real_path=real_path,
                    source=source,
                )
                return real_path

        logger.debug(
            "No existing file matches placeholder path",
            placeholder_path=placeholder_path,
            source=source,
        )
        return None
