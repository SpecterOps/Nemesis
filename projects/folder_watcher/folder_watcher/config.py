"""A dropped container's settings: the nearest config.yaml (or config.yml, settings.yaml, settings.yml) in its folder
or a folder above it, up to the mounted folder. Moved from web-api's container monitor, unchanged in what it accepts:

    metadata:
        agent_id: agent123
        project: example  # the project's name (any case) or id
        source: server1
    file_filters:
        pattern_type: regex # default of regex
        include:
            - "^(?:[A-Za-z]://|/)?[Ww]indows/[Ss]ystem32/config/"
        exclude:
            - "^(?:[A-Za-z]://|/)?[Ww]indows/"

The project is resolved by file-enrichment when the import is submitted (an ID, or a name in any case).
"""

from datetime import date
from pathlib import Path
from typing import Any

import yaml
from common.logger import get_logger
from common.models2.api import MAX_AGENT_ID_LENGTH, MAX_PROJECT_LENGTH, MAX_SOURCE_LENGTH

logger = get_logger(__name__)

CONFIG_NAMES = ("config.yaml", "config.yml", "settings.yaml", "settings.yml")
DEFAULT_AGENT_ID = "mounted_container"
MAX_LENGTHS = {"agent_id": MAX_AGENT_ID_LENGTH, "project": MAX_PROJECT_LENGTH, "source": MAX_SOURCE_LENGTH}


class ConfigError(ValueError):
    """The config can't be used (unreadable, or a value of the wrong type or length). The container is not imported:
    a broken config must not fall back to defaults, which would import it into the wrong project."""


def find_config_file(start_path: Path, root_path: Path) -> Path | None:
    """The nearest config file from START_PATH upward, up to ROOT_PATH; None when there is none."""
    current = start_path
    while True:
        for name in CONFIG_NAMES:
            candidate = current / name
            if candidate.is_file():
                return candidate
        parent = current.parent
        if current == root_path or current == parent:
            return None
        current = parent


def coerce_metadata_value(field: str, value: Any, required: bool = False) -> str | None:
    """A scalar metadata value as text (a YAML int such as `project: 2024` too). ConfigError for a missing required
    value, a list or mapping, a boolean (usually a YAML ambiguity such as `project: yes`), or one that is too long."""
    if value is None:
        if required:
            raise ConfigError(f"Container metadata field '{field}' is required")
        return None
    if isinstance(value, bool):
        raise ConfigError(
            f"Container metadata field '{field}' must be a string, got boolean {value!r} (quote it in the config)"
        )
    if isinstance(value, str):
        coerced = value
    elif isinstance(value, int | float | date):
        coerced = value.isoformat() if isinstance(value, date) else str(value)
    else:
        raise ConfigError(f"Container metadata field '{field}' must be a string, got {type(value).__name__}")
    if required and not coerced.strip():
        raise ConfigError(f"Container metadata field '{field}' must not be empty")
    max_len = MAX_LENGTHS.get(field)
    if max_len is not None and len(coerced) > max_len:
        raise ConfigError(f"Container metadata field '{field}' is too long ({len(coerced)} > {max_len} characters)")
    return coerced


def parse_config_file(config_path: Path | None, container_file: Path) -> dict[str, Any]:
    """The container's metadata (agent_id, project, source, file_filters) from CONFIG_PATH, with defaults."""
    metadata: dict[str, Any] = {
        "agent_id": DEFAULT_AGENT_ID,
        "project": None,
        "source": container_file.stem,  # the file's name without its extension
        "file_filters": None,
    }
    if not config_path:
        return metadata
    try:
        config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except Exception as e:
        raise ConfigError(f"Error parsing config file {config_path.name}: {type(e).__name__}") from e
    if not config:
        return metadata
    if not isinstance(config, dict):
        raise ConfigError(f"Config file {config_path.name} must contain a mapping at the top level")

    if "metadata" in config:
        section = config["metadata"]
        if section is not None and not isinstance(section, dict):
            raise ConfigError(f"Config file {config_path.name}: 'metadata' must be a mapping")
        for field in ("agent_id", "project", "source"):
            if section and field in section:
                try:
                    metadata[field] = coerce_metadata_value(
                        field, section[field], required=field in ("agent_id", "project")
                    )
                except ConfigError as e:
                    raise ConfigError(f"Config file {config_path.name}: {e}") from e

    if "file_filters" in config:
        filters = config["file_filters"]
        if filters is not None:
            if not isinstance(filters, dict):
                raise ConfigError(f"Config file {config_path.name}: 'file_filters' must be a mapping")
            filters.setdefault("pattern_type", "regex")
        metadata["file_filters"] = filters
    return metadata
