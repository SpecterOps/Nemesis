"""Where a connector finds its YAML config when --config is not given, and the example config each one ships with.

Searched in order, first existing file wins: the current directory, $XDG_CONFIG_HOME/nemesis (~/.config/nemesis),
then each $XDG_CONFIG_DIRS/nemesis (/etc/xdg/nemesis) - the same directories as nemesis.toml.
"""

from collections.abc import Mapping
from importlib import resources
from pathlib import Path

from nemesis_cli import xdg

CONFIG_FILE_NAMES = {
    "outflank": "settings_outflank.yaml",
    "mythic": "settings_mythic.yaml",
    "cobaltstrike": "settings_cobaltstrike.yaml",
}


def config_file_name(tool_name: str) -> str:
    try:
        return CONFIG_FILE_NAMES[tool_name]
    except KeyError:
        raise ValueError(f"Unknown tool name: {tool_name}") from None


def example_config(tool_name: str) -> str:
    """The commented example config shipped inside the package (works from a checkout or an installed wheel)."""
    return resources.files("nemesis_cli").joinpath("examples", config_file_name(tool_name)).read_text(encoding="utf-8")


def config_search_paths(
    tool_name: str, *, cwd: Path | None = None, environ: Mapping[str, str] | None = None
) -> list[Path]:
    name = config_file_name(tool_name)
    return [
        (cwd or Path.cwd()) / name,
        xdg.config_home(environ) / "nemesis" / name,
        *(directory / "nemesis" / name for directory in xdg.config_dirs(environ)),
    ]


def find_connector_config(
    tool_name: str, *, cwd: Path | None = None, environ: Mapping[str, str] | None = None
) -> Path | None:
    return next((p for p in config_search_paths(tool_name, cwd=cwd, environ=environ) if p.is_file()), None)


def missing_config_message(tool_name: str, *, cwd: Path | None = None, environ: Mapping[str, str] | None = None) -> str:
    paths = config_search_paths(tool_name, cwd=cwd, environ=environ)
    command = f"connect-{tool_name}"
    searched = "\n".join(f"  {path}" for path in paths)
    return (
        f"No config file given and none found. Searched:\n{searched}\n"
        f"Pass --config, or start from the example:\n"
        f"  mkdir -p {paths[1].parent} && nemesis {command} --showconfig > {paths[1]}"
    )
