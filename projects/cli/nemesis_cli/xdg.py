"""XDG Base Directory paths, the same on Linux and macOS (no ~/Library): the CLI's config and state live where the
XDG variables say, else at their defaults. A relative XDG value is ignored, as the specification requires."""

import os
from collections.abc import Mapping
from pathlib import Path


def _env(environ: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if environ is None else environ


def _home(environ: Mapping[str, str]) -> Path:
    return Path(environ.get("HOME") or Path.home())


def _absolute(value: str | None) -> Path | None:
    return Path(value) if value and os.path.isabs(value) else None


def config_home(environ: Mapping[str, str] | None = None) -> Path:
    """$XDG_CONFIG_HOME, default ~/.config."""
    env = _env(environ)
    return _absolute(env.get("XDG_CONFIG_HOME")) or _home(env) / ".config"


def config_dirs(environ: Mapping[str, str] | None = None) -> list[Path]:
    """$XDG_CONFIG_DIRS (most important first), default /etc/xdg."""
    raw = _env(environ).get("XDG_CONFIG_DIRS") or ""
    dirs = [path for part in raw.split(":") if (path := _absolute(part))]
    return dirs or [Path("/etc/xdg")]


def state_home(environ: Mapping[str, str] | None = None) -> Path:
    """$XDG_STATE_HOME, default ~/.local/state."""
    env = _env(environ)
    return _absolute(env.get("XDG_STATE_HOME")) or _home(env) / ".local" / "state"


def data_home(environ: Mapping[str, str] | None = None) -> Path:
    """$XDG_DATA_HOME, default ~/.local/share."""
    env = _env(environ)
    return _absolute(env.get("XDG_DATA_HOME")) or _home(env) / ".local" / "share"
