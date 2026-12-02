"""Hints for environment variables that look meant for Nemesis but aren't read as written: a name that differs from a
known one only by case or underscores (a single "_" where "__" is needed), a near-miss typo, or an old name.

Shared by the CLI (projects/cli/nemesis_cli/env_hints.py, which adds its own registry and connector prefixes) and the
services, which call warn_unknown_env(Settings) once at startup. Nothing here changes what is read.
"""

import difflib
import os
import re
from collections.abc import Iterable, Mapping

from common.settings import CONTAINER_ONLY, env_names
from pydantic_settings import BaseSettings

CLOSE_MATCH = 0.85
# Variables Kubernetes adds for every Service in the namespace (enableServiceLinks): never settings
_SERVICE_LINK = re.compile(r"_(SERVICE_HOST|SERVICE_PORT(_\w+)?|PORT_\d+_(TCP|UDP|SCTP)(_\w+)?)$")


def _is_service_link(name: str, value: str) -> bool:
    """<SVC>_SERVICE_HOST, <SVC>_PORT_8000_TCP..., or <SVC>_PORT=tcp://... (a plain *_PORT name is checked)."""
    upper = name.upper()
    return bool(_SERVICE_LINK.search(upper)) or (upper.endswith("_PORT") and value.startswith(("tcp://", "udp://")))


def canonical(name: str) -> str:
    """The name upper-cased with every run of underscores as one: how names that differ only there compare."""
    return re.sub(r"_+", "_", name.upper()).strip("_")


def suggest(name: str, known: Iterable[str], cutoff: float = CLOSE_MATCH) -> str | None:
    """'<name> is not read: did you mean <known>?' when `name` isn't known but one known name is the same apart from
    case or underscores, or close to it; None otherwise."""
    known = set(known)
    if name in known:
        return None
    same = sorted(k for k in known if canonical(k) == canonical(name))
    if len(same) == 1:
        target = same[0]
        if "__" in target and name.count("_") != target.count("_"):
            return f"{name} is not read: did you mean {target}? Nested keys are separated by a double underscore (__)."
        return f"{name} is not read: did you mean {target}?"
    close = difflib.get_close_matches(name.upper(), sorted(known), n=1, cutoff=cutoff)
    return f"{name} is not read: did you mean {close[0]}?" if close else None


def renamed_hint(name: str, renamed: Mapping[str, str]) -> str | None:
    """'<old> is no longer read: set <new> instead' for a variable that was renamed."""
    new = renamed.get(name) or renamed.get(name.upper())
    return f"{name} is no longer read: it was renamed; set {new} instead." if new else None


def service_env_hints(
    settings_cls: type[BaseSettings],
    environ: Mapping[str, str] | None = None,
    extra_known: Iterable[str] = (),
    renamed: Mapping[str, str] | None = None,
) -> list[str]:
    """Hints for a service's environment: variables close to one of its settings (or a container variable) that
    aren't read as written, and renamed ones. Unrelated variables (PATH, Kubernetes service links, ...) are left
    alone."""
    environ = os.environ if environ is None else environ
    known = env_names(settings_cls) | set(CONTAINER_ONLY) | set(extra_known)
    messages = []
    for name in sorted(environ):
        if name in known or _is_service_link(name, environ[name]):
            continue
        if message := renamed_hint(name, renamed or {}) or suggest(name, known):
            messages.append(message)
    return messages


def warn_unknown_env(
    settings_cls: type[BaseSettings],
    logger,
    environ: Mapping[str, str] | None = None,
    extra_known: Iterable[str] = (),
    renamed: Mapping[str, str] | None = None,
) -> list[str]:
    """Log each hint as a warning (at service startup); returns them."""
    messages = service_env_hints(settings_cls, environ, extra_known, renamed)
    for message in messages:
        logger.warning(message)
    return messages
