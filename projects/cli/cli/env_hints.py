"""Warnings for environment variables that look meant for Nemesis but are not read: old names (MYTHIC_SYNC_*), names
off by case or underscores (a single "_" where nested keys need "__"), and near-miss typos. Printed by the CLI before
any command runs; nothing here changes what is read.

Only Nemesis's own namespaces are looked at (NEMESIS_*, EGRESS_PROXY_*, MYTHIC_SYNC_*, and names close to
PHOENIX_ENABLED / SYMBOL_STORES), and a name is reported only when there is something useful to say: a known name to
use instead, or, under a connector's prefix, how its names are built. Unknown NEMESIS_* names with no close match
(test or wrapper variables) are left alone.
"""

import difflib
import re
from collections.abc import Iterable, Mapping

from pydantic import BaseModel

OLD_PREFIX, NEW_PREFIX = "MYTHIC_SYNC", "NEMESIS_MYTHIC__"
_SCANNED = ("NEMESIS_", "EGRESS_PROXY_", "MYTHIC_SYNC")
_SINGLE_NAMES = ("PHOENIX_ENABLED", "SYMBOL_STORES")
# Used outside the CLI's settings: by Compose, the wrapper scripts, other commands or the tests
_KNOWN_ELSEWHERE = {
    "NEMESIS_URL", "NEMESIS_USER", "NEMESIS_PASSWORD", "NEMESIS_LOGIN", "NEMESIS_LOGIN_HTPASSWD", "NEMESIS_HOST",
    "NEMESIS_PORT", "NEMESIS_IP_OR_HOST", "NEMESIS_CA_FILE", "NEMESIS_IGNORE_CERT_ERRORS", "NEMESIS_CPUS",
    "NEMESIS_MONITORING", "NEMESIS_TLS_CERT_SHA256", "NEMESIS_CLI_IMAGE", "NEMESIS_NETWORK",
    "NEMESIS_CONNECTOR_STATE_VOLUME", "NEMESIS_REAL_MYTHIC_DIR", "NEMESIS_DPAPI_DATASETS", "NEMESIS_DPAPI_CREDENTIALS",
    *(f"EGRESS_PROXY_{role}_PASSWORD{suffix}" for role in ("LLM", "ALERTING", "TITUS", "JUPYTER", "SYMBOLS")
      for suffix in ("", "_URLENC")),
}  # fmt: skip
_TEST_NAMES = re.compile(r"^NEMESIS_(SMOKE|TEST)_|_TEST_")
# Connector setting names: prefix -> connector (cli/config.py, cli/mythic_connector/config.py)
CONNECTOR_PREFIXES = {
    "NEMESIS_MYTHIC__": "Mythic",
    "NEMESIS_OUTFLANK__": "Outflank",
    "NEMESIS_COBALTSTRIKE__": "Cobalt Strike",
}


def canonical(name: str) -> str:
    """The name upper-cased with every run of underscores as one: how names that differ only there compare."""
    return re.sub(r"_+", "_", name.upper()).strip("_")


def model_env_names(prefix: str, model: type[BaseModel]) -> set[str]:
    """Every environment variable a settings model reads under `prefix`: a field, and each nested field joined by
    "__" (a nested table can also be given whole, as JSON)."""
    names: set[str] = set()
    for field_name, info in model.model_fields.items():
        name = f"{prefix}{field_name.upper()}"
        names.add(name)
        annotation = info.annotation
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            names |= model_env_names(f"{name}__", annotation)
    return names


def known_names(extra: Iterable[str] = ()) -> set[str]:
    """Every variable the CLI and its wrappers read."""
    from cli.config import Config, env_prefix
    from cli.ctl.config import CONFIG_ENVVAR, PROJECT_DIR_ENVVAR
    from cli.ctl.settings import ENV_VARS
    from cli.mythic_connector.config import ENV_PREFIX, MythicSyncSettings

    names = {*ENV_VARS, CONFIG_ENVVAR, PROJECT_DIR_ENVVAR, *_KNOWN_ELSEWHERE, *extra}
    names |= model_env_names(env_prefix("outflank"), Config) | model_env_names(env_prefix("cobaltstrike"), Config)
    names |= model_env_names(ENV_PREFIX, MythicSyncSettings)
    return names


def _in_scope(name: str) -> bool:
    key = canonical(name)
    if _TEST_NAMES.search(name.upper()):
        return False
    return key.startswith(_SCANNED) or any(
        difflib.SequenceMatcher(None, key, single).ratio() >= 0.85 for single in _SINGLE_NAMES
    )


def _connector(name: str) -> str | None:
    key = canonical(name)
    return next(
        (label for prefix, label in CONNECTOR_PREFIXES.items() if key.startswith(canonical(prefix) + "_")), None
    )


def hint(name: str, known: set[str]) -> str | None:
    """What to tell the user about one variable that isn't read as written, or None."""
    upper = name.upper()
    # Connector variables are read regardless of case (pydantic-settings); the others exactly as written
    if name in known or (_connector(name) and upper in known):
        return None
    if canonical(name).startswith(OLD_PREFIX):
        rest = re.sub(rf"^{OLD_PREFIX}_+", "", upper)
        new = NEW_PREFIX + rest
        if new in known:
            return f"{name} is no longer read: the Mythic connector's variables were renamed; set {new} instead."
        return (
            f"{name} is no longer read: the Mythic connector's variables are now "
            f"{NEW_PREFIX}<SECTION>__<KEY> (e.g. NEMESIS_MYTHIC__DB__PATH)."
        )
    same = sorted(k for k in known if canonical(k) == canonical(name))
    if len(same) == 1:
        target = same[0]
        if "__" in target and name.count("_") != target.count("_"):
            return f"{name} is not read: did you mean {target}? Nested keys are separated by a double underscore (__)."
        return f"{name} is not read: did you mean {target}?"
    close = difflib.get_close_matches(upper, sorted(known), n=1, cutoff=0.85)
    if close:
        return f"{name} is not read: did you mean {close[0]}?"
    if label := _connector(name):
        prefix = next(p for p, lab in CONNECTOR_PREFIXES.items() if lab == label)
        return (
            f"{name} is not a {label} connector setting: its variables are {prefix}<KEY>, with nested keys joined "
            f"by __ (e.g. {prefix}NEMESIS__URL)."
        )
    return None


def env_hints(environ: Mapping[str, str], known: set[str] | None = None) -> list[str]:
    """Hints for every variable in `environ` that looks meant for Nemesis but isn't read as written."""
    known = known_names() if known is None else known
    return [message for name in sorted(environ) if _in_scope(name) and (message := hint(name, known))]
