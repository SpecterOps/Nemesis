"""Read .env values, fill its <N_CHAR_RANDOM_STRING> secrets and check that every required setting is set.

A port of tools/lib/env_secrets.sh with the same parsing rules and file edits, so a .env written by one
tool is read identically by the other. Secret values are never printed.
"""

import hashlib
import os
import re
import secrets
import stat
import string
import sys
from collections.abc import Collection, Iterable, Mapping
from pathlib import Path
from urllib.parse import quote

# Whitespace as matched by the POSIX [[:space:]] class (str.strip() would also strip Unicode spaces)
_SPACE = " \t\n\r\v\f"

_QUOTED_WITH_COMMENT = (
    re.compile(r'"([^"]*)"[ \t\n\r\v\f]*(#.*)?'),
    re.compile(r"'([^']*)'[ \t\n\r\v\f]*(#.*)?"),
)
_QUOTED_GREEDY = (re.compile(r'"(.*)"', re.DOTALL), re.compile(r"'(.*)'", re.DOTALL))
_LEADING_COMMENT = re.compile(r"[ \t\n\r\v\f]+#")
_INLINE_COMMENT = re.compile(r"[ \t\n\r\v\f]#")


class EnvFileError(Exception):
    """A .env value can't be used, or a secret could not be written."""


def _warn(message: str) -> None:
    print(message, file=sys.stderr)


def _read_lines(env_file: Path) -> list[str]:
    # Split on "\n" only, like grep/awk (str.splitlines() also splits on \v, \f, \x1c, ...)
    text = env_file.read_text(encoding="utf-8", errors="surrogateescape")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _line_pattern(name: str) -> re.Pattern[str]:
    return re.compile(rf"[ \t\n\r\v\f]*{re.escape(name)}=")


def parse_env_value(raw: str) -> str:
    """Unquote the text after NAME= on a .env line, following docker compose's comment rules.

    In an unquoted value, " #" (whitespace then #) starts an inline comment, while a "#" with no
    whitespace before it is part of the value; a quoted value keeps every "#" inside the quotes, and a
    comment may follow the closing quote.
    """
    value = raw.strip(_SPACE)
    for pattern in _QUOTED_WITH_COMMENT:
        if match := pattern.fullmatch(value):
            return match.group(1)
    for pattern in _QUOTED_GREEDY:
        # Quotes inside a quoted value: keep everything between the outer quotes
        if match := pattern.fullmatch(value):
            return match.group(1)
    if _LEADING_COMMENT.match(raw):
        # NAME= # comment -> empty
        return ""
    if match := _INLINE_COMMENT.search(value):
        value = value[: match.start()]
    return value.rstrip(_SPACE)


def env_file_value(env_file: Path, name: str) -> str:
    """The (unquoted) value of NAME in ENV_FILE; the last assignment wins. Empty when unset."""
    if not env_file.is_file():
        return ""
    pattern = _line_pattern(name)
    raw = None
    for line in _read_lines(env_file):
        if pattern.match(line):
            raw = line.split("=", 1)[1]
    return "" if raw is None else parse_env_value(raw)


def current_value(env_file: Path, name: str, environ: Mapping[str, str]) -> str:
    """NAME's value as docker compose sees it: the shell environment wins over .env."""
    return environ.get(name) or env_file_value(env_file, name)


def restrict_env_file_permissions(env_file: Path) -> None:
    """Restrict ENV_FILE (which holds every deployment secret) to its owner; a failure is only reported."""
    try:
        env_file.chmod(0o600)
    except OSError:
        _warn(f"Warning: could not restrict permissions on {env_file}; run: chmod 600 {env_file}")


def warn_if_env_file_shared(env_file: Path) -> None:
    """Warn (without changing anything) when ENV_FILE is readable or writable by group/others."""
    try:
        mode = stat.S_IMODE(env_file.stat().st_mode)
    except OSError:
        return
    if mode & 0o077:
        _warn(
            f"Warning: {env_file} (mode {mode:o}) is accessible to other users and holds secrets; "
            f"consider: chmod 600 {env_file}"
        )


# .env variables compose no longer reads -> their new names
RENAMED_ENV_FILE_NAMES = {
    "DOCUMENTCONVERSION_WORKERS": "DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS",
}


def renamed_names_in_use(env_file: Path, environ: Mapping[str, str]) -> list[tuple[str, str]]:
    """(old, new) for each renamed variable set in the shell environment or ENV_FILE (where it no longer has any
    effect)."""
    lines = _read_lines(env_file) if env_file.is_file() else []
    return [
        (old, new)
        for old, new in RENAMED_ENV_FILE_NAMES.items()
        if old in environ or any(_line_pattern(old).match(line) for line in lines)
    ]


def warn_renamed_names(env_file: Path, environ: Mapping[str, str]) -> None:
    for old, new in renamed_names_in_use(env_file, environ):
        _warn(f"Warning: {old} is no longer read: it was renamed; set {new} instead (in {env_file.name}).")


def set_env_file_value(env_file: Path, name: str, value: str) -> None:
    """Set NAME="VALUE" in ENV_FILE, rewriting existing lines or appending one, then chmod it 0600."""
    lines = _read_lines(env_file)
    pattern = _line_pattern(name)
    new_line = f'{name}="{value}"'
    if any(pattern.match(line) for line in lines):
        content = "".join((new_line if pattern.match(line) else line) + "\n" for line in lines)
        # Rewrite in place (keeps the file's owner and inode)
        with env_file.open("w", encoding="utf-8", errors="surrogateescape", newline="") as f:
            f.write(content)
    else:
        with env_file.open("a", encoding="utf-8", errors="surrogateescape", newline="") as f:
            f.write(f"\n{new_line}\n")
    restrict_env_file_permissions(env_file)


# A value of <N_CHAR_RANDOM_STRING> in .env (env.example's secrets) stands for N random letters and digits.
RANDOM_PLACEHOLDER = re.compile(r"<([0-9]+)_CHAR_RANDOM_STRING>")
_ALNUM = string.ascii_letters + string.digits
_REQUIRED = re.compile(r"\$\{([A-Za-z0-9_]+)(:?)\?")


def random_alnum(n: int) -> str:
    """N random letters and digits (nothing docker compose, a URL or a shell treats specially)."""
    return "".join(secrets.choice(_ALNUM) for _ in range(n))


def fill_random_placeholders(env_file: Path) -> list[str]:
    """Replace every <N_CHAR_RANDOM_STRING> in ENV_FILE (outside comments) with N random letters and digits, save the
    file (mode 0600), and name each setting that got a value (like tools/lib/env_secrets.sh). Values are never
    printed."""
    if not env_file.is_file():
        return []
    lines = _read_lines(env_file)
    filled: list[str] = []
    out: list[str] = []
    for line in lines:
        if not line.lstrip(_SPACE).startswith("#") and RANDOM_PLACEHOLDER.search(line):
            name = line.split("=", 1)[0].lstrip(_SPACE)

            def replace(match: re.Match[str], name: str = name) -> str:
                n = int(match.group(1))
                if not 8 <= n <= 256:
                    raise EnvFileError(f"{name}: <{n}_CHAR_RANDOM_STRING> must ask for 8 to 256 characters")
                return random_alnum(n)

            line = RANDOM_PLACEHOLDER.sub(replace, line)
            filled.append(name)
        out.append(line)
    if not filled:
        return []
    # Rewrite in place (keeps the file's owner and inode)
    with env_file.open("w", encoding="utf-8", errors="surrogateescape", newline="") as f:
        f.write("".join(line + "\n" for line in out))
    restrict_env_file_permissions(env_file)
    for name in filled:
        print(f"Generated a random {name} in .env.")
    return filled


def add_missing_generated_secrets(env_file: Path, env_example: Path, skip: Collection[str] = ()) -> list[str]:
    """Append to ENV_FILE each generated secret of ENV_EXAMPLE (a <N_CHAR_RANDOM_STRING> value) that it has no line for
    at all, with a fresh random value (an older .env lacks a secret a newer release added). A name in SKIP (set in
    nemesis.toml's [secrets]) is left out, a key that is present, even empty, is never touched, and existing lines are
    not rewritten. Saves the file (mode 0600), names each secret added (never its value) and returns the names."""
    if not env_file.is_file() or not env_example.is_file():
        return []
    present = _read_lines(env_file)
    added: list[tuple[str, str]] = []
    for example_line in secrets_env_lines(env_example):
        name = example_line.split("=", 1)[0].strip()
        if "=" not in example_line or name in skip or any(_line_pattern(name).match(line) for line in present):
            continue

        def replace(match: re.Match[str], name: str = name) -> str:
            n = int(match.group(1))
            if not 8 <= n <= 256:
                raise EnvFileError(f"{name}: <{n}_CHAR_RANDOM_STRING> must ask for 8 to 256 characters")
            return random_alnum(n)

        added.append((name, RANDOM_PLACEHOLDER.sub(replace, example_line.lstrip(_SPACE))))
    if not added:
        return []
    needs_newline = env_file.stat().st_size > 0 and not env_file.read_bytes().endswith(b"\n")
    with env_file.open("a", encoding="utf-8", newline="") as f:
        f.write(("\n" if needs_newline else "") + "".join(line + "\n" for _, line in added))
    restrict_env_file_permissions(env_file)
    for name, _ in added:
        print(f"Added a generated {name} to .env (it was missing).")
    return [name for name, _ in added]


SECRETS_ENV_HEADER = (
    "# Secrets the nemesis CLI generated for this deployment (`nemesis config show --secrets` prints them).\n"
    "# Configure Nemesis in nemesis.toml, not here; a secret set in its [secrets] table wins over this file.\n"
)


def secrets_env_lines(env_example: Path) -> list[str]:
    """env.example's secret lines (those with a <N_CHAR_RANDOM_STRING> value), as .env lines."""
    return [
        line
        for line in _read_lines(env_example)
        if not line.lstrip(_SPACE).startswith("#") and RANDOM_PLACEHOLDER.search(line)
    ]


def create_secrets_env_file(env_file: Path, env_example: Path) -> bool:
    """Create ENV_FILE (mode 0600) with env.example's secret placeholders only, for the nemesis CLI, unless it exists;
    True if it was created."""
    try:
        fd = os.open(env_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(SECRETS_ENV_HEADER + "".join(line + "\n" for line in secrets_env_lines(env_example)))
    return True


def ignored_settings(env_file: Path, settings: Mapping[str, str]) -> list[str]:
    """The settings ENV_FILE gives a value other than the one the CLI passes compose (from nemesis.toml)."""
    if not env_file.is_file():
        return []
    present = {line.split("=", 1)[0].strip() for line in _read_lines(env_file) if "=" in line}
    return sorted(
        name for name, value in settings.items() if name in present and env_file_value(env_file, name) != value
    )


def required_compose_settings(compose_file: Path) -> dict[str, bool]:
    """The settings COMPOSE_FILE requires: NAME -> True for ${NAME:?...} (must not be empty), False for ${NAME?...}
    (must be present, may be empty). Commented-out lines don't count."""
    if not compose_file.is_file():
        return {}
    required: dict[str, bool] = {}
    for line in compose_file.read_text(encoding="utf-8").splitlines():
        if line.lstrip(_SPACE).startswith("#"):
            continue
        for name, colon in _REQUIRED.findall(line):
            required[name] = required.get(name, False) or bool(colon)
    return required


# The settings compose requires that start derives after check_required_settings (each service's S3 keys and the S3
# proxy from the object store settings, the Dapr trust anchors from infra/dapr/pki): never in .env
_DERIVED = re.compile(r"S3_(ACCESS|SECRET)_KEY_.+|S3_PROXY_URL|DAPR_TRUST_ANCHORS")


def is_derived_setting(name: str) -> bool:
    """Whether start derives NAME itself (like tools/lib/env_secrets.sh is_derived_setting)."""
    return _DERIVED.fullmatch(name) is not None


def missing_settings(env_file: Path, compose_file: Path, environ: Mapping[str, str]) -> list[str]:
    """The settings compose requires that have no value in ENVIRON or ENV_FILE, in name order (not those start
    derives itself)."""
    lines = _read_lines(env_file) if env_file.is_file() else []
    missing = []
    for name, non_empty in sorted(required_compose_settings(compose_file).items()):
        if is_derived_setting(name):
            continue
        if non_empty:
            if current_value(env_file, name, environ):
                continue
        elif name in environ or any(_line_pattern(name).match(line) for line in lines):
            continue
        missing.append(name)
    return missing


def check_required_settings(env_file: Path, compose_file: Path, environ: Mapping[str, str]) -> None:
    """Raise EnvFileError naming each required setting missing from ENVIRON and ENV_FILE: Nemesis has no hidden
    defaults, env.example lists every one with its value."""
    if missing := missing_settings(env_file, compose_file, environ):
        listed = "".join(f"  {name}\n" for name in missing)
        raise EnvFileError(
            "these settings have no default and must be set (env.example explains each one):\n" + listed.rstrip("\n")
        )


def url_encode(value: str) -> str:
    """Percent-encode a value for the user or password part of a URL (UTF-8 bytes, uppercase hex)."""
    return quote(value, safe="", encoding="utf-8", errors="surrogateescape")


# The object store (STORAGE_BACKEND). An external store is reached through the egress proxy's storage listener.
STORAGE_PROXY_PORT = 3129
# The services with their own identity in the bundled SeaweedFS (infra/seaweedfs/entrypoint.sh, which gives each only
# the actions it needs); compose.yaml gives each its S3_ACCESS_KEY_<NAME> and S3_SECRET_KEY_<NAME>
S3_SERVICES = (
    "web-api",
    "file-enrichment",
    "document-conversion",
    "agents",
    "decompiler",
    "dotnet",
    "titus",
    "housekeeping",
    "archive-worker",
)
_ENDPOINT_RE = re.compile(r"(https?)://([A-Za-z0-9._-]+)(:([0-9]{1,5}))?/?")


def s3_service_keys(backend: str, access_key: str, secret_key: str) -> dict[str, str]:
    """Each service's S3 keys, S3_ACCESS_KEY_<NAME> and S3_SECRET_KEY_<NAME>. The bundled SeaweedFS: the service's own
    identity, access key "<S3_ACCESS_KEY>-<service>" and secret key the SHA-256 (hex) of "<service>:<S3_SECRET_KEY>"
    (infra/seaweedfs/entrypoint.sh derives the same), so no service holds the admin key or another service's. An
    external store: its own keys, the same for every service."""
    keys: dict[str, str] = {}
    for service in S3_SERVICES:
        suffix = service.upper().replace("-", "_")
        if backend == "seaweedfs":
            keys[f"S3_ACCESS_KEY_{suffix}"] = f"{access_key}-{service}"
            keys[f"S3_SECRET_KEY_{suffix}"] = hashlib.sha256(f"{service}:{secret_key}".encode()).hexdigest()
        else:
            keys[f"S3_ACCESS_KEY_{suffix}"] = access_key
            keys[f"S3_SECRET_KEY_{suffix}"] = secret_key
    return keys


def storage_environment(env_file: Path, environ: Mapping[str, str]) -> tuple[str, dict[str, str]]:
    """The object store's backend ("seaweedfs" or "s3"), and what compose needs for it (like
    tools/lib/env_secrets.sh export_storage_environment):
    - each service's S3 keys (s3_service_keys);
    - the bundled SeaweedFS: no proxy, and no storage user on the egress proxy;
    - an external store: S3_PROXY_URL (the proxy's storage listener, as the storage user), and the storage role's
      allowlist and ports from S3_ENDPOINT's host and port unless EGRESS_PROXY_STORAGE_ALLOW / _PORTS are set.
    """
    backend = current_value(env_file, "STORAGE_BACKEND", environ)
    endpoint = current_value(env_file, "S3_ENDPOINT", environ).strip()
    if backend not in ("seaweedfs", "s3"):
        raise EnvFileError(
            f"STORAGE_BACKEND must be 'seaweedfs' (bundled) or 's3' (an external store), got '{backend}'"
        )
    if not (m := _ENDPOINT_RE.fullmatch(endpoint)) or not 1 <= int(m.group(4) or 1) <= 65535:
        raise EnvFileError(
            f"S3_ENDPOINT must be an http:// or https:// URL with a host and optional port, got '{endpoint}'"
        )
    scheme, host, port = m.group(1), m.group(2).lower(), m.group(4)
    keys = s3_service_keys(
        backend, current_value(env_file, "S3_ACCESS_KEY", environ), current_value(env_file, "S3_SECRET_KEY", environ)
    )
    if backend == "seaweedfs":
        if host != "seaweedfs":
            raise EnvFileError(
                "STORAGE_BACKEND=seaweedfs is the bundled store: S3_ENDPOINT must be http://seaweedfs:8333 "
                "(set STORAGE_BACKEND=s3 for an external store)"
            )
        return backend, keys | {"S3_PROXY_URL": "", "EGRESS_PROXY_STORAGE_ALLOW": ""}
    if host == "seaweedfs":
        raise EnvFileError("STORAGE_BACKEND=s3 is an external store: set S3_ENDPOINT to its URL")
    password = current_value(env_file, "EGRESS_PROXY_STORAGE_PASSWORD", environ)
    env = keys | {"S3_PROXY_URL": f"http://storage:{url_encode(password)}@egress-proxy:{STORAGE_PROXY_PORT}"}
    if not current_value(env_file, "EGRESS_PROXY_STORAGE_ALLOW", environ):
        env["EGRESS_PROXY_STORAGE_ALLOW"] = host
    if not current_value(env_file, "EGRESS_PROXY_STORAGE_PORTS", environ):
        env["EGRESS_PROXY_STORAGE_PORTS"] = port or ("443" if scheme == "https" else "80")
    return backend, env


def url_encoded_credentials(env_file: Path, names: Iterable[str], environ: Mapping[str, str]) -> dict[str, str]:
    """NAME_URLENC variables for compose.yaml's connection URLs (postgresql://user:pass@host, amqp://...).

    compose.yaml builds them from ${NAME_URLENC:-${NAME}}, so passwords with @ : / # % or spaces work
    (issue #81). A "$" is refused: compose expands it inside .env values, so the encoded copy would no
    longer match what compose passes to Postgres/RabbitMQ.
    """
    encoded: dict[str, str] = {}
    bad: list[str] = []
    for name in names:
        value = current_value(env_file, name, environ)
        if not value:
            continue
        if "$" in value:
            bad.append(name)
            continue
        encoded[f"{name}_URLENC"] = url_encode(value)
    if bad:
        raise EnvFileError(
            f"{' '.join(bad)} contain(s) '$', which docker compose expands inside .env values. Use a value without '$'."
        )
    return encoded


def placeholders_for_compose_down(
    env_file: Path, required: Mapping[str, bool], environ: Mapping[str, str]
) -> dict[str, str]:
    """Throwaway values for the required settings that have none: REQUIRED maps each name to True for ${NAME:?}
    (must not be empty) or False for ${NAME?} (must only be present, e.g. in .env as NAME="").

    docker compose interpolates the whole file even for `down`/`ps`, and refuses to run when a required
    value is missing, so this lets a deployment that never started (or has no .env) be torn down.
    Nothing is written to ENV_FILE.
    """
    present = (
        {line.split("=", 1)[0].strip() for line in _read_lines(env_file) if "=" in line}
        if env_file.is_file()
        else set()
    )

    def missing(name: str, non_empty: bool) -> bool:
        if non_empty:
            return not current_value(env_file, name, environ)
        return name not in environ and name not in present

    # Ports, CPU and memory limits must still parse (compose checks them even for `down`)
    typed = {"_PORT": "0", "_CPUS": "1", "_MEMORY": "1g"}

    def placeholder(name: str) -> str:
        if name == "MOUNTED_CONTAINER_PATH":  # a volume source: the named volume compose.yaml declares for it
            return "empty-mounted-containers"
        if name == "LITELLM_CONFIG_FILE":  # a bind mount's source: a path, since a bare name is a named volume
            return "./unused-by-compose-down"
        return next((value for suffix, value in typed.items() if name.endswith(suffix)), "unused-by-compose-down")

    return {name: placeholder(name) for name, non_empty in sorted(required.items()) if missing(name, non_empty)}
