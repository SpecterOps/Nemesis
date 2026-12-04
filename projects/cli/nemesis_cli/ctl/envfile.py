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
from collections.abc import Iterable, Mapping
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
# Settings the start scripts compute (not read from .env), and the ones only they read (the login they hash)
COMPUTED_SETTINGS = frozenset({"NEMESIS_LOGIN_HTPASSWD"})
SCRIPT_SETTINGS = {"NEMESIS_USER": True, "NEMESIS_PASSWORD": True}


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


def missing_settings(env_file: Path, compose_file: Path, environ: Mapping[str, str]) -> list[str]:
    """The settings compose (or the login) requires that have no value in ENVIRON or ENV_FILE, in name order."""
    lines = _read_lines(env_file) if env_file.is_file() else []
    required = {**required_compose_settings(compose_file), **SCRIPT_SETTINGS}
    missing = []
    for name, non_empty in sorted(required.items()):
        if name in COMPUTED_SETTINGS:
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
_ENDPOINT_RE = re.compile(r"(https?)://([A-Za-z0-9._-]+)(:([0-9]{1,5}))?/?")


def storage_environment(env_file: Path, environ: Mapping[str, str]) -> tuple[str, dict[str, str]]:
    """The object store's backend ("seaweedfs" or "s3"), and what compose needs for it (like
    tools/lib/env_secrets.sh export_storage_environment):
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
    if backend == "seaweedfs":
        if host != "seaweedfs":
            raise EnvFileError(
                "STORAGE_BACKEND=seaweedfs is the bundled store: S3_ENDPOINT must be http://seaweedfs:8333 "
                "(set STORAGE_BACKEND=s3 for an external store)"
            )
        return backend, {"S3_PROXY_URL": "", "EGRESS_PROXY_STORAGE_ALLOW": ""}
    if host == "seaweedfs":
        raise EnvFileError("STORAGE_BACKEND=s3 is an external store: set S3_ENDPOINT to its URL")
    password = current_value(env_file, "EGRESS_PROXY_STORAGE_PASSWORD", environ)
    env = {"S3_PROXY_URL": f"http://storage:{url_encode(password)}@egress-proxy:{STORAGE_PROXY_PORT}"}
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


_APR1_ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def apr1(password: str, salt: str) -> str:
    """Apache's MD5-based htpasswd hash ($apr1$), as `openssl passwd -apr1 -salt SALT` computes it."""
    pw, salt_b, magic = password.encode(), salt.encode()[:8], b"$apr1$"
    ctx = hashlib.md5(pw + magic + salt_b)
    alternate = hashlib.md5(pw + salt_b + pw).digest()
    for remaining in range(len(pw), 0, -16):
        ctx.update(alternate[: min(16, remaining)])
    bits = len(pw)
    while bits:
        ctx.update(b"\0" if bits & 1 else pw[:1])
        bits >>= 1
    digest = ctx.digest()
    for i in range(1000):
        round_ = hashlib.md5(pw if i & 1 else digest)
        if i % 3:
            round_.update(salt_b)
        if i % 7:
            round_.update(pw)
        round_.update(digest if i & 1 else pw)
        digest = round_.digest()

    def to64(value: int, length: int) -> str:
        out = ""
        for _ in range(length):
            out += _APR1_ALPHABET[value & 0x3F]
            value >>= 6
        return out

    d = digest
    encoded = (
        to64((d[0] << 16) | (d[6] << 8) | d[12], 4)
        + to64((d[1] << 16) | (d[7] << 8) | d[13], 4)
        + to64((d[2] << 16) | (d[8] << 8) | d[14], 4)
        + to64((d[3] << 16) | (d[9] << 8) | d[15], 4)
        + to64((d[4] << 16) | (d[10] << 8) | d[5], 4)
        + to64(d[11], 2)
    )
    return f"$apr1${salt_b.decode()}${encoded}"


def nemesis_login_htpasswd(env_file: Path, environ: Mapping[str, str]) -> str:
    """NEMESIS_LOGIN_HTPASSWD for Traefik's basic auth: "<user>:<apr1 hash>" from NEMESIS_USER and
    NEMESIS_PASSWORD (environment first, then .env), like tools/lib/env_secrets.sh.

    apr1 rather than bcrypt: Traefik checks the hash on every request, and bcrypt costs ~50 ms of CPU each. The
    salt derives from the password, so the value is the same at every start and Traefik isn't recreated.
    """
    user = current_value(env_file, "NEMESIS_USER", environ)
    password = current_value(env_file, "NEMESIS_PASSWORD", environ)
    if not user or not password:
        raise EnvFileError("NEMESIS_USER and NEMESIS_PASSWORD must be set")
    if ":" in user:
        raise EnvFileError("NEMESIS_USER can't contain ':'")
    salt = hashlib.sha256(f"nemesis-login:{password}".encode("utf-8", "surrogateescape")).hexdigest()[:8]
    return f"{user}:{apr1(password, salt)}"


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
        return next((value for suffix, value in typed.items() if name.endswith(suffix)), "unused-by-compose-down")

    return {name: placeholder(name) for name, non_empty in sorted(required.items()) if missing(name, non_empty)}
