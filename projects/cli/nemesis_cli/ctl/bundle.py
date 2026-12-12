"""The deployment bundle: the files from a Nemesis checkout that a prod deployment from prebuilt images reads.

That is compose.yaml, env.example, and every file compose.yaml bind-mounts into a container (Dapr components, Traefik
and Postgres config, entrypoint scripts, ...). Only files tracked by git are taken, so generated secrets in the
checkout (the TLS key, .env) are never bundled.

Standard library only: hatch_build.py loads this file by path to put the bundle into the wheel and sdist, and
`nemesis init` (nemesis_cli/ctl/deploy.py) uses it to read the bundle straight from a checkout.
"""

import fnmatch
import hashlib
import re
import subprocess
from pathlib import Path

# Where the bundle lives inside the installed package, and its manifest there
PACKAGE_DIR = "deploy"
MANIFEST_NAME = "MANIFEST.json"

# Read by the CLI itself rather than mounted
EXTRA_FILES = ("compose.yaml", "env.example")
# Made on the deployment host by `nemesis start` (the Dapr sidecars' CA and tokens): mounted, never bundled
GENERATED_DIRS = ("infra/dapr/pki",)

# Short-syntax bind mounts of a path relative to the project: `- ./infra/x.yaml:/target[:ro]`
_MOUNT = re.compile(r"""^\s*-\s*["']?\./(\S+)""")
_VARIABLE = re.compile(r"\$\{[^}]*\}")
# Never bundle anything that looks like a secret, even if someone commits one
_SECRET = re.compile(r"(^|/)\.env$|\.(key|pem|p12|pfx)$|(^|/)server\.crt$")


class BundleError(RuntimeError):
    """The bundle cannot be built from this checkout."""


def _source_part(volume: str) -> str | None:
    """The host path of a `source:target[:mode]` volume, splitting at the first ':' outside ${...}."""
    depth = 0
    for i, char in enumerate(volume):
        if volume.startswith("${", i):
            depth += 1
        elif char == "}" and depth:
            depth -= 1
        elif char == ":" and not depth:
            return volume[:i]
    return None


def mount_sources(compose_text: str) -> list[str]:
    """The project-relative paths compose.yaml bind-mounts, as written (may contain ${VAR} parts)."""
    sources = set()
    for line in compose_text.splitlines():
        if (match := _MOUNT.match(line)) and (source := _source_part(match.group(1).strip("\"'"))):
            sources.add(source.rstrip("/"))
    return sorted(sources)


def tracked_files(repo: Path) -> dict[str, int]:
    """Every file git tracks in REPO, with its mode (0o755 or 0o644). A tracked file deleted in the checkout (a
    deletion not committed yet) is left out: the bundle is the checkout as it is."""
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "-s", "-z"], check=True, capture_output=True
        ).stdout.decode()
    except (OSError, subprocess.CalledProcessError) as e:
        raise BundleError(f"Could not list the files git tracks in {repo}: {e}") from e
    files: dict[str, int] = {}
    for entry in filter(None, out.split("\0")):
        meta, path = entry.split("\t", 1)
        mode = meta.split()[0]
        if mode in ("100644", "100755") and (repo / path).is_file():  # skip symlinks and submodules
            files[path] = 0o755 if mode == "100755" else 0o644
    return files


def select(sources: list[str], tracked: dict[str, int]) -> tuple[dict[str, int], list[str]]:
    """The tracked files that SOURCES cover, and the mounted directories with no tracked files (created empty).

    A source with a ${VAR} part (e.g. web_api_monitoring_${NEMESIS_MONITORING:-disabled}.yaml) takes every file it
    could name; a directory source takes everything under it."""
    files: dict[str, int] = {name: tracked[name] for name in EXTRA_FILES if name in tracked}
    empty_dirs: list[str] = []
    for source in sources:
        if any(source.startswith(d + "/") for d in GENERATED_DIRS):
            continue
        if _VARIABLE.search(source):
            pattern = _VARIABLE.sub("*", source)
            matched = [name for name in tracked if fnmatch.fnmatchcase(name, pattern)]
            if not matched:
                raise BundleError(f"compose.yaml mounts ./{source}, but no tracked file matches {pattern}")
        elif source in tracked:
            matched = [source]
        else:
            matched = [name for name in tracked if name.startswith(source + "/")]
            if not matched:
                empty_dirs.append(source)
        files.update({name: tracked[name] for name in matched})
    secrets = sorted(name for name in files if _SECRET.search(name))
    if secrets:
        raise BundleError(f"Refusing to bundle files that look like secrets: {', '.join(secrets)}")
    return dict(sorted(files.items())), sorted(empty_dirs)


def repo_manifest(repo: Path) -> dict:
    """The bundle manifest for the checkout at REPO: each file's mode and SHA-256, and the empty mounted dirs."""
    compose = repo / "compose.yaml"
    if not compose.is_file():
        raise BundleError(f"{repo} has no compose.yaml")
    files, empty_dirs = select(mount_sources(compose.read_text()), tracked_files(repo))
    missing = [name for name in EXTRA_FILES if name not in files]
    if missing:
        raise BundleError(f"{repo} does not track {', '.join(missing)}")
    return {
        "files": {name: {"mode": mode, "sha256": sha256(repo / name)} for name, mode in files.items()},
        "dirs": empty_dirs,
    }


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()
