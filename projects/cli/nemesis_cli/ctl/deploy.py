"""Deployment directories: run a prod Nemesis from the prebuilt images without a checkout.

`nemesis init` writes the deployment bundle (nemesis_cli/ctl/bundle.py: compose.yaml, env.example and the files it
mounts) into a directory, by default $XDG_DATA_HOME/nemesis (~/.local/share/nemesis), with a marker recording the
CLI version and each file's hash, and a nemesis.toml whose deploy.image_tag pins the images to the CLI's release, so
they match the bundled files. start/stop/clean/status/logs then run there like in a checkout, but only for prod from
prebuilt images.
"""

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from nemesis_cli import xdg
from nemesis_cli.ctl import bundle, envfile

MARKER_NAME = ".nemesis-deployment.json"
# A file only a checkout's root has (projects/cli has its own compose.yaml)
CHECKOUT_MARKER = "compose.base.yaml"
IMAGE_TAG_ENVVAR = "NEMESIS_IMAGE_TAG"
CONFIG_NAME = "nemesis.toml"
_IMAGE_TAG_LINE = re.compile(r'^image_tag = "([^"]*)"', re.MULTILINE)
# A release version from a v* tag; anything else (2.2.3.dev4+g1234abc, 0.0.0) has no matching images
_RELEASE = re.compile(r"^\d+\.\d+\.\d+$")


class DeployError(RuntimeError):
    """The deployment directory can't be set up; the message is shown to the operator."""


def default_deployment_dir(environ: Mapping[str, str] | None = None) -> Path:
    return xdg.data_home(environ) / "nemesis"


def is_checkout(path: Path) -> bool:
    return (path / CHECKOUT_MARKER).is_file()


def is_deployment_dir(path: Path) -> bool:
    return (path / MARKER_NAME).is_file()


def read_marker(path: Path) -> dict:
    try:
        return json.loads((path / MARKER_NAME).read_text())
    except (OSError, ValueError) as e:
        raise DeployError(f"Could not read {path / MARKER_NAME}: {e}") from e


def image_tag(version: str) -> str | None:
    """The image tag that matches a CLI release (2.2.3 -> v2.2.3), or None for a development build."""
    return f"v{version}" if _RELEASE.match(version) else None


@dataclass(frozen=True)
class Bundle:
    files: dict[str, dict]  # path -> {"mode": int, "sha256": str}
    dirs: list[str]
    read: Callable[[str], bytes]
    source: str  # where it came from, for messages


def _packaged_bundle() -> Bundle | None:
    root = resources.files("nemesis_cli").joinpath(bundle.PACKAGE_DIR)
    manifest = root.joinpath(bundle.MANIFEST_NAME)
    if not manifest.is_file():
        return None
    data = json.loads(manifest.read_text())

    def read(name: str) -> bytes:
        return root.joinpath(*name.split("/")).read_bytes()

    return Bundle(data["files"], data["dirs"], read, "the installed CLI")


def _checkout_root() -> Path | None:
    """The checkout this module runs from (an editable or source install), if any."""
    for directory in Path(__file__).resolve().parents:
        if is_checkout(directory):
            return directory
    return None


def load_bundle() -> Bundle:
    """The bundle shipped in the wheel, or else the one in the checkout the CLI runs from."""
    if packaged := _packaged_bundle():
        return packaged
    if (repo := _checkout_root()) is not None:
        try:
            data = bundle.repo_manifest(repo)
        except bundle.BundleError as e:
            raise DeployError(str(e)) from e
        return Bundle(data["files"], data["dirs"], lambda name: (repo / name).read_bytes(), f"the checkout {repo}")
    raise DeployError(
        "This build of the CLI has no deployment files (it was built without the Nemesis repo, as in the CLI's "
        "Docker image). Install the CLI with pip or pipx, or run from a Nemesis checkout."
    )


@dataclass
class InitResult:
    written: list[str]
    removed: list[str]
    backups: list[str]  # files you had changed, saved before being replaced
    config_created: bool


def _write(target: Path, name: str, data: bytes, mode: int) -> None:
    path = target / name
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    tmp.chmod(mode)
    tmp.replace(path)


def pin_image_tag(config_template: str, tag: str) -> str:
    """The example nemesis.toml with deploy.image_tag set to TAG."""
    pinned, n = _IMAGE_TAG_LINE.subn(f'image_tag = "{tag}"', config_template, count=1)
    if n != 1:
        raise DeployError("the example nemesis.toml has no deploy.image_tag line")
    return pinned


def _write_config(target: Path, config_template: str, tag: str, previous_tag: str | None) -> bool:
    """A new deployment's nemesis.toml (from the example, the images pinned to TAG); on an upgrade, move the pin from
    PREVIOUS_TAG to TAG unless you set another tag. True if the file was created."""
    path = target / CONFIG_NAME
    if not path.exists():
        _write(target, CONFIG_NAME, pin_image_tag(config_template, tag).encode(), 0o600)
        return True
    text = path.read_text()
    match = _IMAGE_TAG_LINE.search(text)
    if previous_tag is not None and match and match.group(1) == previous_tag and previous_tag != tag:
        _write(
            target, CONFIG_NAME, (text[: match.start()] + f'image_tag = "{tag}"' + text[match.end() :]).encode(), 0o600
        )
    return False


def init_deployment(
    target: Path, source: Bundle, version: str, *, upgrade: bool, config_template: str | None = None
) -> InitResult:
    """Write SOURCE into TARGET (new, or with --upgrade an existing deployment), keeping .env, the TLS certificate
    and anything else not in the bundle, and create its nemesis.toml from CONFIG_TEMPLATE (the example) with the
    images pinned to this release. A bundled file you changed is saved as <name>.local before it's replaced."""
    target = target.expanduser().resolve()
    if is_checkout(target):
        raise DeployError(f"{target} is a Nemesis checkout; start/stop/clean already work there without init.")
    previous: dict = {}
    if is_deployment_dir(target):
        previous = read_marker(target)
        if not upgrade:
            raise DeployError(
                f"{target} is already a Nemesis deployment (version {previous.get('version', 'unknown')}). "
                "Pass --upgrade to replace its files with this CLI's."
            )
    elif target.exists() and any(target.iterdir()):
        raise DeployError(f"{target} is not empty and not a Nemesis deployment; choose an empty or new directory.")

    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    old_files: dict[str, dict] = previous.get("files", {})
    backups: list[str] = []
    for name, meta in source.files.items():
        path = target / name
        recorded = old_files.get(name, {}).get("sha256")
        if path.is_file() and recorded and bundle.sha256(path) != recorded and bundle.sha256(path) != meta["sha256"]:
            backup = path.with_name(path.name + ".local")
            path.replace(backup)
            backups.append(str(backup.relative_to(target)))
        _write(target, name, source.read(name), meta["mode"])
    for directory in source.dirs:
        (target / directory).mkdir(parents=True, exist_ok=True)

    removed: list[str] = []
    for name in sorted(set(old_files) - set(source.files)):
        path = target / name
        if path.is_file():
            if bundle.sha256(path) == old_files[name].get("sha256"):
                path.unlink()
            else:
                path.replace(path.with_name(path.name + ".local"))
                backups.append(name + ".local")
            removed.append(name)

    if config_template is None:
        from nemesis_cli.ctl.config import EXAMPLE_CONFIG  # noqa: PLC0415 (config imports this module)

        config_template = EXAMPLE_CONFIG
    previous_tag = (image_tag(previous["version"]) or "latest") if previous.get("version") else None
    config_created = _write_config(target, config_template, image_tag(version) or "latest", previous_tag)
    env_file = target / ".env"
    if env_file.exists():
        envfile.restrict_env_file_permissions(env_file)

    marker = {"version": version, "files": source.files, "dirs": source.dirs}
    (target / MARKER_NAME).write_text(json.dumps(marker, indent=1, sort_keys=True) + "\n")
    return InitResult(sorted(source.files), removed, backups, config_created)
