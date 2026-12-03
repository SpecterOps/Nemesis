"""Hatch build hook: put the deployment bundle (nemesis_cli/ctl/bundle.py) into the wheel and sdist as
nemesis_cli/deploy/, so `nemesis init` can set up a deployment without a Nemesis checkout.

Built from a checkout, the files are taken from the repo root (two levels up). Built from the sdist (which already
holds nemesis_cli/deploy/), or from a copy of projects/cli alone (the CLI's Docker image), there is no repo to read
and nothing is added: the package then ships whatever nemesis_cli/deploy/ it already has, possibly none.
"""

import importlib.util
import json
import shutil
import tempfile
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


def _load_bundle_module(root: Path):
    spec = importlib.util.spec_from_file_location("_nemesis_bundle", root / "nemesis_cli" / "ctl" / "bundle.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DeployBundleHook(BuildHookInterface):
    PLUGIN_NAME = "custom"

    def initialize(self, version: str, build_data: dict) -> None:
        if self.target_name == "wheel" and version == "editable":
            return  # an editable install runs from the checkout, which `nemesis init` reads directly
        root = Path(self.root)
        repo = root.parent.parent
        if not (repo / "compose.base.yaml").is_file():
            return
        bundle = _load_bundle_module(root)
        manifest = bundle.repo_manifest(repo)
        target = f"nemesis_cli/{bundle.PACKAGE_DIR}"
        for name in manifest["files"]:
            build_data["force_include"][str(repo / name)] = f"{target}/{name}"
        self._tempdir = Path(tempfile.mkdtemp(prefix="nemesis-bundle-"))
        manifest_file = self._tempdir / bundle.MANIFEST_NAME
        manifest_file.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
        build_data["force_include"][str(manifest_file)] = f"{target}/{bundle.MANIFEST_NAME}"

    def finalize(self, version: str, build_data: dict, artifact_path: str) -> None:
        if tempdir := getattr(self, "_tempdir", None):
            shutil.rmtree(tempdir, ignore_errors=True)
