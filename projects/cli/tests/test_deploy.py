"""Deployments without a checkout: the bundle (nemesis_cli/ctl/bundle.py), `nemesis init` (nemesis_cli/ctl/deploy.py),
finding the deployment, and start/stop in one (prod only, images pinned to the release). docker is faked."""

import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import types
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner
from nemesis_cli.ctl import bundle, compose, config, deploy
from nemesis_cli.ctl.compose import Controller, CtlError, Deployment
from nemesis_cli.ctl.config import ConfigError, resolve_project_dir
from nemesis_cli.main import cli

CLI_DIR = Path(__file__).resolve().parent.parent
REPO = CLI_DIR.parent.parent
needs_repo = pytest.mark.skipif(not (REPO / "compose.base.yaml").is_file(), reason="needs the Nemesis checkout")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_bundle(contents: dict[str, bytes], dirs: tuple[str, ...] = (), modes: dict[str, int] | None = None):
    files = {name: {"mode": (modes or {}).get(name, 0o644), "sha256": sha(data)} for name, data in contents.items()}
    return deploy.Bundle(files, list(dirs), lambda name: contents[name], "test")


BASE = {
    "compose.yaml": b"name: nemesis\n",
    "env.example": b"NEMESIS_URL=https://localhost:7443/\nSTORAGE_BACKEND=seaweedfs\nS3_ENDPOINT=http://seaweedfs:8333\n",
    "infra/a.yaml": b"a: 1\n",
    "infra/entrypoint.sh": b"#!/bin/sh\n",
}


# --- the bundle's contents ---


def test_mount_sources_parses_bind_mounts_only():
    text = """
services:
  a:
    volumes:
      - ./infra/x.yaml:/x.yaml:ro
      - "./infra/dir/:/dir"
      - ./infra/web_${NEMESIS_MONITORING:-disabled}.yaml:/config.yaml:ro
      - ./infra/tika${TIKA_USE_OCR:+-tesseract}.json:/tika.json:ro
      - named-volume:/data
      - /var/run/docker.sock:/var/run/docker.sock
    command: ["./not-a-mount:x"]
"""
    assert bundle.mount_sources(text) == [
        "infra/dir",
        "infra/tika${TIKA_USE_OCR:+-tesseract}.json",
        "infra/web_${NEMESIS_MONITORING:-disabled}.yaml",
        "infra/x.yaml",
    ]


def test_select_files_dirs_and_variables():
    tracked = {
        "compose.yaml": 0o644,
        "env.example": 0o644,
        "infra/x.yaml": 0o644,
        "infra/dir/a": 0o644,
        "infra/dir/sub/b.sh": 0o755,
        "infra/web_disabled.yaml": 0o644,
        "infra/web_enabled.yaml": 0o644,
        "infra/other.yaml": 0o644,
    }
    files, dirs = bundle.select(["infra/x.yaml", "infra/dir", "infra/web_${M:-disabled}.yaml", "auth"], tracked)
    assert files == {
        "compose.yaml": 0o644,
        "env.example": 0o644,
        "infra/dir/a": 0o644,
        "infra/dir/sub/b.sh": 0o755,
        "infra/web_disabled.yaml": 0o644,
        "infra/web_enabled.yaml": 0o644,
        "infra/x.yaml": 0o644,
    }
    assert dirs == ["auth"]


def test_select_rejects_a_variable_mount_with_no_file():
    with pytest.raises(bundle.BundleError, match="no tracked file matches"):
        bundle.select(["infra/web_${M:-x}.yaml"], {"compose.yaml": 0o644})


@pytest.mark.parametrize("secret", ["infra/certs/server.key", "infra/certs/server.crt", "infra/.env", "infra/tls.pem"])
def test_select_refuses_secrets_even_if_tracked(secret):
    with pytest.raises(bundle.BundleError, match="look like secrets"):
        bundle.select(["infra"], {"compose.yaml": 0o644, secret: 0o644})


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def test_repo_manifest_takes_only_tracked_files(tmp_path):
    repo = tmp_path / "repo"
    (repo / "infra" / "certs").mkdir(parents=True)
    (repo / "compose.yaml").write_text(
        "services:\n  a:\n    volumes:\n      - ./infra/certs:/certs:ro\n      - ./infra/run.sh:/run.sh\n"
    )
    (repo / "env.example").write_text("X=1\n")
    (repo / "infra" / "certs" / "README.md").write_text("certs go here\n")
    (repo / "infra" / "certs" / "server.key").write_text("generated, untracked\n")
    (repo / "infra" / "run.sh").write_text("#!/bin/sh\n")
    (repo / "infra" / "run.sh").chmod(0o755)
    git(repo, "init", "-q")
    git(repo, "add", "compose.yaml", "env.example", "infra/certs/README.md", "infra/run.sh")
    manifest = bundle.repo_manifest(repo)
    assert sorted(manifest["files"]) == ["compose.yaml", "env.example", "infra/certs/README.md", "infra/run.sh"]
    assert manifest["files"]["infra/run.sh"]["mode"] == 0o755
    assert manifest["files"]["env.example"]["sha256"] == sha(b"X=1\n")


def test_a_tracked_file_deleted_in_the_checkout_is_left_out(tmp_path):
    repo = tmp_path / "repo"
    (repo / "infra").mkdir(parents=True)
    (repo / "compose.yaml").write_text("services:\n  a:\n    volumes:\n      - ./infra:/infra:ro\n")
    (repo / "infra" / "kept.sh").write_text("#!/bin/sh\n")
    (repo / "infra" / "gone.sh").write_text("#!/bin/sh\n")
    (repo / "env.example").write_text("X=1\n")
    git(repo, "init", "-q")
    git(repo, "add", "compose.yaml", "env.example", "infra/kept.sh", "infra/gone.sh")
    (repo / "infra" / "gone.sh").unlink()
    assert sorted(bundle.tracked_files(repo)) == ["compose.yaml", "env.example", "infra/kept.sh"]
    assert sorted(bundle.repo_manifest(repo)["files"]) == ["compose.yaml", "env.example", "infra/kept.sh"]


def test_repo_manifest_needs_compose_yaml(tmp_path):
    with pytest.raises(bundle.BundleError, match=r"no compose\.yaml"):
        bundle.repo_manifest(tmp_path)


def test_tracked_files_outside_git_is_a_bundle_error(tmp_path):
    with pytest.raises(bundle.BundleError, match="Could not list"):
        bundle.tracked_files(tmp_path)


@needs_repo
def test_real_bundle_covers_every_bind_mount_in_compose_yaml():
    manifest = bundle.repo_manifest(REPO)
    files, dirs = set(manifest["files"]), set(manifest["dirs"])
    assert {"compose.yaml", "env.example"} <= files
    for source in bundle.mount_sources((REPO / "compose.yaml").read_text()):
        pattern = re.sub(r"\$\{[^}]*\}", "*", source)
        covered = (
            any(source.startswith(d + "/") for d in bundle.GENERATED_DIRS)
            or source in dirs
            or any(Path(name).match(pattern) or name == source for name in files)
            or any(name.startswith(source + "/") for name in files)
        )
        assert covered, f"./{source} is mounted by compose.yaml but not in the bundle"
    # Each monitoring variant of a mounted Dapr configuration is there
    assert {"infra/dapr/configuration/web_api_monitoring_disabled.yaml"} <= files
    assert {"infra/dapr/configuration/web_api_monitoring_enabled.yaml"} <= files
    # Entrypoint scripts stay executable; generated secrets never get in
    assert manifest["files"]["infra/seaweedfs/entrypoint.sh"]["mode"] == 0o755
    assert not [name for name in files if re.search(r"\.(key|pem)$|server\.crt$|(^|/)\.env$", name)]
    # The Dapr PKI is made on the deployment host, not shipped (nor created as empty directories)
    assert not [name for name in [*files, *dirs] if name.startswith("infra/dapr/pki")]


# --- the image tag ---


@pytest.mark.parametrize(
    ("version", "tag"),
    [("2.2.3", "v2.2.3"), ("10.0.0", "v10.0.0"), ("2.2.3.dev4+g1234abc", None), ("0.0.0+x", None), ("2.2", None)],
)
def test_image_tag(version, tag):
    assert deploy.image_tag(version) == tag


@needs_repo
def test_compose_service_images_use_the_image_tag_variable():
    services = yaml.safe_load((REPO / "compose.yaml").read_text())["services"]
    ours = {name: svc["image"] for name, svc in services.items() if "specterops/nemesis/" in svc.get("image", "")}
    assert ours
    for name, image in ours.items():
        assert image.endswith(":${NEMESIS_IMAGE_TAG:?NEMESIS_IMAGE_TAG must be set}"), (name, image)


# --- nemesis init ---


def test_init_writes_bundle_env_and_marker(tmp_path):
    target = tmp_path / "deploy"
    result = deploy.init_deployment(
        target, make_bundle(BASE, ("auth",), {"infra/entrypoint.sh": 0o755}), "2.2.3", upgrade=False
    )
    assert result.config_created and result.written == sorted(BASE) and not result.removed and not result.backups
    for name, data in BASE.items():
        assert (target / name).read_bytes() == data
    assert (target / "infra" / "entrypoint.sh").stat().st_mode & 0o777 == 0o755
    assert (target / "infra" / "a.yaml").stat().st_mode & 0o777 == 0o644
    assert (target / "auth").is_dir()
    # The configuration is nemesis.toml, its images pinned to the release; .env (secrets) is created on start
    assert 'image_tag = "v2.2.3"' in (target / "nemesis.toml").read_text()
    assert (target / "nemesis.toml").stat().st_mode & 0o777 == 0o600
    assert not (target / ".env").exists()
    assert target.stat().st_mode & 0o777 == 0o700
    marker = json.loads((target / deploy.MARKER_NAME).read_text())
    assert marker["version"] == "2.2.3" and set(marker["files"]) == set(BASE)
    assert deploy.is_deployment_dir(target)


def test_init_refuses_an_existing_deployment_without_upgrade(tmp_path):
    deploy.init_deployment(tmp_path / "d", make_bundle(BASE), "2.2.3", upgrade=False)
    with pytest.raises(deploy.DeployError, match=r"already a Nemesis deployment.*--upgrade"):
        deploy.init_deployment(tmp_path / "d", make_bundle(BASE), "2.2.4", upgrade=False)


def test_init_refuses_a_checkout(tmp_path):
    (tmp_path / "compose.base.yaml").write_text("")
    with pytest.raises(deploy.DeployError, match="is a Nemesis checkout"):
        deploy.init_deployment(tmp_path, make_bundle(BASE), "2.2.3", upgrade=True)


def test_init_refuses_a_non_empty_directory(tmp_path):
    (tmp_path / "notes.txt").write_text("mine")
    with pytest.raises(deploy.DeployError, match="not empty"):
        deploy.init_deployment(tmp_path, make_bundle(BASE), "2.2.3", upgrade=False)
    assert not (tmp_path / "compose.yaml").exists()


def test_init_into_an_empty_existing_directory(tmp_path):
    deploy.init_deployment(tmp_path, make_bundle(BASE), "2.2.3", upgrade=False)
    assert (tmp_path / "compose.yaml").is_file()


def test_upgrade_keeps_local_state_and_changes(tmp_path):
    target = tmp_path / "d"
    old = {**BASE, "infra/gone.yaml": b"old\n", "infra/gone-edited.yaml": b"old\n"}
    deploy.init_deployment(target, make_bundle(old), "2.2.3", upgrade=False)
    # The operator's own state and edits
    (target / ".env").write_text("NEMESIS_PASSWORD=secret\n")
    (target / "infra" / "traefik" / "certs").mkdir(parents=True)
    (target / "infra" / "traefik" / "certs" / "server.key").write_text("key")
    (target / "infra" / "a.yaml").write_bytes(b"a: edited\n")
    (target / "infra" / "gone-edited.yaml").write_bytes(b"edited\n")

    new = {**BASE, "infra/a.yaml": b"a: 2\n", "infra/new.yaml": b"new\n"}
    result = deploy.init_deployment(target, make_bundle(new), "2.2.4", upgrade=True)

    assert (target / ".env").read_text() == "NEMESIS_PASSWORD=secret\n" and not result.config_created
    assert 'image_tag = "v2.2.4"' in (target / "nemesis.toml").read_text()  # the pin follows the release
    assert (target / "infra" / "traefik" / "certs" / "server.key").read_text() == "key"
    assert (target / "infra" / "a.yaml").read_bytes() == b"a: 2\n"
    assert (target / "infra" / "a.yaml.local").read_bytes() == b"a: edited\n"
    assert (target / "infra" / "new.yaml").read_bytes() == b"new\n"
    assert not (target / "infra" / "gone.yaml").exists()
    assert not (target / "infra" / "gone-edited.yaml").exists()
    assert (target / "infra" / "gone-edited.yaml.local").read_bytes() == b"edited\n"
    assert sorted(result.removed) == ["infra/gone-edited.yaml", "infra/gone.yaml"]
    assert sorted(result.backups) == ["infra/a.yaml.local", "infra/gone-edited.yaml.local"]
    assert deploy.read_marker(target)["version"] == "2.2.4"


def test_upgrade_keeps_an_image_tag_you_set(tmp_path):
    target = tmp_path / "d"
    deploy.init_deployment(target, make_bundle(BASE), "2.2.3", upgrade=False)
    config_file = target / "nemesis.toml"
    config_file.write_text(config_file.read_text().replace('image_tag = "v2.2.3"', 'image_tag = "sha-abc1234"'))
    deploy.init_deployment(target, make_bundle(BASE), "2.2.4", upgrade=True)
    assert 'image_tag = "sha-abc1234"' in config_file.read_text()


def test_pin_image_tag_needs_the_line():
    with pytest.raises(deploy.DeployError, match=r"no deploy\.image_tag line"):
        deploy.pin_image_tag("[deploy]\n", "v1.0.0")


def test_upgrade_does_not_back_up_an_unchanged_or_already_current_file(tmp_path):
    target = tmp_path / "d"
    deploy.init_deployment(target, make_bundle(BASE), "2.2.3", upgrade=False)
    new = {**BASE, "infra/a.yaml": b"a: 2\n"}
    (target / "infra" / "a.yaml").write_bytes(new["infra/a.yaml"])  # already what the new release ships
    result = deploy.init_deployment(target, make_bundle(new), "2.2.4", upgrade=True)
    assert result.backups == []


def test_unreadable_marker(tmp_path):
    (tmp_path / deploy.MARKER_NAME).write_text("{not json")
    with pytest.raises(deploy.DeployError, match="Could not read"):
        deploy.read_marker(tmp_path)


# --- where the bundle comes from ---


@needs_repo
def test_bundle_from_the_checkout_when_not_packaged(monkeypatch):
    monkeypatch.setattr(deploy, "_packaged_bundle", lambda: None)
    source = deploy.load_bundle()
    assert source.source.startswith("the checkout")
    assert source.read("compose.yaml") == (REPO / "compose.yaml").read_bytes()


def test_no_bundle_anywhere(monkeypatch):
    monkeypatch.setattr(deploy, "_packaged_bundle", lambda: None)
    monkeypatch.setattr(deploy, "_checkout_root", lambda: None)
    with pytest.raises(deploy.DeployError, match="no deployment files"):
        deploy.load_bundle()


def test_packaged_bundle_is_preferred(monkeypatch):
    packaged = make_bundle(BASE)
    monkeypatch.setattr(deploy, "_packaged_bundle", lambda: packaged)
    assert deploy.load_bundle() is packaged


# --- finding the deployment ---


@pytest.fixture
def outside(tmp_path, monkeypatch):
    """A working directory outside any checkout, the package not run from one, and XDG dirs under tmp_path."""
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setattr(config, "_installed_from_checkout", lambda: None)
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    for name in ("NEMESIS_PROJECT_DIR", "NEMESIS_CONFIG", "NEMESIS_IMAGE_TAG", "PHOENIX_ENABLED"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def test_default_deployment_is_found(outside):
    target = outside / "data" / "nemesis"
    deploy.init_deployment(target, make_bundle(BASE), "2.2.3", upgrade=False)
    assert resolve_project_dir(None, None, environ={"XDG_DATA_HOME": str(outside / "data")}) == target


def test_a_checkout_in_the_working_directory_beats_the_default_deployment(outside):
    deploy.init_deployment(outside / "data" / "nemesis", make_bundle(BASE), "2.2.3", upgrade=False)
    (outside / "work" / "compose.base.yaml").write_text("")
    assert resolve_project_dir(None, None, environ={"XDG_DATA_HOME": str(outside / "data")}) == outside / "work"


def test_deployment_found_from_inside_it(outside):
    target = outside / "elsewhere"
    deploy.init_deployment(target, make_bundle(BASE), "2.2.3", upgrade=False)
    assert resolve_project_dir(None, None, cwd=target / "infra") == target


def test_explicit_deployment_dir_accepted(outside):
    target = outside / "elsewhere"
    deploy.init_deployment(target, make_bundle(BASE), "2.2.3", upgrade=False)
    assert resolve_project_dir(target, None) == target


def test_nothing_found_suggests_init(outside):
    with pytest.raises(ConfigError, match="nemesis init"):
        resolve_project_dir(None, None, environ={"XDG_DATA_HOME": str(outside / "data")})


def test_bad_explicit_dir_suggests_init(outside):
    with pytest.raises(ConfigError, match=r"not a Nemesis checkout.*or deployment.*nemesis init --project-dir"):
        resolve_project_dir(outside / "work", None)


# --- start/stop in a deployment ---


def deployment_controller(target: Path, monkeypatch, cli_version: str = "2.2.3", **environ: str):
    recorded: list[tuple[list[str], dict[str, str]]] = []
    messages: list[str] = []

    def runner(argv, env, cwd, quiet):
        if not quiet:
            recorded.append((list(argv), dict(env)))
        return 1 if quiet else 0

    monkeypatch.setattr(compose, "cli_version", lambda: cli_version)
    env = {
        "HOME": str(target.parent),
        "XDG_STATE_HOME": str(target.parent / "state"),
        # The login has no default (the test bundle's env.example is a stub)
        "NEMESIS_USER": "nemesis",
        "NEMESIS_PASSWORD": "pw",
        "STORAGE_BACKEND": "seaweedfs",
        "S3_ENDPOINT": "http://seaweedfs:8333",
        **environ,
    }
    controller = Controller(target, environ=env, runner=runner, echo=messages.append)
    return controller, recorded, messages


def settings_deployment(target: Path, environment: str = "prod", environ: dict | None = None, **kwargs) -> Deployment:
    """The Deployment the commands build for TARGET (its nemesis.toml over the defaults; ENVIRON's variables win)."""
    from nemesis_cli.ctl.settings import load_effective_config

    cfg, _ = load_effective_config(None, target, environ=environ or {})
    return Deployment(environment, settings_env=config.settings_environment(cfg, environ or {}), **kwargs)


@pytest.fixture
def release_deployment(tmp_path):
    target = tmp_path / "d"
    deploy.init_deployment(target, make_bundle(BASE), "2.2.3", upgrade=False)
    return target


def compose_calls(recorded):
    return [(argv, env) for argv, env in recorded if argv[:2] == ["docker", "compose"]]


def test_start_in_a_deployment_pins_images_and_skips_checkout_steps(release_deployment, monkeypatch):
    controller, recorded, messages = deployment_controller(release_deployment, monkeypatch)
    assert controller.from_bundle
    controller.start(settings_deployment(release_deployment, enrichment_replicas=1))
    (argv, env), *_ = compose_calls(recorded)
    assert argv == [
        "docker", "compose", "--profile", "seaweedfs", "--profile", "mounted-containers", "-f", "compose.yaml", "up", "-d",
        "--remove-orphans",
    ]  # fmt: skip
    assert env["NEMESIS_IMAGE_TAG"] == "v2.2.3"
    assert not any("generate-version.sh" in argv[0] for argv, _ in recorded)
    assert "Images: :v2.2.3" in messages
    assert not any("Warning" in m for m in messages)


def test_stop_in_a_deployment_uses_the_same_images(release_deployment, monkeypatch):
    controller, recorded, _ = deployment_controller(release_deployment, monkeypatch)
    controller.stop(settings_deployment(release_deployment))
    (argv, env), *_ = compose_calls(recorded)
    assert argv[-2:] == ["down", "--remove-orphans"] and env["NEMESIS_IMAGE_TAG"] == "v2.2.3"


@pytest.mark.parametrize("action", ["start", "stop", "clean"])
def test_dev_is_refused_in_a_deployment(release_deployment, monkeypatch, action):
    controller, recorded, _ = deployment_controller(release_deployment, monkeypatch)
    with pytest.raises(CtlError, match="dev environment builds from source"):
        getattr(controller, action)(Deployment("dev"))
    assert recorded == []


def test_build_is_refused_in_a_deployment(release_deployment, monkeypatch):
    controller, recorded, _ = deployment_controller(release_deployment, monkeypatch)
    with pytest.raises(CtlError, match=r"--build .* needs a Nemesis checkout"):
        controller.start(Deployment("prod", build=True))
    assert recorded == []


def test_operator_pinned_tag_in_the_environment_wins(release_deployment, monkeypatch):
    controller, recorded, _ = deployment_controller(release_deployment, monkeypatch, NEMESIS_IMAGE_TAG="sha-abc1234")
    controller.stop(settings_deployment(release_deployment, environ={"NEMESIS_IMAGE_TAG": "sha-abc1234"}))
    (_, env), *_ = compose_calls(recorded)
    assert env["NEMESIS_IMAGE_TAG"] == "sha-abc1234"


def test_operator_pinned_tag_in_nemesis_toml(release_deployment, monkeypatch):
    config_file = release_deployment / "nemesis.toml"
    config_file.write_text(config_file.read_text().replace('image_tag = "v2.2.3"', 'image_tag = "sha-abc1234"'))
    controller, recorded, messages = deployment_controller(release_deployment, monkeypatch)
    controller.start(settings_deployment(release_deployment, enrichment_replicas=1))
    (_, env), *_ = compose_calls(recorded)
    assert env["NEMESIS_IMAGE_TAG"] == "sha-abc1234" and "Images: :sha-abc1234" in messages


def test_development_build_deployment_uses_latest(tmp_path, monkeypatch):
    target = tmp_path / "d"
    deploy.init_deployment(target, make_bundle(BASE), "2.2.3.dev4+g1234abc", upgrade=False)
    controller, recorded, messages = deployment_controller(target, monkeypatch, cli_version="2.2.3.dev4+g1234abc")
    controller.start(settings_deployment(target, enrichment_replicas=1))
    (_, env), *_ = compose_calls(recorded)
    assert env["NEMESIS_IMAGE_TAG"] == "latest"
    assert "Images: :latest" in messages


def test_start_warns_when_the_files_are_from_another_version(release_deployment, monkeypatch):
    controller, recorded, messages = deployment_controller(release_deployment, monkeypatch, cli_version="2.3.0")
    controller.start(settings_deployment(release_deployment, enrichment_replicas=1))
    assert any("files are from version 2.2.3 but this CLI is 2.3.0" in m and "--upgrade" in m for m in messages)
    # The images still match the files, not the CLI
    assert compose_calls(recorded)[0][1]["NEMESIS_IMAGE_TAG"] == "v2.2.3"


def test_start_creates_the_secrets_env_file(release_deployment, monkeypatch):
    (release_deployment / "env.example").write_text('NEMESIS_PASSWORD="<32_CHAR_RANDOM_STRING>"\nLOG_LEVEL="INFO"\n')
    controller, _, _ = deployment_controller(release_deployment, monkeypatch)
    controller.start(settings_deployment(release_deployment, enrichment_replicas=1))
    env = (release_deployment / ".env").read_text()
    assert "LOG_LEVEL" not in env and re.search(r'^NEMESIS_PASSWORD="[A-Za-z0-9]{32}"$', env, re.M)


def test_checkout_is_unchanged(tmp_path, monkeypatch):
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    (checkout / "compose.base.yaml").write_text("")
    controller, recorded, _ = deployment_controller(checkout, monkeypatch)
    assert not controller.from_bundle
    controller.stop(Deployment("dev"))
    (_, env), *_ = compose_calls(recorded)
    assert "NEMESIS_IMAGE_TAG" not in env


# --- the init command ---


def invoke(*args: str):
    return CliRunner().invoke(cli, list(args))


@pytest.fixture
def packaged(monkeypatch):
    monkeypatch.setattr(deploy, "_packaged_bundle", lambda: make_bundle(BASE, ("auth",)))
    monkeypatch.setattr("nemesis_cli.ctl.commands.cli_version", lambda: "2.2.3")


def test_init_command_default_location_then_start(outside, packaged):
    result = invoke("init")
    target = outside / "data" / "nemesis"
    assert result.exit_code == 0, result.output
    assert f"Created the Nemesis 2.2.3 deployment in {target}" in result.output
    assert "Images: ghcr.io/specterops/nemesis/*:v2.2.3" in result.output
    assert f"Review {target / 'nemesis.toml'}" in result.output
    assert "nemesis start prod\n" in result.output
    # start/stop now find it from anywhere
    started = invoke("start", "prod", "--dry-run", "--enrichment-replicas", "1")
    assert started.exit_code == 0, started.output
    assert f"Project: {target}" in started.output


def test_init_command_twice_needs_upgrade(outside, packaged):
    assert invoke("init").exit_code == 0
    again = invoke("init")
    assert again.exit_code == 1 and "--upgrade" in again.output
    upgraded = invoke("init", "--upgrade")
    assert upgraded.exit_code == 0 and "Updated the Nemesis 2.2.3 deployment" in upgraded.output
    assert "Review" not in upgraded.output


def test_init_command_custom_dir(outside, packaged):
    target = outside / "custom"
    result = invoke("init", "--project-dir", str(target))
    assert result.exit_code == 0, result.output
    assert f"nemesis start prod --project-dir {target}" in result.output
    assert deploy.is_deployment_dir(target)


def test_init_command_development_build(outside, packaged, monkeypatch):
    monkeypatch.setattr("nemesis_cli.ctl.commands.cli_version", lambda: "2.2.3.dev4+g1234abc")
    result = invoke("init")
    assert "Images: :latest (a development build" in result.output


def test_init_command_reports_errors_cleanly(outside, packaged):
    (outside / "work" / "compose.base.yaml").write_text("")
    result = invoke("init", "--project-dir", str(outside / "work"))
    assert result.exit_code == 1 and "is a Nemesis checkout" in result.output


def test_dev_start_in_a_deployment_reports_cleanly(outside, packaged):
    invoke("init")
    result = invoke("start", "dev", "--dry-run")
    assert result.exit_code == 1, result.output
    assert "The dev environment builds from source; run it from a Nemesis checkout." in result.output
    assert "Traceback" not in result.output


# --- the build hook ---


def load_hook(monkeypatch):
    """hatch_build.py with a stand-in for hatchling's BuildHookInterface (not installed in the test environment)."""

    class BuildHookInterface:
        def __init__(self, root: str, target_name: str):
            self.root, self.target_name = root, target_name

    interface = types.ModuleType("hatchling.builders.hooks.plugin.interface")
    interface.BuildHookInterface = BuildHookInterface  # type: ignore[attr-defined]
    for name in ("hatchling", "hatchling.builders", "hatchling.builders.hooks", "hatchling.builders.hooks.plugin"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setitem(sys.modules, interface.__name__, interface)
    spec = importlib.util.spec_from_file_location("hatch_build_under_test", CLI_DIR / "hatch_build.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.DeployBundleHook


@needs_repo
@pytest.mark.parametrize("target_name", ["wheel", "sdist"])
def test_build_hook_bundles_the_checkout(monkeypatch, target_name):
    hook = load_hook(monkeypatch)(str(CLI_DIR), target_name)
    build_data: dict = {"force_include": {}}
    hook.initialize("standard", build_data)
    try:
        included = build_data["force_include"]
        expected = bundle.repo_manifest(REPO)
        assert included[str(REPO / "compose.yaml")] == "nemesis_cli/deploy/compose.yaml"
        assert len(included) == len(expected["files"]) + 1
        manifest_source = next(src for src, dest in included.items() if dest == "nemesis_cli/deploy/MANIFEST.json")
        assert json.loads(Path(manifest_source).read_text()) == expected
    finally:
        hook.finalize("standard", build_data, "")
    assert not Path(manifest_source).exists()


def test_build_hook_skips_editable_and_builds_without_the_repo(monkeypatch, tmp_path):
    hook_class = load_hook(monkeypatch)
    build_data: dict = {"force_include": {}}
    hook_class(str(CLI_DIR), "wheel").initialize("editable", build_data)
    copy = tmp_path / "a" / "b" / "cli"  # projects/cli copied alone, as in the CLI's Docker build
    (copy / "nemesis_cli" / "ctl").mkdir(parents=True)
    (copy / "nemesis_cli" / "ctl" / "bundle.py").write_text((CLI_DIR / "nemesis_cli" / "ctl" / "bundle.py").read_text())
    hook_class(str(copy), "wheel").initialize("standard", build_data)
    assert build_data["force_include"] == {}
