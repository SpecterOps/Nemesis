"""The drift test between a service's settings class and what compose.yaml and the Helm chart pass its container.

    assert_settings_contract(Settings, compose_service="web-api", helm_container="web-api")

checks that:
- every variable compose or Helm sets is a setting of the service, or in CONTAINER_ONLY (with its reason);
- compose and Helm set the same settings (except the ones in `one_sided`, with a reason);
- each setting's default in compose (`${X:-default}`, a literal, or env.example's value for a required `${X:?}`) and
  in the rendered chart equals the code's default,
  compared after validation (so "true"/True, "5"/5 and a missing trailing slash agree). Values a deployment chooses
  (Dapr ports, URLs built from credentials, ...) are compared only when they are plain defaults: put the others in
  `per_deployment`;
- every setting is settable in compose and Helm, or in `code_only` (with a reason: e.g. a tuning knob passed through
  Helm's extraEnv or a compose override).

The shared sections of common.settings (logging, tracing, LLM, Dapr, DB pool, storage, workflow runtime) are exempt from
the last two rules: their defaults suit every deployment. Their values are still compared.

Test-only: PyYAML is imported when used, and the Helm side is skipped (pytest.skip) when `helm` isn't installed.
"""

import os
import re
import shutil
import subprocess
from collections.abc import Mapping
from functools import cache
from pathlib import Path
from typing import Any

from common.settings import CONTAINER_ONLY, env_name
from pydantic_settings import BaseSettings

# Helm values rendering every optional component (the same flags as k8s/helm/tests/*_render.sh): the LLM services,
# monitoring and the mounted folder (folder-watcher)
HELM_RENDER_ARGS = (
    "--set", "llm.enabled=true", "--set", "monitoring.enabled=true", "--set", "mountedContainers.enabled=true",
)  # fmt: skip
FROM_SECRET = object()  # a Helm variable set with valueFrom (a secret or field reference)
_DEFAULT = re.compile(r"^\$\{(\w+):?-([^${}]*)\}$")  # ${NAME:-default} / ${NAME-default}, the whole value
# Values each deployment chooses for itself (compose: a port per service; Helm: one per pod; monitoring and the LLM
# services on or off)
_DEPLOYMENT = {"DAPR_HTTP_PORT", "DAPR_GRPC_PORT", "APP_ID", "NEMESIS_MONITORING", "NEMESIS_LLM", "LOG_LEVEL"}


def repo_root(start: Path | None = None) -> Path | None:
    """The Nemesis checkout (the directory with compose.yaml and k8s/helm/nemesis), or None."""
    env = os.environ.get("NEMESIS_REPO_ROOT")
    candidates = [Path(env)] if env else []
    candidates += list((start or Path(__file__).resolve()).parents)
    return next((p for p in candidates if (p / "compose.yaml").is_file() and (p / "k8s/helm/nemesis").is_dir()), None)


def _yaml():
    import yaml  # test-only dependency

    class Loader(yaml.SafeLoader):
        """Reads Compose's !reset / !override tags as plain values."""

    def construct(loader, _suffix, node):
        if isinstance(node, yaml.ScalarNode):
            return loader.construct_scalar(node)
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        return loader.construct_mapping(node)

    Loader.add_multi_constructor("!", construct)
    return yaml, Loader


@cache
def compose_environment(root: Path, service: str) -> dict[str, str]:
    """The environment compose.yaml (not the dev override) gives a service, values as written."""
    yaml, loader = _yaml()
    services = yaml.load((root / "compose.yaml").read_text(), Loader=loader)["services"]  # noqa: S506 (SafeLoader)
    env = services[service].get("environment") or {}
    if isinstance(env, list):
        env = dict(item.split("=", 1) for item in env)
    return {k: "" if v is None else str(v) for k, v in env.items()}


@cache
def _helm_render(root: Path) -> tuple[dict, ...]:
    yaml, _ = _yaml()
    out = subprocess.run(  # noqa: S603 (fixed arguments)
        ["helm", "template", "nemesis", str(root / "k8s/helm/nemesis"), *HELM_RENDER_ARGS],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return tuple(doc for doc in yaml.safe_load_all(out) if doc)


def helm_environment(root: Path, container: str) -> dict[str, Any]:
    """The environment the rendered chart gives a container (FROM_SECRET for valueFrom variables)."""
    for doc in _helm_render(root):
        if doc.get("kind") not in ("Deployment", "StatefulSet", "DaemonSet"):
            continue
        for c in doc["spec"]["template"]["spec"]["containers"]:
            if c["name"] == container:
                return {e["name"]: e["value"] if "value" in e else FROM_SECRET for e in c.get("env") or []}
    raise KeyError(f"no container {container!r} in the rendered Helm chart")


_REQUIRED_VALUE = re.compile(r"^\$\{(\w+):?\?[^${}]*\}$")  # ${NAME:?message} / ${NAME?message}, the whole value


def env_example_values(root: Path) -> dict[str, str]:
    """env.example's settings (NAME=value, quotes removed): the values compose's required (${NAME:?}) settings get."""
    values = {}
    for line in (root / "env.example").read_text().splitlines():
        if m := re.match(r"^([A-Z0-9_]+)=(.*)$", line):
            value = m.group(2).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            values[m.group(1)] = value
    return values


def with_env_example(compose_env: Mapping[str, str], example: Mapping[str, str]) -> dict[str, str]:
    """COMPOSE_ENV with each required `${NAME:?...}` replaced by env.example's value for NAME (compose has no default
    for it: env.example's value is the one a deployment starts with)."""
    resolved = {}
    for key, raw in compose_env.items():
        m = _REQUIRED_VALUE.match(raw)
        value = example.get(m.group(1)) if m else None
        # A secret's <N_CHAR_RANDOM_STRING> placeholder isn't a default: it's compared like any other secret (not at all)
        resolved[key] = raw if value is None or "_CHAR_RANDOM_STRING>" in value else value.replace("$", "$$")
    return resolved


def compose_default(raw: str) -> str | None:
    """The value a compose variable has when .env doesn't set it: the default of `${X:-d}`, a literal as is; None
    when it is built from other variables (credentials, URLs) or required (`${X:?}`)."""
    if m := _DEFAULT.match(raw):
        return m.group(2)
    return None if "${" in raw else raw.replace("$$", "$")


def shared_fields(settings_cls: type[BaseSettings]) -> set[str]:
    """Fields from the shared sections of common.settings: their code defaults suit every deployment, so compose and
    Helm may leave them out (one side setting one is fine too, as long as its value is the default)."""
    return {
        field
        for klass in settings_cls.__mro__
        if klass.__module__ == "common.settings"
        for field in getattr(klass, "__annotations__", {})
        if field in settings_cls.model_fields
    }


def _field_by_env(settings_cls: type[BaseSettings]) -> dict[str, str]:
    return {env_name(settings_cls, field): field for field in settings_cls.model_fields}


def _validated(settings_cls: type[BaseSettings], field: str, value: Any) -> Any:
    return getattr(settings_cls.model_validate({field: value}), field)


def settings_contract_problems(
    settings_cls: type[BaseSettings],
    compose_env: Mapping[str, str],
    helm_env: Mapping[str, Any] | None,
    *,
    one_sided: Mapping[str, str] | None = None,
    per_deployment: Mapping[str, str] | None = None,
    code_only: Mapping[str, str] | None = None,
) -> list[str]:
    """Every way the settings, compose and Helm disagree (see the module docstring); [] when they agree. helm_env None
    checks compose alone."""
    fields = _field_by_env(settings_cls)
    shared = {env_name(settings_cls, f) for f in shared_fields(settings_cls)}
    one_sided, per_deployment, code_only = one_sided or {}, per_deployment or {}, code_only or {}
    sides = {"compose": dict(compose_env)}
    if helm_env is not None:
        sides["helm"] = dict(helm_env)
    problems = []

    for side, env in sides.items():
        for name in sorted(env):
            if name not in fields and name not in CONTAINER_ONLY:
                problems.append(f"{name}: {side} sets it, but it is not a setting (nor in CONTAINER_ONLY)")

    if helm_env is not None:
        for name in sorted(set(compose_env) ^ set(helm_env)):
            if name in fields and name not in one_sided and name not in _DEPLOYMENT and name not in shared:
                where = "compose" if name in compose_env else "helm"
                problems.append(f"{name}: only {where} sets it (add it to the other, or to one_sided with a reason)")

    for name, field in sorted(fields.items()):
        info = settings_cls.model_fields[field]
        set_by = [side for side, env in sides.items() if name in env]
        if not set_by:
            if name not in code_only and name not in shared:
                problems.append(f"{name}: neither compose nor Helm sets it (or add it to code_only with a reason)")
            continue
        if name in per_deployment or name in _DEPLOYMENT or info.is_required():
            continue
        default = _validated(settings_cls, field, info.get_default(call_default_factory=True))
        for side in set_by:
            raw = sides[side][name]
            value = compose_default(raw) if side == "compose" else (None if raw is FROM_SECRET else raw)
            if value is None:
                continue
            try:
                ok = _validated(settings_cls, field, value) == default
            except ValueError as e:
                problems.append(f"{name}: {side}'s {value!r} is not a valid value ({e.__class__.__name__})")
                continue
            if not ok:
                problems.append(f"{name}: {side}'s default {value!r} differs from the code's {default!r}")
    return problems


def assert_settings_contract(
    settings_cls: type[BaseSettings],
    compose_service: str,
    helm_container: str | None = None,
    **exemptions: Mapping[str, str],
) -> None:
    """pytest helper: fails listing every disagreement; skips when the checkout (or helm) isn't there."""
    import pytest

    root = repo_root()
    if root is None:
        pytest.skip("not in a Nemesis checkout (compose.yaml and k8s/helm/nemesis)")
    helm_env = None
    if helm_container is not None:
        if shutil.which("helm") is None:
            pytest.skip("helm is not installed")
        helm_env = helm_environment(root, helm_container)
    problems = settings_contract_problems(
        settings_cls,
        with_env_example(compose_environment(root, compose_service), env_example_values(root)),
        helm_env,
        **exemptions,
    )
    assert not problems, f"{compose_service}: settings, compose and Helm disagree:\n  " + "\n  ".join(problems)
