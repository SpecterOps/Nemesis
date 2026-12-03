"""click commands for deploying Nemesis; registered on the top-level CLI group in nemesis_cli/main.py."""

import os
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import click
from nemesis_cli.ctl.compose import (
    DEFAULT_WAIT_TIMEOUT,
    Controller,
    CtlError,
    Deployment,
    ordered_profiles,
    resolve_phoenix_enabled,
)
from nemesis_cli.ctl.config import (
    CONFIG_ENVVAR,
    EGRESS_ROLES,
    ENVIRONMENTS,
    EXAMPLE_CONFIG,
    PROFILES,
    PROJECT_CONFIG_NAME,
    PROJECT_DIR_ENVVAR,
    STORAGE_VARIABLES,
    ConfigError,
    egress_environment,
    user_config_path,
)
from nemesis_cli.ctl.deploy import (
    IMAGE_TAG_ENVVAR,
    DeployError,
    default_deployment_dir,
    image_tag,
    init_deployment,
    load_bundle,
)
from nemesis_cli.ctl.settings import FLAG, DeploySettings, load_effective_config
from nemesis_cli.ctl.sizing import AUTO, REPLICAS_ENVVAR, SizingError, parse_replicas
from nemesis_cli.version import cli_version

_PROFILE_HELP = {
    "monitoring": "the monitoring profile (Grafana, Prometheus)",
    "jupyter": "the Jupyter profile",
    "llm": "the LLM services profile",
}

_EPILOG = (
    f"Settings come from flags, then NEMESIS_* environment variables, then {PROJECT_CONFIG_NAME} files (--config, the "
    "project's, the user's, the system's), then defaults; `config show` lists each value and where it came from."
)


@dataclass
class Resolved:
    cfg: DeploySettings
    project_dir: Path
    environment: str
    profiles: frozenset[str]


def _location_options(f: Callable) -> Callable:
    f = click.option(
        "--project-dir",
        type=click.Path(file_okay=False, path_type=Path),
        envvar=PROJECT_DIR_ENVVAR,
        show_envvar=True,
        help="Nemesis checkout or `nemesis init` deployment to manage (default: the current directory or a parent, "
        "else the default deployment).",
    )(f)
    f = click.option(
        "--config",
        "config_path",
        type=click.Path(exists=True, dir_okay=False, path_type=Path),
        envvar=CONFIG_ENVVAR,
        show_envvar=True,
        help=f"A {PROJECT_CONFIG_NAME} layered over the system, user and project ones (its values win over theirs).",
    )(f)
    return f


def _profile_options(f: Callable) -> Callable:
    for profile in reversed(PROFILES):
        f = click.option(
            f"--{profile}/--no-{profile}", default=None, help=f"Enable or disable {_PROFILE_HELP[profile]}."
        )(f)
    return f


def _deploy_options(f: Callable) -> Callable:
    """ENVIRONMENT argument, profile switches, --dry-run, and the location options."""
    f = click.option("--dry-run", is_flag=True, help="Print the docker commands without running them.")(f)
    f = _profile_options(f)
    f = _location_options(f)
    f = click.argument("environment", type=click.Choice(ENVIRONMENTS), required=False)(f)
    return f


def _resolve(
    config_path: Path | None,
    project_dir: Path | None,
    environment: str | None,
    profile_flags: dict[str, bool | None],
    flags: dict[str, object] | None = None,
) -> Resolved:
    """Merge every settings layer; the command-line flags (`flags`, and ENVIRONMENT) are the top one, and the profile
    switches turn the merged profiles on or off."""
    try:
        cfg, project = load_effective_config(
            config_path, project_dir, flags={"environment": environment, **(flags or {})}
        )
    except ConfigError as e:
        raise click.ClickException(str(e)) from e
    if cfg.environment is None:
        raise click.UsageError(
            f"Missing ENVIRONMENT ({' or '.join(ENVIRONMENTS)}); pass it, set $NEMESIS_ENVIRONMENT or set "
            f"deploy.environment in {PROJECT_CONFIG_NAME}."
        )
    profiles = set(cfg.profiles)
    for name, enabled in profile_flags.items():
        if enabled is True:
            profiles.add(name)
        elif enabled is False:
            profiles.discard(name)
    if profiles != set(cfg.profiles):
        cfg.sources["profiles"] = FLAG
    return Resolved(cfg, project, cfg.environment, frozenset(profiles))


def _describe(r: Resolved) -> None:
    source = r.cfg.source or "none"  # the config files read
    profiles = ", ".join(ordered_profiles(r.profiles)) or "none"
    click.echo(f"Project: {r.project_dir}  Config: {source}  Profiles: {profiles}", err=True)


def _run(r: Resolved, dry_run: bool, action: Callable[[Controller], object]) -> object:
    try:
        return action(Controller(r.project_dir, dry_run=dry_run))
    except CtlError as e:
        raise click.ClickException(str(e)) from e


def _deployment(r: Resolved, build: bool, wait: bool = False, replicas: int | None = None) -> Deployment:
    try:
        phoenix = resolve_phoenix_enabled(os.environ, r.cfg.phoenix_enabled) if "llm" in r.profiles else True
    except CtlError as e:
        raise click.ClickException(str(e)) from e
    timeout = r.cfg.wait_timeout or DEFAULT_WAIT_TIMEOUT
    return Deployment(
        r.environment,
        r.profiles,
        build,
        phoenix,
        wait=wait,
        wait_timeout=timeout,
        enrichment_replicas=replicas,
        egress_env=egress_environment(r.cfg, os.environ),
    )


def _replicas_flag(flag: str | None) -> str | None:
    """--enrichment-replicas, checked before it joins the settings (a bad value is a usage error)."""
    if flag is not None:
        try:
            parse_replicas(flag)
        except SizingError as e:
            raise click.BadParameter(str(e), param_hint="--enrichment-replicas") from e
    return flag


def _replicas(r: Resolved) -> int | None:
    """The merged enrichment_replicas (flag, $NEMESIS_ENRICHMENT_REPLICAS, nemesis.toml), else auto (None)."""
    value = r.cfg.enrichment_replicas
    try:
        return parse_replicas(AUTO if value is None else value)
    except SizingError as e:
        raise click.BadParameter(str(e), param_hint="--enrichment-replicas") from e


def _start_options(f: Callable) -> Callable:
    """--build, --wait, --wait-timeout and --enrichment-replicas (start, and config show)."""
    f = click.option(
        "--enrichment-replicas",
        default=None,
        metavar="auto|N",
        help=f"prod: file-enrichment replicas, each with its own Dapr sidecar (default: auto, sized to the CPUs; "
        f"${REPLICAS_ENVVAR} sets it, $NEMESIS_CPUS overrides the detected count).",
    )(f)
    f = click.option(
        "--wait-timeout",
        type=click.IntRange(min=1),
        default=None,
        metavar="SECONDS",
        help=f"How long --wait waits (default: {DEFAULT_WAIT_TIMEOUT}; $NEMESIS_WAIT_TIMEOUT).",
    )(f)
    f = click.option(
        "--wait/--no-wait",
        default=None,
        help="After starting, wait until every service is healthy; fail if one exits with an error or times out "
        "($NEMESIS_WAIT).",
    )(f)
    f = click.option(
        "--build/--no-build",
        default=None,
        help="Build images before starting (prod; dev always builds; $NEMESIS_BUILD).",
    )(f)
    return f


def _start_flags(build, wait, wait_timeout, enrichment_replicas) -> dict[str, object]:
    return {
        "build": build,
        "wait": wait,
        "wait_timeout": wait_timeout,
        "enrichment_replicas": _replicas_flag(enrichment_replicas),
    }


@click.command(epilog=_EPILOG)
@_deploy_options
@_start_options
def start(
    environment,
    monitoring,
    jupyter,
    llm,
    dry_run,
    config_path,
    project_dir,
    build,
    wait,
    wait_timeout,
    enrichment_replicas,
):
    """Build (optional) and start the Nemesis services in the background."""
    r = _resolve(
        config_path,
        project_dir,
        environment,
        {"monitoring": monitoring, "jupyter": jupyter, "llm": llm},
        _start_flags(build, wait, wait_timeout, enrichment_replicas),
    )
    _describe(r)
    replicas = _replicas(r)
    _run(r, dry_run, lambda c: c.start(_deployment(r, bool(r.cfg.build), bool(r.cfg.wait), replicas=replicas)))


def _reject_build(ctx: click.Context, _param: click.Parameter, value: bool) -> bool:
    if value:
        raise click.UsageError(f"The --build flag cannot be used with the '{ctx.info_name}' command.")
    return value


_hidden_build = click.option("--build", is_flag=True, hidden=True, expose_value=False, callback=_reject_build)


@click.command(epilog=_EPILOG)
@_deploy_options
@_hidden_build
def stop(environment, monitoring, jupyter, llm, dry_run, config_path, project_dir):
    """Stop and remove the services (containers and networks). Use the same profiles as `start`."""
    r = _resolve(config_path, project_dir, environment, {"monitoring": monitoring, "jupyter": jupyter, "llm": llm})
    _describe(r)
    _run(r, dry_run, lambda c: c.stop(_deployment(r, False)))


@click.command(epilog=_EPILOG)
@_deploy_options
@_hidden_build
def clean(environment, monitoring, jupyter, llm, dry_run, config_path, project_dir):
    """Stop and remove the services AND delete their data volumes."""
    r = _resolve(config_path, project_dir, environment, {"monitoring": monitoring, "jupyter": jupyter, "llm": llm})
    _describe(r)
    _run(r, dry_run, lambda c: c.clean(_deployment(r, False)))


@click.command(epilog=_EPILOG)
@_deploy_options
def status(environment, monitoring, jupyter, llm, dry_run, config_path, project_dir):
    """Show the state of the services (docker compose ps)."""
    r = _resolve(config_path, project_dir, environment, {"monitoring": monitoring, "jupyter": jupyter, "llm": llm})
    rc = _run(r, dry_run, lambda c: c.compose(_deployment(r, False), ["ps"]))
    raise SystemExit(rc)


@click.command(epilog=_EPILOG)
@click.argument("services", nargs=-1)
@click.option("-e", "--environment", type=click.Choice(ENVIRONMENTS), help="Environment (default: from config).")
@click.option("-f", "--follow", is_flag=True, help="Follow the log output.")
@click.option("-n", "--tail", default=None, help="Number of lines to show from the end of the logs.")
@click.option("--dry-run", is_flag=True, help="Print the docker command without running it.")
@_location_options
def logs(services, environment, follow, tail, dry_run, config_path, project_dir):
    """Show service logs (docker compose logs), e.g. `logs -f web-api`."""
    r = _resolve(config_path, project_dir, environment, {})
    args = ["logs", *(["-f"] if follow else []), *(["--tail", tail] if tail else []), *services]
    rc = _run(r, dry_run, lambda c: c.compose(_deployment(r, False), args))
    raise SystemExit(rc)


@click.group("config")
def config_group():
    """Show or create the nemesis.toml used by start/stop/clean."""


@config_group.command("show")
@click.argument("environment", type=click.Choice(ENVIRONMENTS), required=False)
@_profile_options
@_location_options
@_start_options
def config_show(
    environment, monitoring, jupyter, llm, config_path, project_dir, build, wait, wait_timeout, enrichment_replicas
):
    """Show the settings `start` would use with these flags, and where each one came from (a flag, an environment
    variable, a file, or the default)."""
    try:
        cfg, project = load_effective_config(
            config_path,
            project_dir,
            flags={"environment": environment, **_start_flags(build, wait, wait_timeout, enrichment_replicas)},
        )
    except ConfigError as e:
        raise click.ClickException(str(e)) from e
    profiles = list(cfg.profiles)
    for name, enabled in {"monitoring": monitoring, "jupyter": jupyter, "llm": llm}.items():
        if enabled is True and name not in profiles:
            profiles.append(name)
        elif enabled is False and name in profiles:
            profiles.remove(name)
    if profiles != cfg.profiles:
        cfg.profiles = profiles
        cfg.sources["profiles"] = FLAG

    def line(name: str, value: object, key: str | None = None, width: int = 15) -> None:
        source = cfg.source_of(key) if key else None
        click.echo(f"{name:<{width}} = {value}" + (f"  (from: {source})" if source and source != "default" else ""))

    line("project_dir", project)
    line("config files", cfg.source or "(none found)")
    line("environment", cfg.environment or "(not set: pass dev or prod)", "environment")
    line("profiles", ", ".join(cfg.profiles) or "(none)", "profiles")
    line("build", bool(cfg.build), "build")
    line("wait", bool(cfg.wait), "wait")
    line("wait_timeout", f"{cfg.wait_timeout or DEFAULT_WAIT_TIMEOUT}s", "wait_timeout")
    line(
        "phoenix_enabled", "(default: true)" if cfg.phoenix_enabled is None else cfg.phoenix_enabled, "phoenix_enabled"
    )
    replicas = AUTO if cfg.enrichment_replicas is None else cfg.enrichment_replicas
    line("enrichment_replicas", f"{replicas} (prod)", "enrichment_replicas")
    for role in EGRESS_ROLES:
        if role in cfg.egress_allow:
            line(f"egress.{role}", ", ".join(cfg.egress_allow[role]) or "(nothing)", f"egress_allow.{role}", 16)
        else:
            line(f"egress.{role}", f"(not set: Compose's default, or .env EGRESS_PROXY_{role.upper()}_ALLOW)", width=16)
    if cfg.egress_ports is not None:
        line("egress.ports", ", ".join(str(p) for p in cfg.egress_ports), "egress_ports", 16)
    if cfg.symbol_stores is None:
        line("symbols.stores", "(not set: the decompiler service's default, or .env SYMBOL_STORES)")
    else:
        for store in cfg.symbol_stores:
            state = "enabled" if store.get("enabled", False) else "disabled"
            line("symbols.stores", f"{store['name']}: {store['url']} ({state})", "symbol_stores")
    for key, name in STORAGE_VARIABLES.items():
        if key in cfg.storage:
            line(f"storage.{key}", cfg.storage[key], f"storage.{key}")
        else:
            line(f"storage.{key}", f"(not set: .env {name})")


@config_group.command("init")
@click.option("--user", "user_level", is_flag=True, help=f"Write {user_config_path()} instead of the project's file.")
@click.option("--force", is_flag=True, help="Overwrite an existing file.")
@click.option("--project-dir", type=click.Path(file_okay=False, path_type=Path), envvar=PROJECT_DIR_ENVVAR)
def config_init(user_level, force, project_dir):
    """Write an example nemesis.toml to edit."""
    if user_level:
        target = user_config_path()
    else:
        try:
            _cfg, project = load_effective_config(None, project_dir)
        except ConfigError as e:
            raise click.ClickException(str(e)) from e
        target = project / PROJECT_CONFIG_NAME
    if target.exists() and not force:
        raise click.ClickException(f"{target} already exists (use --force to overwrite).")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(EXAMPLE_CONFIG)
    click.echo(f"Wrote {target}")


@click.command("init")
@click.option(
    "--project-dir",
    type=click.Path(file_okay=False, path_type=Path),
    envvar=PROJECT_DIR_ENVVAR,
    show_envvar=True,
    help="Directory for the deployment (default: $XDG_DATA_HOME/nemesis, i.e. ~/.local/share/nemesis).",
)
@click.option("--upgrade", is_flag=True, help="Update an existing deployment's files to this CLI's version.")
def init(project_dir, upgrade):
    """Set up a deployment directory, so start/stop/clean/status/logs work without a Nemesis checkout.

    It holds compose.yaml, env.example and the config files the services mount, from this CLI's release; .env and
    the TLS certificate are created there too. Such a deployment runs prod from the prebuilt images, pinned to the
    same release; dev and --build need a checkout. (`nemesis config init` is different: it writes a nemesis.toml.)
    """
    target = (project_dir or default_deployment_dir()).expanduser().resolve()
    version = cli_version()
    try:
        result = init_deployment(target, load_bundle(), version, upgrade=upgrade)
    except DeployError as e:
        raise click.ClickException(str(e)) from e
    click.echo(f"{'Updated' if upgrade else 'Created'} the Nemesis {version} deployment in {target}")
    click.echo(
        f"  {len(result.written)} files written" + (f", {len(result.removed)} removed" if result.removed else "")
    )
    for backup in result.backups:
        click.echo(f"  Kept your changed copy as {target / backup}")
    tag = image_tag(version)
    click.echo(
        f"  Images: ghcr.io/specterops/nemesis/*:{tag}"
        if tag
        else f"  Images: :latest (development build; set {IMAGE_TAG_ENVVAR} in .env to pin them)"
    )
    if result.env_created:
        click.echo(f"\nReview {target / '.env'} (copied from env.example), then start Nemesis:")
    else:
        click.echo("\nStart Nemesis with:")
    location = "" if project_dir is None else f" --project-dir {target}"
    click.echo(f"  nemesis start prod{location}")


DEPLOY_COMMANDS: list[click.Command] = [init, start, stop, clean, status, logs, config_group]
