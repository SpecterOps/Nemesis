# main.py
import asyncio
import os
import sys

import click
from nemesis_cli.cobaltstrike_connector.cobaltstrike_connector import run_cobaltstrike_connector
from nemesis_cli.config import Config, default_state_dir, load_config
from nemesis_cli.connector_config import (
    config_file_name,
    example_config,
    find_connector_config,
    missing_config_message,
)
from nemesis_cli.ctl import DEPLOY_COMMANDS
from nemesis_cli.env_hints import env_hints, known_names
from nemesis_cli.log import setup_logging
from nemesis_cli.monitor import monitor_main
from nemesis_cli.mythic_connector.mythic_connector import start
from nemesis_cli.stage1_connector.stage1_connector import run_outflank_connector
from nemesis_cli.submit import submit_main
from nemesis_cli.tls_trust import CA_FILE_ENVVAR

# The name this package is published under (pyproject.toml [project] name); --version reads its metadata
DISTRIBUTION_NAME = "specterops-nemesis"

IGNORE_CERT_ERRORS_ENVVAR = "NEMESIS_IGNORE_CERT_ERRORS"

ignore_cert_errors_option = click.option(
    "-k",
    "--ignore-cert-errors",
    is_flag=True,
    default=False,
    envvar=IGNORE_CERT_ERRORS_ENVVAR,
    show_envvar=True,
    help="Skip HTTPS certificate verification (e.g., for self-signed certificates). Insecure: allows interception.",
)


ca_file_option = click.option(
    "--ca-file",
    type=click.Path(exists=True, dir_okay=False, resolve_path=True),
    default=None,
    envvar=CA_FILE_ENVVAR,
    show_envvar=True,
    help="PEM file of CAs to trust for Nemesis instead of the system trust store (e.g. a self-signed certificate).",
)


def apply_ignore_cert_errors(cfg: Config, ignore_cert_errors: bool) -> Config:
    """Return the connector config with certificate verification disabled when requested."""
    if ignore_cert_errors:
        cfg.validate_https_certs = False
    return cfg


def state_location_help(tool_name: str) -> str:
    """Describe where a connector keeps its processing state, for the command's --help epilog."""
    setting = "db.path" if tool_name == "mythic" else "cache_db_path"
    return (
        f"State: a per-instance SQLite file under the config's {setting} "
        f"(default: {default_state_dir()}). The exact path is logged at startup."
    )


class ConnectorCommand(click.Command):
    """Connector command whose --help epilog shows the state location as resolved when help is rendered."""

    def __init__(self, *args, state_tool: str, **kwargs):
        super().__init__(*args, **kwargs)
        self.state_tool = state_tool

    def format_epilog(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        self.epilog = state_location_help(self.state_tool)
        super().format_epilog(ctx, formatter)


# Common options for commands that need config
def connector_options(tool_name: str):
    """Decorator factory to add common options for connector commands"""

    def decorator(f):
        f = ignore_cert_errors_option(f)

        def show_example(ctx: click.Context, _param: click.Parameter, value: bool) -> None:
            if value and not ctx.resilient_parsing:
                click.echo(example_config(tool_name), nl=False)
                ctx.exit()

        f = click.option(
            "--showconfig",
            is_flag=True,
            expose_value=False,
            is_eager=True,
            callback=show_example,
            help="Print an example configuration file and exit",
        )(f)

        f = click.option(
            "--dry-run", is_flag=True, default=False, help="Download and preview files without contacting Nemesis"
        )(f)

        f = click.option(
            "--debug",
            is_flag=True,
            help="Enable debug logging",
            default=False,
            show_default=True,
        )(f)

        def resolve_config(ctx: click.Context, _param: click.Parameter, value: str | None) -> str | None:
            if value is not None or ctx.resilient_parsing:
                return value
            found = find_connector_config(tool_name)
            if found is None:
                raise click.UsageError(missing_config_message(tool_name), ctx)
            return str(found.resolve())

        name = config_file_name(tool_name)
        f = click.option(
            "--config",
            "-c",
            type=click.Path(exists=True, dir_okay=False, resolve_path=True, path_type=str),
            default=None,
            callback=resolve_config,
            help=(
                f"Path to YAML config file. Default: the first {name} found in the current directory, "
                "$XDG_CONFIG_HOME/nemesis (~/.config/nemesis) or $XDG_CONFIG_DIRS/nemesis (/etc/xdg/nemesis)"
            ),
        )(f)

        return f

    return decorator


def _option_envvars(command: click.Command) -> set[str]:
    """The environment variables the commands' options read (Click's envvar=)."""
    names: set[str] = set()
    for param in command.params:
        envvar = getattr(param, "envvar", None)
        names |= {envvar} if isinstance(envvar, str) else set(envvar or ())
    for sub in getattr(command, "commands", {}).values():
        names |= _option_envvars(sub)
    return names


@click.group(context_settings={"max_content_width": 120})
@click.version_option(package_name=DISTRIBUTION_NAME, prog_name="nemesis")
@click.pass_context
def cli(ctx: click.Context):
    """Nemesis CLI - Interact with the Nemesis platform"""
    # Variables that look meant for Nemesis but aren't read as written (old, misspelled, wrong underscores)
    known = known_names(_option_envvars(ctx.find_root().command))
    for message in env_hints(os.environ, known):
        click.echo(f"Warning: {message}", err=True)


@cli.command(cls=ConnectorCommand, state_tool="outflank")
@connector_options("outflank")
def connect_outflank(config: str, debug: bool, dry_run: bool, ignore_cert_errors: bool):
    """Ingest Outflank C2 data into Nemesis"""

    logger = setup_logging(debug)
    try:
        logger.info("Starting Outflank connector using the config file: %s", config)
        cfg = apply_ignore_cert_errors(load_config(config, "outflank"), ignore_cert_errors)
        asyncio.run(run_outflank_connector(cfg, logger, dry_run=dry_run))
    except Exception as e:
        logger.exception("Outflank connector failed: %s", e)
        sys.exit(1)


@cli.command(cls=ConnectorCommand, state_tool="mythic")
@connector_options("mythic")
def connect_mythic(config: str, debug: bool, dry_run: bool, ignore_cert_errors: bool) -> None:
    """Mythic Sync - Synchronize data between Mythic and Nemesis."""

    try:
        asyncio.run(start(config, debug, dry_run=dry_run, ignore_cert_errors=ignore_cert_errors))
    except KeyboardInterrupt:
        click.echo("Interrupted by user, shutting down...")
    except Exception as e:
        click.echo(f"Unexpected error: {e}")
        raise click.Abort() from e


@cli.command(cls=ConnectorCommand, state_tool="cobaltstrike")
@connector_options("cobaltstrike")
def connect_cobaltstrike(config: str, debug: bool, dry_run: bool, ignore_cert_errors: bool):
    """Ingest Cobalt Strike data into Nemesis"""

    logger = setup_logging(debug)
    try:
        logger.info("Starting Cobalt Strike connector using the config file: %s", config)
        cfg = apply_ignore_cert_errors(load_config(config, "cobaltstrike"), ignore_cert_errors)
        asyncio.run(run_cobaltstrike_connector(cfg, logger, dry_run=dry_run))
    except Exception as e:
        logger.exception("Cobalt Strike connector failed: %s", e)
        sys.exit(1)


def get_os_user_and_host_string() -> str:
    """Get the current OS user and hostname for metadata"""
    import os
    import socket

    user = os.getenv("USER") or os.getenv("USERNAME") or "unknown_user"
    host = socket.gethostname() or "unknown_host"
    return f"{user}@{host}"


@cli.command()
@click.argument("paths", type=click.Path(exists=True), nargs=-1, required=True, metavar="PATHS...")
@click.option("--debug", is_flag=True, help="Enable debug logging")
@click.option("-h", "--host", default="0.0.0.0:7443", help="Host and port in format HOST:PORT", show_default=True)
@click.option("-r", "--recursive", is_flag=True, default=False, help="Recursively process subdirectories")
@click.option("-w", "--workers", default=10, help="Number of worker threads", show_default=True)
@click.option(
    "-u",
    "--username",
    default="n",
    envvar="NEMESIS_USER",
    show_envvar=True,
    help="Nemesis login username",
    show_default=True,
)
@click.option(
    "-p",
    "--password",
    required=True,
    envvar="NEMESIS_PASSWORD",
    show_envvar=True,
    help="Nemesis login password (NEMESIS_PASSWORD in the Nemesis .env)",
)
@click.option("-s", "--source", default=None, help="Source name for metadata (e.g., 'host://HOST1')", show_default=True)
@click.option("-j", "--project", default="assess-test", help="Project name for metadata", show_default=True)
@click.option(
    "-a",
    "--agent-id",
    default=("submit" + get_os_user_and_host_string()),
    help="Agent ID for metadata",
    show_default=True,
)
@click.option(
    "-f",
    "--file",
    "file_path",
    type=click.Path(exists=True, dir_okay=False, path_type=str),
    help="Path to single file to submit",
    default=None,
)
@click.option(
    "--container",
    is_flag=True,
    help="Submit files as containers to the /containers endpoint",
)
@click.option(
    "--filters",
    type=click.Path(exists=True, dir_okay=False, path_type=str),
    help="Path to JSON file containing file filters (only used with --container)",
)
@click.option(
    "--include-pattern",
    multiple=True,
    help="Include glob pattern for container filtering (can be used multiple times). Only used with --container.",
)
@click.option(
    "--exclude-pattern",
    multiple=True,
    help="Exclude glob pattern for container filtering (can be used multiple times). Only used with --container.",
)
@click.option(
    "-x",
    "--times",
    type=int,
    default=1,
    help="Total number of times to submit (default: 1)",
    show_default=True,
)
@click.option(
    "-d",
    "--folder",
    type=str,
    default=None,
    help="Parent folder/directory path to prepend to all uploaded file paths (e.g., 'C:\\Users\\Admin')",
    show_default=False,
)
@click.option(
    "-m",
    "--max-files",
    type=int,
    default=None,
    help="Maximum number of files to submit when recursively processing directories",
    show_default=False,
)
@ignore_cert_errors_option
@ca_file_option
def submit(
    debug: bool,
    paths: tuple[str, ...],
    host: str,
    recursive: bool,
    workers: int,
    username: str,
    password: str,
    project: str,
    agent_id: str,
    file_path: str,
    container: bool,
    source: str | None = None,
    filters: str | None = None,
    include_pattern: tuple[str, ...] = (),
    exclude_pattern: tuple[str, ...] = (),
    times: int = 1,
    folder: str | None = None,
    max_files: int | None = None,
    ignore_cert_errors: bool = False,
    ca_file: str | None = None,
):
    """Submit files to Nemesis for processing"""
    pattern_type: str = "glob"  # only handle glob formats if passed manually, for now
    submit_main(
        debug,
        paths,
        host,
        recursive,
        workers,
        username,
        password,
        project,
        agent_id,
        file_path,
        container,
        source,
        filters,
        include_pattern,
        exclude_pattern,
        pattern_type,
        times,
        folder,
        max_files,
        verify_ssl=not ignore_cert_errors,
        ca_file=ca_file,
    )


@cli.command()
@click.argument("path", type=click.Path(exists=True, file_okay=False, dir_okay=True), required=True)
@click.option("--debug", is_flag=True, help="Enable debug logging")
@click.option("-h", "--host", default="0.0.0.0:7443", help="Host and port in format HOST:PORT", show_default=True)
@click.option(
    "-u",
    "--username",
    default="n",
    envvar="NEMESIS_USER",
    show_envvar=True,
    help="Nemesis login username",
    show_default=True,
)
@click.option(
    "-p",
    "--password",
    required=True,
    envvar="NEMESIS_PASSWORD",
    show_envvar=True,
    help="Nemesis login password (NEMESIS_PASSWORD in the Nemesis .env)",
)
@click.option("--project", default="assess-test", help="Project name for metadata", show_default=True)
@click.option("--source", help="Source name for metadata")
@click.option(
    "--agent-id", default=("monitor" + get_os_user_and_host_string()), help="Agent ID for metadata", show_default=True
)
@click.option("-w", "--workers", default=10, help="Number of worker threads for initial submission", show_default=True)
@click.option("--only-monitor", is_flag=True, help="Only monitor for new files, don't submit existing files")
@click.option("--container", is_flag=True, help="Submit files as containers to the /containers endpoint")
@ignore_cert_errors_option
@ca_file_option
def monitor(
    path: str,
    debug: bool,
    host: str,
    username: str,
    password: str,
    project: str,
    agent_id: str,
    workers: int,
    only_monitor: bool,
    container: bool,
    source: str | None = None,
    ignore_cert_errors: bool = False,
    ca_file: str | None = None,
):
    """Monitor a folder for new files and submit them to Nemesis"""
    monitor_main(
        path,
        debug,
        host,
        username,
        password,
        project,
        agent_id,
        only_monitor,
        workers,
        container,
        source,
        verify_ssl=not ignore_cert_errors,
        ca_file=ca_file,
    )


for _command in DEPLOY_COMMANDS:
    cli.add_command(_command)


def main():
    """Entry point for the CLI"""
    cli()


if __name__ == "__main__":
    main()
