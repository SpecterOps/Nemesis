# main.py
import asyncio
import os
import sys

import click
import httpx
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
from nemesis_cli.login import (
    TOKEN_HELP,
    LoginError,
    browser_available,
    credentials_path,
    current_login,
    token_for,
)
from nemesis_cli.login import login as login_main
from nemesis_cli.login import logout as logout_main
from nemesis_cli.monitor import monitor_main
from nemesis_cli.mythic_connector.mythic_connector import start
from nemesis_cli.preflight import PreflightError
from nemesis_cli.stage1_connector.stage1_connector import run_outflank_connector
from nemesis_cli.submit import normalize_host, submit_main
from nemesis_cli.tls_trust import CA_FILE_ENVVAR, httpx_verify
from nemesis_cli.version import DISTRIBUTION_NAME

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


token_option = click.option(
    "-t",
    "--token",
    default=None,
    envvar="NEMESIS_API_TOKEN",
    show_envvar=True,
    help="Nemesis API token (nem_...): create one in the web interface under Settings > API tokens. Default: the "
    "sign-in `nemesis login` kept for --host",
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
    except PreflightError as e:
        print(e, file=sys.stderr)  # the message says what to do (to the person running it, not a log line)
        sys.exit(1)
    except Exception as e:
        logger.exception("Outflank connector failed: %s", type(e).__name__)
        sys.exit(1)


@cli.command(cls=ConnectorCommand, state_tool="mythic")
@connector_options("mythic")
def connect_mythic(config: str, debug: bool, dry_run: bool, ignore_cert_errors: bool) -> None:
    """Mythic Sync - Synchronize data between Mythic and Nemesis."""

    try:
        asyncio.run(start(config, debug, dry_run=dry_run, ignore_cert_errors=ignore_cert_errors))
    except KeyboardInterrupt:
        click.echo("Interrupted by user, shutting down...")
    except PreflightError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)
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
    except PreflightError as e:
        print(e, file=sys.stderr)  # the message says what to do (to the person running it, not a log line)
        sys.exit(1)
    except Exception as e:
        logger.exception("Cobalt Strike connector failed: %s", type(e).__name__)
        sys.exit(1)


def get_os_user_and_host_string() -> str:
    """Get the current OS user and hostname for metadata"""
    import os
    import socket

    user = os.getenv("USER") or os.getenv("USERNAME") or "unknown_user"
    host = socket.gethostname() or "unknown_host"
    return f"{user}@{host}"


@cli.command()
@click.argument("paths", type=click.Path(exists=True), nargs=-1, required=False, metavar="[PATHS]...")
@click.option("--debug", is_flag=True, help="Enable debug logging")
@click.option("-h", "--host", default="0.0.0.0:7443", help="Host and port in format HOST:PORT", show_default=True)
@click.option("-r", "--recursive", is_flag=True, default=False, help="Recursively process subdirectories")
@click.option("-w", "--workers", default=10, help="Number of worker threads", show_default=True)
@token_option
@click.option("-s", "--source", default=None, help="Source name for metadata (e.g., 'host://HOST1')", show_default=True)
@click.option(
    "-j",
    "--project",
    required=True,
    help="Project to submit to, by name or id: it must exist and the token must reach it",
)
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
    help="Path to a single file to submit, instead of PATHS",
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
    token: str,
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
    """Submit files to Nemesis for processing: PATHS (files or directories), or one file with -f"""
    token = resolve_token(host, token, ignore_cert_errors, ca_file)
    pattern_type: str = "glob"  # only handle glob formats if passed manually, for now
    submit_main(
        debug,
        paths,
        host,
        recursive,
        workers,
        token,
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
@token_option
@click.option(
    "-j",
    "--project",
    required=True,
    help="Project to submit to, by name or id: it must exist and the token must reach it",
)
@click.option("-s", "--source", default=None, help="Source name for metadata (e.g., 'host://HOST1')")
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
    token: str,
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
    token = resolve_token(host, token, ignore_cert_errors, ca_file)
    monitor_main(
        path,
        debug,
        host,
        token,
        project,
        agent_id,
        only_monitor,
        workers,
        container,
        source,
        verify_ssl=not ignore_cert_errors,
        ca_file=ca_file,
    )


def interactive() -> bool:
    """Someone is at the terminal to answer a prompt (not a pipe, a script or a service)."""
    return sys.stdin.isatty() and sys.stderr.isatty()


def resolve_token(host: str, token: str | None, ignore_cert_errors: bool, ca_file: str | None):
    """--token / NEMESIS_API_TOKEN, else the sign-in `nemesis login` kept for HOST (renewed as it runs out).

    At a terminal, without --token, the kept sign-in is checked first: when there is none, or Nemesis ended it, the
    user is offered to sign in now rather than being told to run `nemesis login` themselves.
    """
    host = normalize_host(host)
    verify = httpx_verify(not ignore_cert_errors, ca_file)
    try:
        if not token and interactive():
            with httpx.Client(verify=verify) as client:
                if current_login(client, host) is None:
                    if not click.confirm(f"Not signed in to {host}. Sign in now?", default=True, err=True):
                        raise click.ClickException(
                            f"Not signed in to {host}: run `nemesis login -h {host}`, {TOKEN_HELP}"
                        )
                    entry = sign_in(client, host, no_browser=False)
                    click.echo(f"Signed in to {host} as {entry['username']}.", err=True)
        return token_for(host, token, verify)
    except LoginError as e:
        raise click.ClickException(str(e)) from e


def sign_in(client: httpx.Client, host: str, no_browser: bool) -> dict[str, str]:
    """The browser sign-in (or pasting its code where there is no browser); its prompts go to the terminal."""
    use_browser = not no_browser and browser_available()
    return login_main(client, host, use_browser=use_browser, say=click.echo, ask=lambda text: click.prompt(text))


@cli.command()
@click.option("-h", "--host", default="0.0.0.0:7443", help="Host and port in format HOST:PORT", show_default=True)
@click.option(
    "--no-browser",
    is_flag=True,
    help="Don't open a browser here: show the address to open elsewhere and paste the code it gives (e.g. over SSH)",
)
@click.option("--force", is_flag=True, help="Sign in again even when the kept sign-in still works")
@ignore_cert_errors_option
@ca_file_option
def login(host: str, no_browser: bool, force: bool, ignore_cert_errors: bool = False, ca_file: str | None = None):
    """Sign the CLI in through the browser.

    Opens Nemesis in the browser, where you sign in (password or single sign-on) and allow the CLI. It then gets an
    access token and a refresh token, kept for --host in the CLI's credentials file and renewed as they run out;
    submit and monitor use them when no --token is given. Unused for 30 days, the sign-in ends. See it, or end it,
    under Settings > API tokens, or with `nemesis logout`. Without a display (over SSH) the page shows a code to paste
    here instead. When the sign-in kept for --host still works, it says so and keeps it (--force signs in again).
    """
    host = normalize_host(host)
    try:
        with httpx.Client(verify=httpx_verify(not ignore_cert_errors, ca_file)) as client:
            current = None if force else current_login(client, host)
            if current is not None:
                click.echo(
                    f"Already signed in to {host} as {current['username']}; tokens are in {credentials_path()}. "
                    "Use --force to sign in again."
                )
                return
            entry = sign_in(client, host, no_browser)
    except LoginError as e:
        raise click.ClickException(str(e)) from e
    click.echo(f"Signed in to {host} as {entry['username']}. Tokens saved to {credentials_path()}")


@cli.command()
@click.option("-h", "--host", default="0.0.0.0:7443", help="Host and port in format HOST:PORT", show_default=True)
@ignore_cert_errors_option
@ca_file_option
def logout(host: str, ignore_cert_errors: bool = False, ca_file: str | None = None):
    """End the CLI's sign-in to --host and forget its tokens."""
    host = normalize_host(host)
    try:
        with httpx.Client(verify=httpx_verify(not ignore_cert_errors, ca_file)) as client:
            username = logout_main(client, host)
    except LoginError as e:
        raise click.ClickException(str(e)) from e
    click.echo(f"Signed {username} out of {host}." if username else f"Not signed in to {host}.")


for _command in DEPLOY_COMMANDS:
    cli.add_command(_command)


def main():
    """Entry point for the CLI"""
    cli()


if __name__ == "__main__":
    main()
