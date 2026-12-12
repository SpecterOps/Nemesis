# Standard library imports
import logging
from dataclasses import replace
from pathlib import Path

import click
from nemesis_cli.mythic_connector.config import get_settings
from nemesis_cli.preflight import PreflightError


async def start(config_path: str, debug: bool, dry_run: bool = False, ignore_cert_errors: bool = False) -> None:
    cfg = get_settings(config_path)
    if ignore_cert_errors:
        # get_settings() is cached, so build a modified copy rather than mutating the shared instance
        cfg = replace(cfg, networking=replace(cfg.networking, validate_https_certs=False))

    logging.basicConfig(format="%(levelname)s %(asctime)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    logger = logging.getLogger("mythic_connector")

    if debug:
        logger.setLevel(logging.DEBUG)
    else:
        logger.setLevel(logging.INFO)

    logger.info("Starting Mythic connector using the config file: %s", Path(config_path).resolve())  # noqa: ASYNC240

    if cfg.networking.validate_https_certs is False:
        logger.warning("HTTPS certificate verification is disabled; connections can be intercepted")

    try:
        from nemesis_cli.mythic_connector.sync import SyncService

        service = SyncService(cfg)
        await service.run(dry_run=dry_run)
    except PreflightError:
        raise  # its message says what to do; the command reports it without a traceback
    except Exception as e:
        logger.exception(f"Fatal error: {type(e).__name__}")
        raise click.Abort() from e
