# main.py
import asyncio
import logging
import tempfile
from pathlib import Path

from nemesis_cli.cobaltstrike_connector.cache import ImplantCache
from nemesis_cli.cobaltstrike_connector.cobaltstrike_client import CobaltStrikeClient
from nemesis_cli.cobaltstrike_connector.download_monitor import CobaltStrikeDownloadMonitor
from nemesis_cli.cobaltstrike_connector.download_processor import CobaltStrikeDownloadProcessor
from nemesis_cli.collector_state import collector_state_path
from nemesis_cli.config import CobaltStrikeConfig, Config
from nemesis_cli.log import setup_logging
from nemesis_cli.nemesis_client import NemesisClient, PreviewNemesisClient, UploadClient
from nemesis_cli.preflight import PreflightError, check_nemesis_availability

setup_logging()


async def run_cobaltstrike_connector(config: Config, logger: logging.Logger, dry_run: bool = False):
    """Main connector logic"""

    if not config.validate_https_certs:
        logger.warning("HTTPS certificate verification is disabled; connections can be intercepted")

    tasks = []
    tempdir = None
    try:
        if not config.cobaltstrike:
            logger.warning("No C2 platforms configured")
            return

        original_cache = config.cache_db_path
        try:
            if dry_run:
                tempdir = tempfile.TemporaryDirectory(prefix="nemesis-cobaltstrike-dryrun-")
                config.cache_db_path = Path(tempdir.name) / "state.db"
            real_client = (
                None
                if dry_run
                else NemesisClient(
                    config.nemesis, verify_ssl=config.validate_https_certs, connect_timeout=config.conn_timeout_sec
                )
            )
            client = PreviewNemesisClient() if real_client is None else real_client
            async with client as nemesis_client:
                if real_client is not None:
                    await check_nemesis_availability(real_client, timeout=config.conn_timeout_sec, logger=logger)
                for cobaltstrike_config in config.cobaltstrike:
                    tasks.append(
                        asyncio.create_task(
                            setup_cobaltstrike_monitor(cobaltstrike_config, config, logger, nemesis_client)
                        )
                    )
                try:
                    await asyncio.gather(*tasks)
                finally:
                    for task in tasks:
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            config.cache_db_path = original_cache
            if tempdir is not None:
                tempdir.cleanup()

    except PreflightError:
        raise  # its message says what to do; the command reports it without a traceback
    except Exception as e:
        logger.exception(f"Error running connector: {e}")
        raise
    finally:
        logger.info("Shutting down")


async def setup_cobaltstrike_monitor(
    cobaltstrike_config: CobaltStrikeConfig, config: Config, logger: logging.Logger, nemesis_client: UploadClient
):
    """Set up and run a single Cobalt Strike manager instance"""
    base_url = str(cobaltstrike_config.url)
    username = cobaltstrike_config.credential.username
    password = cobaltstrike_config.credential.password
    logger.info(f"Connecting to Cobalt Strike at {base_url}")
    async with CobaltStrikeClient(
        base_url=base_url,
        verify_ssl=config.validate_https_certs,
        ca_file=cobaltstrike_config.ca_file,
        connect_timeout=config.conn_timeout_sec,
    ) as cobaltstrike_client:
        # Authenticate
        try:
            authenticated = await cobaltstrike_client.authenticate(username, password)
        except Exception as e:
            raise RuntimeError(f"Cobalt Strike authentication failed for {base_url}: {e}") from e
        if not authenticated:
            raise RuntimeError(
                f"Cobalt Strike authentication failed for {base_url}: credentials rejected or token missing"
            )

        # Initialize components
        implant_cache = ImplantCache(cobaltstrike_client)
        await implant_cache.initialize()

        state_path = collector_state_path(
            config.cache_db_path,
            "cobaltstrike",
            base_url,
            cobaltstrike_config.project,
            cobaltstrike_config.agent_id,
        )
        logger.info("Cobalt Strike connector state for %s: %s", base_url, state_path.resolve())

        # Initialize processor with the client
        nemesis_file_processor = CobaltStrikeDownloadProcessor(
            state_path,
            nemesis_client,
            cobaltstrike_config.project,
            agent_id=cobaltstrike_config.agent_id,
            cobalt_strike=cobaltstrike_client,
            max_file_size=config.nemesis.max_file_size,
            expiration_days=config.nemesis.expiration_days,
        )

        monitor = CobaltStrikeDownloadMonitor(
            cobaltstrike_client,
            implant_cache,
            nemesis_file_processor,
            cobaltstrike_config.poll_interval_sec,
        )

        # Start the manager
        logger.info(f"Starting Cobalt Strike download monitor for {base_url}")
        try:
            await monitor.start()
        except Exception as e:
            logger.exception("Cobalt Strike monitor failed for %s: %s", base_url, e)
            raise
        finally:
            nemesis_file_processor.close()
