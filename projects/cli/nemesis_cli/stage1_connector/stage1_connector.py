# main.py
import asyncio
import logging
import tempfile
from pathlib import Path

from nemesis_cli.collector_state import collector_state_path
from nemesis_cli.config import Config, OutflankConfig
from nemesis_cli.log import setup_logging
from nemesis_cli.nemesis_client import NemesisClient, PreviewNemesisClient, UploadClient
from nemesis_cli.preflight import PreflightError, check_nemesis_availability, resolve_project
from nemesis_cli.stage1_connector.cache import ImplantCache
from nemesis_cli.stage1_connector.download_monitor import OutflankDownloadMonitor
from nemesis_cli.stage1_connector.download_processor import OutflankDownloadProcessor
from nemesis_cli.stage1_connector.outflankc2_client import OutflankC2Client

setup_logging()


async def run_outflank_connector(config: Config, logger: logging.Logger, dry_run: bool = False):
    """Main connector logic"""

    if not config.validate_https_certs:
        logger.warning("HTTPS certificate verification is disabled; connections can be intercepted")

    tasks = []
    tempdir = None
    try:
        if not config.outflank:
            logger.warning("No C2 platforms configured")
            return

        original_cache = config.cache_db_path
        try:
            if dry_run:
                tempdir = tempfile.TemporaryDirectory(prefix="nemesis-outflank-dryrun-")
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
                for outflank_config in config.outflank:
                    tasks.append(
                        asyncio.create_task(setup_outflank_monitor(outflank_config, config, logger, nemesis_client))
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
        logger.exception(f"Error running connector: {type(e).__name__}")
        raise
    finally:
        logger.info("Shutting down")


async def setup_outflank_monitor(
    outflank_config: OutflankConfig, config: Config, logger: logging.Logger, nemesis_client: UploadClient
):
    """Set up and run a single Outflank C2 manager instance"""
    base_url = str(outflank_config.url)
    username = outflank_config.credential.username
    password = outflank_config.credential.password

    logger.info("Connecting to Outflank C2")
    if outflank_config.downloads_dir_path:
        logger.info("Reading downloads from the configured downloads folder")

    async with OutflankC2Client(
        base_url=base_url,
        verify_ssl=config.validate_https_certs,
        ca_file=outflank_config.ca_file,
        connect_timeout=config.conn_timeout_sec,
    ) as outflank_client:
        # Authenticate
        if not await outflank_client.authenticate(username, password):
            # logger.error("Authentication to the C2 server failed")
            raise Exception(f"Authentication failed for {base_url}")

        # The Nemesis project: the configured one, else the one named like the Outflank project
        project = outflank_config.project
        if not project:
            outflank_project = await outflank_client.get_project_info()
            if not outflank_project or not outflank_project["name"]:
                raise Exception(f"Failed to get project info for {base_url}: project={outflank_project}")
            project = outflank_project["name"]
        project_id = await resolve_project(nemesis_client, project, logger=logger)

        # Initialize components
        implant_cache = ImplantCache(outflank_client)
        await implant_cache.initialize()

        state_path = collector_state_path(
            config.cache_db_path, "outflank", base_url, str(project_id), outflank_config.agent_id
        )
        logger.info("Outflank connector state database opened")

        # Initialize processor with the client
        if outflank_config.downloads_dir_path:
            # Grab files from stage1's download directory
            nemesis_file_processor = OutflankDownloadProcessor(
                state_path,
                nemesis_client,
                project_id,
                agent_id=outflank_config.agent_id,
                max_file_size=config.nemesis.max_file_size,
                outflank_downloads_dir_path=outflank_config.downloads_dir_path,
            )
        else:
            # Grab stage1 download files from its API
            nemesis_file_processor = OutflankDownloadProcessor(
                state_path,
                nemesis_client,
                project_id,
                agent_id=outflank_config.agent_id,
                max_file_size=config.nemesis.max_file_size,
                outflank=outflank_client,
            )

        monitor = OutflankDownloadMonitor(
            outflank_client,
            implant_cache,
            nemesis_file_processor,
            outflank_config.poll_interval_sec,
        )

        # Start the manager
        logger.info("Starting Outflank download monitor")
        try:
            await monitor.start()
        finally:
            nemesis_file_processor.close()


# async def setup_mythic_manager(mythic_config: MythicConfig, config: Config, logger: logging.Logger):
#     """Set up and run a single Mythic C2 manager instance"""
#     base_url = str(mythic_config.url)
#     logger.info("Connecting to Mythic C2")

#     async with MythicC2Client(
#         base_url=base_url,
#         verify_ssl=config.validate_https_certs,
#     ) as mythic_client:
#         # Initialize components similar to Outflank
#         nemesis_client = NemesisClient(config.nemesis)

#         # Initialize processor with the client
#         nemesis_file_processor = MythicDownloadProcessor(
#             config.cache_db_path,
#             nemesis_client,
#             mythic=mythic_client,
#         )

#         manager = MythicDownloadMonitor(
#             mythic_client,
#             nemesis_file_processor,
#             mythic_config.poll_interval_sec,
#         )

#         # Start the manager
#         logger.info("Starting Mythic download manager")
#         await manager.start()
