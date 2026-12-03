"""Deployment commands (start, stop, clean, status, logs, config) for the Nemesis CLI.

A Python port of tools/nemesis-ctl.sh that runs the same docker commands and reads and writes .env the
same way, so the two can be used interchangeably on one deployment. Commands use click; settings use
pydantic-settings, layered as nemesis_cli/ctl/settings.py describes.
"""

from nemesis_cli.ctl.commands import DEPLOY_COMMANDS

__all__ = ["DEPLOY_COMMANDS"]
