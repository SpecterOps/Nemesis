#!/usr/bin/env python3
import json
import logging
import subprocess
import sys
from pathlib import Path

import click

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")


def install_uv_dependencies(module_path: Path):
    """Install module dependencies if pyproject.toml exists."""
    pyproject_path = module_path / "pyproject.toml"

    if not pyproject_path.exists():
        logger.info("No pyproject.toml found, skipping dependency installation")
        return True

    logger.info("Installing dependencies with uv...")
    try:
        result = subprocess.run(
            ["uv", "sync", "--frozen"], cwd=module_path, capture_output=True, text=True, check=False
        )
        if result.returncode != 0:
            logger.error(f"uv sync failed: {result.stderr}")
            return False
        logger.info("Dependencies installed successfully")
        return True
    except subprocess.CalledProcessError as e:
        logger.exception(f"Error running uv: {type(e).__name__}")
        return False


def run_analyzer(module_path: Path, target_file: Path, use_uv: bool = True):
    """Run the analyzer with the target file."""
    try:
        command = ["uv", "run", "python"] if use_uv else ["python"]
        command.extend(["analyzer.py", str(target_file.absolute())])

        result = subprocess.run(command, cwd=module_path, capture_output=True, text=True, check=False)

        if result.returncode != 0:
            logger.error(f"Analyzer execution failed: {result.stderr}")
            return None

        # Try to parse the output as JSON
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            logger.exception("Failed to parse analyzer output as JSON")
            logger.debug(f"Raw output: {result.stdout}")
            return None

    except subprocess.CalledProcessError as e:
        logger.exception(f"Error running analyzer: {type(e).__name__}")
        return None


@click.command()
@click.argument(
    "module_path",
    type=click.Path(exists=True, file_okay=False, resolve_path=True, path_type=Path),
)
@click.argument("target_file", type=click.Path(exists=True, dir_okay=False, resolve_path=True, path_type=Path))
@click.option("--skip-deps", is_flag=True, help="Skip uv dependency installation.")
@click.option("--no-uv", is_flag=True, help="Run without uv (directly with Python).")
def main(module_path: Path, target_file: Path, skip_deps: bool, no_uv: bool) -> None:
    """Run an enrichment module's analyzer on TARGET_FILE and print its result as JSON.

    MODULE_PATH is the module directory, e.g. ./enrichment_modules/dotnet_analyzer.
    """
    analyzer_path = module_path / "analyzer.py"
    if not analyzer_path.exists():
        logger.error("analyzer.py not found in the module directory")
        sys.exit(1)

    # Handle uv installation if needed
    if not no_uv and not skip_deps:
        if not install_uv_dependencies(module_path):
            logger.error("Failed to install dependencies")
            sys.exit(1)

    # Run the analyzer
    result = run_analyzer(module_path, target_file, use_uv=not no_uv)
    if result:
        print(json.dumps(result, indent=2))
    else:
        logger.error("Analysis failed")
        sys.exit(1)


if __name__ == "__main__":
    main()
