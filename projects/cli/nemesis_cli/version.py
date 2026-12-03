"""The CLI's published name and installed version."""

import importlib.metadata

# The name this package is published under (pyproject.toml [project] name)
DISTRIBUTION_NAME = "specterops-nemesis"


def cli_version() -> str:
    """The installed version (from the repo's release tags at build time), or 0.0.0 when it isn't installed."""
    try:
        return importlib.metadata.version(DISTRIBUTION_NAME)
    except importlib.metadata.PackageNotFoundError:
        return "0.0.0"
