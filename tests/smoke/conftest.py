import os
import sys
import time
import uuid

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from nemesis_client import NemesisClient, SmokeConfig  # noqa: E402


@pytest.fixture(scope="session")
def smoke_config() -> SmokeConfig:
    config = SmokeConfig.from_env()
    if config is None:
        pytest.skip("NEMESIS_SMOKE_URL is not set; the smoke tests need a running Nemesis")
    return config


@pytest.fixture(scope="session")
def nemesis(smoke_config):
    client = NemesisClient(smoke_config)
    try:
        health = client.health()
    except Exception as e:
        client.close()
        pytest.fail(f"Nemesis at {smoke_config.api_url} is not reachable: {e}")
    if health.get("status") != "healthy":
        client.close()
        pytest.fail(f"Nemesis at {smoke_config.api_url} is not healthy: {health}")
    yield client
    client.close()


@pytest.fixture(scope="session")
def project() -> str:
    """A fresh project per run, so this run's files are easy to find (and to clean up) in the UI."""
    return f"smoke-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
