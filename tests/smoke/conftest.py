import os
import sys
import time
import uuid

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from nemesis_client import NemesisClient, SmokeConfig


@pytest.fixture(scope="session")
def smoke_config() -> SmokeConfig:
    try:
        config = SmokeConfig.from_env()
    except ValueError as e:
        pytest.fail(str(e))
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
def project_id(nemesis):
    """The id of a fresh project per run, so this run's files are easy to find in the UI. Created first (data can
    only be submitted to an existing project) and its data deleted afterwards (it holds data, so it can't be
    deleted)."""
    name = f"smoke-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"
    project_id = nemesis.create_project(name)
    yield project_id
    nemesis.expunge_project(project_id, name)
