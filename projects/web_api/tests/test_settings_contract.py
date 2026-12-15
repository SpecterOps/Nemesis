"""The drift test: web-api's settings match what compose.yaml and the Helm chart pass its container
(common/settings_contract.py)."""

from common.settings_contract import assert_settings_contract
from web_api.settings import Settings


def test_settings_match_compose_and_helm():
    assert_settings_contract(
        Settings,
        "web-api",
        "web-api",
        code_only={
            "MOUNTED_CONTAINER_PATH": "where compose and Helm mount the container volume",
            "TEMP_CONTAINER_PATH": "a path inside the container",
            "CLEANUP_CONTAINERS_AFTER_PROCESSING": "rarely changed; set through a compose override",
            "NEMESIS_DEV_ACCOUNTS": "development only: compose.override.yaml sets it for `start dev --seed`",
        },
        per_deployment={
            "ENABLE_MOUNTED_CONTAINERS": "Helm's mountedContainers.enabled: the chart mounts no folder by default",
        },
    )
