"""The drift test: housekeeping's settings match what compose.yaml and the Helm chart pass its container
(common/settings_contract.py)."""

from common.settings_contract import assert_settings_contract
from housekeeping.settings import Settings


def test_settings_match_compose_and_helm():
    assert_settings_contract(
        Settings,
        "housekeeping",
        "housekeeping",
        per_deployment={
            "ENABLE_MOUNTED_CONTAINERS": "Helm's mountedContainers.enabled, which the drift test renders on",
        },
    )
