"""The drift test: folder-watcher's settings match what compose.yaml and the Helm chart pass its container
(common/settings_contract.py)."""

from common.settings_contract import assert_settings_contract
from folder_watcher.settings import Settings


def test_settings_match_compose_and_helm():
    assert_settings_contract(Settings, "folder-watcher", "folder-watcher")
