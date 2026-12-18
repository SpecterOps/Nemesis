"""The drift test: archive-worker's settings match what compose.yaml and the Helm chart pass its container
(common/settings_contract.py)."""

from archive_worker.settings import Settings
from common.settings_contract import assert_settings_contract

TUNING = "tuning knob: set through a compose override or Helm's archiveWorker.extraEnv"


def test_settings_match_compose_and_helm():
    assert_settings_contract(
        Settings,
        "archive-worker",
        "archive-worker",
        code_only=dict.fromkeys(
            ("RANGED_READ_BLOCK_BYTES", "RANGED_READ_CACHED_BLOCKS", "FILTER_MATCH_SECONDS"), TUNING
        ),
    )
