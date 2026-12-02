"""The drift test: document-conversion's settings match what compose.yaml and the Helm chart pass its container
(common/settings_contract.py)."""

from common.settings_contract import assert_settings_contract
from document_conversion.settings import Settings


def test_settings_match_compose_and_helm():
    assert_settings_contract(
        Settings,
        "document-conversion",
        "document-conversion",
        code_only={"TIKA_CLASSPATH": "where the image installs Tika"},
    )
