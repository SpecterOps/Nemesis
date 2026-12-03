"""The drift test: decompiler-service's settings match what compose.yaml and the Helm chart pass its container
(common/settings_contract.py)."""

from common.settings_contract import assert_settings_contract
from decompiler_service.settings import Settings


def test_settings_match_compose_and_helm():
    assert_settings_contract(
        Settings,
        "decompiler-service",
        "decompiler-service",
        code_only={
            "KUNA_PATH": "where the image installs kuna",
            "DECOMPILER_WORKDIR": "a path inside the container",
            "DECOMPILER_MAX_FUNCTION_MEMORY_MB": "optional limit, unset by default; set through a compose override",
        },
    )
