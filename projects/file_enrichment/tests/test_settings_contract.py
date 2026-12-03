"""The drift test: file-enrichment's settings match what compose.yaml and the Helm chart pass its container
(common/settings_contract.py)."""

from common.settings import env_names
from common.settings_contract import assert_settings_contract
from file_enrichment.settings import Settings
from file_enrichment_modules.settings import ModuleSettings
from nemesis_dpapi.settings import DpapiSettings

TUNING = "tuning knob: set through a compose override or Helm's fileEnrichment.extraEnv"
CODE_ONLY = {
    **dict.fromkeys(env_names(ModuleSettings) | env_names(DpapiSettings), TUNING),
    **dict.fromkeys(
        (
            "ENRICHMENT_MODULE_DB_POOL_MAX_SIZE",
            "ENRICHMENT_MODULE_MAX_STUCK_WORKERS",
            "ENRICHMENT_MODULE_SHOULD_PROCESS_TIMEOUT_SECONDS",
            "WORKFLOW_SLOT_WAIT_SECONDS",
            "PUBSUB_ERROR_RETRY_DELAY_SECONDS",
        ),
        TUNING,
    ),
}


def test_settings_match_compose_and_helm():
    assert_settings_contract(
        Settings,
        "file-enrichment",
        "file-enrichment",
        per_deployment={"NEMESIS_URL": "the deployment's URL (required in .env, nemesis.url in Helm)"},
        code_only=CODE_ONLY,
    )
