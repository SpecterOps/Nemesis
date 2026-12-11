"""The drift test: alerting's settings match what compose.yaml and the Helm chart pass its container
(common/settings_contract.py)."""

from alerting.settings import Settings
from common.settings_contract import assert_settings_contract

TUNING = "tuning knob: set through a compose override"


def test_settings_match_compose_and_helm():
    assert_settings_contract(
        Settings,
        "alerting",
        "alerting",
        per_deployment={
            "NEMESIS_URL": "the deployment's URL (required in .env, nemesis.url in Helm)",
            "POSTGRES_HOST": "Compose uses PostgreSQL directly and Helm uses PgBouncer",
        },
        code_only=dict.fromkeys(
            ("ALERT_SETTINGS_WAIT_SECONDS", "MAX_ALERT_RETRIES", "MAX_CONCURRENT_ALERTS", "RETRY_DELAY_SECONDS"),
            TUNING,
        ),
    )
