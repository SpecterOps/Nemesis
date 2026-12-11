"""The drift test: agents's settings match what compose.yaml and the Helm chart pass its container
(common/settings_contract.py)."""

from agents.settings import Settings
from common.settings_contract import assert_settings_contract

POSTGRES = (
    "Helm gives every pod the shared Postgres connection (through pgbouncer); compose's chatbot uses the defaults"
)


LISTEN = (
    "Helm's services reach Postgres through PgBouncer, which doesn't deliver notifications, so Helm names the server "
    "for LISTEN; compose connects to the server itself"
)


def test_settings_match_compose_and_helm():
    assert_settings_contract(
        Settings,
        "agents",
        "agents",
        one_sided={
            **dict.fromkeys(("POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB", "POSTGRES_PARAMETERS"), POSTGRES),
            "POSTGRES_LISTEN_HOST": LISTEN,
        },
        per_deployment={
            "POSTGRES_LISTEN_HOST": LISTEN,
            "POSTGRES_HOST": POSTGRES,
            "PHOENIX_SQL_DATABASE_URL": "built from the deployment's Postgres credentials",
        },
        code_only={
            "LLM_EMAIL": "the LiteLLM user the agents act as",
            "LITELLM_API_URL": "the litellm service, the same in compose and Helm",
            "DAPR_STATE_STORE": "the Dapr component's name",
            "AGENT_MAX_TEXT_BYTES": "tuning knob: set through a compose override",
        },
    )
