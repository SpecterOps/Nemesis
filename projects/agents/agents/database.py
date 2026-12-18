"""The database login of the agents service: the role nemesis_agents (infra/postgres/01-schema.sql, "THE AGENTS
SERVICE"), never the database owner.

The role writes the agents' own tables (its LiteLLM keys included: keys.py), reads what the dispatcher, the input
builders and the access check before them read, and calls three functions of the `agents` schema (a failed triage
run's `not_triaged` entry, D17's token revocation, a run_agent approval check). Every other change to Nemesis data goes
through web-api's MCP tools, as a run's principal.

On the same server it also reaches Phoenix's and LiteLLM's databases, as the same role, where it may only call one
function each ("THE AGENTS SERVICE IN PHOENIX'S AND LITELLM'S DATABASES"): Phoenix's price for the model alias
(phoenix_cost_sync.py) and LiteLLM's spend totals (GET /agents/spend-data).

Its password is the Dapr secret NEMESIS_AGENTS_DB_PASSWORD (the agents' secret scope allows it, and the owner's login
is not in that scope); where the database is comes from the other POSTGRES_* secrets.
"""

from functools import lru_cache

from common.db import get_role_connection_str

ROLE = "nemesis_agents"
PASSWORD_SECRET = "NEMESIS_AGENTS_DB_PASSWORD"
PHOENIX_DATABASE = "phoenix"
LITELLM_DATABASE = "litellm"


@lru_cache(maxsize=1)
def agents_connection_str() -> str:
    """postgresql://nemesis_agents:...@host:port/db?params, from the Dapr secret store (read once)."""
    return get_role_connection_str(ROLE, PASSWORD_SECRET)


@lru_cache(maxsize=1)
def phoenix_connection_str() -> str:
    """nemesis_agents' login to Phoenix's database (only agents.set_model_pricing there)."""
    return get_role_connection_str(ROLE, PASSWORD_SECRET, database=PHOENIX_DATABASE)


@lru_cache(maxsize=1)
def litellm_connection_str() -> str:
    """nemesis_agents' login to LiteLLM's database (only agents.spend_totals there)."""
    return get_role_connection_str(ROLE, PASSWORD_SECRET, database=LITELLM_DATABASE)
