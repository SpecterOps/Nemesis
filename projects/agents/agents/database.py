"""The database login of the agents service: the role nemesis_agents (infra/postgres/01-schema.sql, "WHO MAY DO
WHAT" and "THE AGENTS SERVICE"), never the database owner.

The role writes the agents' own tables (its LiteLLM keys included: keys.py) and the chats, reads what the dispatcher,
the input builders and the access check before them read, and calls the functions of the `agents` schema (a failed
triage run's `not_triaged` entry, D17's token revocation, a run_agent approval check, the approval queue's counts).
Every other change to Nemesis data goes through web-api's MCP tools, as a run's principal.

On the same server it also reaches Phoenix's and LiteLLM's databases, as the same role, where it may only call one
function each (infra/postgres/phoenix-database.sql.in, litellm-database.sql.in): Phoenix's price for the model alias
(phoenix_cost_sync.py) and LiteLLM's spend totals (GET /agents/spend-data).

Who logs in is the service's own: common.db.get_postgres_connection_str, as every service (its Dapr secret store's
POSTGRES_USER and POSTGRES_PASSWORD, or with RDS IAM tokens). Connect with common.db's helpers, which take either.
"""

from functools import lru_cache

from common.db import get_postgres_connection_str, with_database

ROLE = "nemesis_agents"
PHOENIX_DATABASE = "phoenix"
LITELLM_DATABASE = "litellm"


@lru_cache(maxsize=1)
def agents_connection_str() -> str:
    """postgresql://nemesis_agents[:...]@host:port/db?params (read once)."""
    return get_postgres_connection_str()


@lru_cache(maxsize=1)
def phoenix_connection_str() -> str:
    """nemesis_agents' login to Phoenix's database (only nemesis.set_model_pricing there)."""
    return with_database(agents_connection_str(), PHOENIX_DATABASE)


@lru_cache(maxsize=1)
def litellm_connection_str() -> str:
    """nemesis_agents' login to LiteLLM's database (only nemesis.spend_totals there)."""
    return with_database(agents_connection_str(), LITELLM_DATABASE)
