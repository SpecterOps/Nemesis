"""The database login of the agents service: the role nemesis_agents (infra/postgres/01-schema.sql, "THE AGENTS
SERVICE"), never the database owner.

The role writes the agents' own tables, reads what the dispatcher, the input builders and the access check before
them read, and calls two functions of the `agents` schema (a failed triage run's `not_triaged` entry, D17's token
revocation). Every other change to Nemesis data goes through web-api's MCP tools, as a run's principal.

Its password is the Dapr secret NEMESIS_AGENTS_DB_PASSWORD (the agents' secret scope allows it); where the database
is comes from the other POSTGRES_* secrets.

One exception still logs in as the owner: GET /agents/spend-data reads LiteLLM's own database (not Nemesis data), with
common.db.get_postgres_connection_str.
"""

from functools import lru_cache

from common.db import get_role_connection_str

ROLE = "nemesis_agents"
PASSWORD_SECRET = "NEMESIS_AGENTS_DB_PASSWORD"


@lru_cache(maxsize=1)
def agents_connection_str() -> str:
    """postgresql://nemesis_agents:...@host:port/db?params, from the Dapr secret store (read once)."""
    return get_role_connection_str(ROLE, PASSWORD_SECRET)
