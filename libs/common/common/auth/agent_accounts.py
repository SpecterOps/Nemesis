"""An agent's service account takes no API tokens (plan D17).

The accounts an agent definition names as its `service_account` (and `triage-agent`, the built-in agents' account,
which the built-in definitions name) act only through the agents service: a token for one would let anyone holding it
act with that account's role in every project it reaches. So:

- web-api refuses to create an API token for such an account (409);
- the agents service refuses to save a definition naming an account that has active tokens (409);
- at its start, the agents service revokes the active tokens of every such account that is a service account
  (agents.revoke_agent_account_tokens() in infra/postgres/01-schema.sql: its role, nemesis_agents, may update no token
  itself; the function names triage-agent as BUILTIN_AGENT_ACCOUNT does).

The checks run with the services' own roles (web-api's nemesis_web, the agents service's nemesis_agents), under
one advisory lock, so a token can't be created for an account while a definition naming it is being saved.
"""

from typing import LiteralString

# The built-in agents' service account (seeded by infra/postgres/01-schema.sql, named by the built-in definitions)
BUILTIN_AGENT_ACCOUNT = "triage-agent"

# Taken, for the rest of the transaction, by a token's creation and by a definition's save
AGENT_ACCOUNTS_LOCK: LiteralString = "SELECT pg_advisory_xact_lock(hashtext('nemesis_agent_service_accounts'))"

# The agents' service accounts, lowercased (usernames are unique case-insensitively): a subquery, with the parameter
# %(agent_account)s set to BUILTIN_AGENT_ACCOUNT
AGENT_ACCOUNT_NAMES: LiteralString = (
    "SELECT lower(%(agent_account)s) "
    "UNION SELECT lower(service_account) FROM agent_definitions WHERE service_account IS NOT NULL"
)

# An API token (alias t) that still works: not revoked, not expired
ACTIVE_TOKEN: LiteralString = "t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())"


def token_refusal(username: str) -> str:
    """Why USERNAME, an agent's service account, gets no API token."""
    return (
        f"{username} is the service account an agent acts as, and it can't have API tokens: create a separate "
        "service account for the tool that needs one"
    )
