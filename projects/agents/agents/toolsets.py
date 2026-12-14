"""An agent run's tools (plan §5, `mcp_rewrite.md` §6): what the runner connects to the `nemesis` MCP server with.

So far, the credential: `mint_run_token` mints the delegated token one attempt of a run calls web-api's MCP server
(`http://web-api:8000/mcp`) with. Connecting the toolsets themselves comes with the runner's tool loop.
"""

from datetime import timedelta
from typing import LiteralString

from agents.run_access import RunRefused, project_limit
from agents.worker import ClaimedRun
from common.auth.principal import Principal
from common.auth.store import mint_delegated_token_async
from common.auth.tokens import WEB_API_AUDIENCE, TokenKind
from psycopg import AsyncConnection

# How much longer than the run's timeout its token lives: the last tool call may start just before the timeout, and
# the clocks of the runtime and the database differ a little
RUN_TOKEN_MARGIN = timedelta(seconds=120)

# The run's principal as it is now; a disabled account is not found
_PRINCIPAL: LiteralString = "SELECT username, kind FROM auth.users WHERE id = %s AND NOT disabled"


async def mint_run_token(conn: AsyncConnection, run: ClaimedRun, timeout_seconds: float) -> str:
    """The bearer token for one attempt of RUN at web-api's MCP server: a delegated token (audience `web-api`) for
    the run's principal (the person who started it, or the agent's service account for a triggered run), limited to
    exactly the run's project, naming the run (`agent_run_id`), and living TIMEOUT_SECONDS (the run's effective
    timeout) plus RUN_TOKEN_MARGIN.

    The token acts with the principal's permissions as they are at each call, not as they are now; web-api accepts it
    only on its MCP route, and only while the run is `running`, the agent enabled and not paused, the principal the
    run's, and the AI assistants on in the run's project (web_api/mcp/caller.py). So it is never revoked: a run that
    ends, is cancelled or is paused leaves a token web-api refuses, and deleting the run deletes it.

    RunRefused (the runner's access-failure outcome: `internal`, not retried) when the principal no longer exists or
    is disabled, or the run's project is outside the project limit of the credential that started it."""
    cur = await conn.execute(_PRINCIPAL, (run.principal_user_id,))
    row = await cur.fetchone()
    if row is None:
        raise RunRefused("The run's principal no longer exists or is disabled")
    if not project_limit(run.token_project_ids, run.project_id):
        raise RunRefused("The run's project is outside the project limit of the credential that started it")
    username, kind = row
    principal = Principal(
        user_id=run.principal_user_id,
        username=username,
        kind=kind,
        # Roles and permissions are not part of the token: they are read each time it is used
        roles=(),
        permissions=frozenset(),
        credential=TokenKind.DELEGATED,
        credential_id="",
        token_project_ids=(run.project_id,),
    )
    ttl = timedelta(seconds=timeout_seconds) + RUN_TOKEN_MARGIN
    async with conn.transaction():
        return await mint_delegated_token_async(conn, principal, WEB_API_AUDIENCE, ttl, agent_run_id=run.id)
