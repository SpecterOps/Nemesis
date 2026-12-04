# Hasura

Nemesis uses Hasura to wrap the PostgreSQL backend to easily build a GraphQL and REST API for the structure Nemesis data model.

Navigating to the "Help" menu reachable in the bottom left of the Nemesis interface and clicking the `/hasura/console/` route link will take you to the Hasura console. It is behind the [infrastructure login](authentication.md#the-infrastructure-login) (the browser asks for it first), and then the Hasura login: enter the value of the `HASURA_ADMIN_SECRET` ENV variable to login. With Docker Compose, `./tools/nemesis-ctl.sh` replaces its `<32_CHAR_RANDOM_STRING>` placeholder with a random secret on first run, in `.env`; with Helm, a random secret is generated on install and stored in the `nemesis-secrets` Secret (`kubectl get secret nemesis-secrets -n <namespace> -o jsonpath='{.data.HASURA_ADMIN_SECRET}' | base64 -d`).

## Access model

- **Users** (the web UI, scripts and notebooks) call Hasura at `/hasura` with the same token they use for the REST API, in an `Authorization: Bearer` header: a session token from signing in, or an API token. For every request and every new subscription connection Hasura asks web-api who the caller is (`HASURA_GRAPHQL_AUTH_HOOK`, `GET /auth/hasura`) and refuses the request without a valid token. An API token limited to some projects is refused: use the REST API with it.
- Every user has the one Hasura role, `user`, defined in `infra/hasura/metadata/tables.yaml` (mirrored in `k8s/helm/nemesis/files/tables.yaml`). Each of its permissions is the same two tests, evaluated on every query:
    - the row belongs to one of the caller's projects (the view `auth.project_access`), and
    - the caller's Nemesis role holds the permission the table needs, such as `files:Read` or `credentials:Read` (the view `auth.user_permissions`).

    A removed project membership, a changed role or a disabled account therefore also applies to subscriptions that are already open. The role can make only the writes the UI itself makes (triage entries, file views, feedback, file tags, Yara rules, alert settings, agent prompts, symbol stores, and deleting file links), each with its own permission, and triage, view and feedback entries are recorded under the caller's own username. It has no access to the SQL (`run_sql`) or metadata APIs.
- **Nemesis services and the Hasura console** use the admin secret (`HASURA_ADMIN_SECRET`), which is never sent to the browser and bypasses these filters.

If you track a new table or add a UI feature that writes one through GraphQL, add its entry to the table in `projects/web_api/tests/test_hasura_metadata.py` (how the table's rows reach their project, and the permission each operation needs) and write the matching permissions for the `user` role in both metadata files. That test fails for a tracked table without an entry and for a permission that differs from it; `projects/web_api/tests/test_hasura_integration.py` runs the same checks against a live Hasura when pointed at one.

## Console

The Hasura console allows you to explore the pre-configured backend data schema, which allows you to explore the schema and query data:

![Hasura's Console](images/hasura-console.png)

***Note:*** There is a [quickstart to Hasura queries here](https://hasura.io/docs/latest/queries/quickstart/).

The "Data" tab on top allows you to query the database in a more traditional manner:

![Hasura Data](images/hasura-data.png)

## Scripting

Hasura allows for _external_ queries and subscriptions to the backend schema, very similar to Mythic:

### Queries

Here is an example of performing a basic query against the Hasura Nemesis endpoint:

```python
from base64 import b64encode
from gql import Client, gql
from gql.transport.aiohttp import AIOHTTPTransport
from gql.transport.websockets import WebsocketsTransport
from pprint import pprint
import ssl

HASURA_ENDPOINT = "https://localhost:7443/hasura/v1/graphql"
BASIC_AUTH_USERNAME = "n"
BASIC_AUTH_PASSWORD = "n"
ssl_context = ssl.create_default_context()
ssl_context.check_hostname = False
ssl_context.verify_mode = ssl.CERT_NONE


def basic_auth(username, password):
    token = b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


transport = AIOHTTPTransport(
    url=HASURA_ENDPOINT,
    headers={"Authorization": basic_auth(BASIC_AUTH_USERNAME, BASIC_AUTH_PASSWORD)},
    ssl=ssl_context,
)

client = Client(transport=transport, fetch_schema_from_transport=True)

query = gql(
    """
query MyQuery {
  files_enriched {
    path
    magic_type
    hashes
    size
  }
}
"""
)

results = client.execute(query)

pprint(results["files_enriched"])
```

### Subscriptions

***TODO***