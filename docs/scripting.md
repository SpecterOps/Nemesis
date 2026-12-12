# Scripting

Scripts reach Nemesis the way the web interface does: the REST API under `/api` and the GraphQL API under
`/hasura/v1/graphql`, with your account and permissions. Run them wherever suits you: a terminal, your own Jupyter
or an editor's notebook, or a scheduled job. Nemesis doesn't run them for you.

## Before you start

**An API token.** In the web interface open **Settings > API tokens** and create one. A token acts as you, with your
current role and projects (see [authentication](authentication.md)). Keep it out of scripts and shell history: put it
in an environment variable.

```bash
export NEMESIS_URL=https://nemesis.example.com:7443
export NEMESIS_API_TOKEN=nem_...
```

A token limited to some projects works with the REST API only: GraphQL refuses it. For an unattended job, create a
service account (**Settings > Accounts**), give it only the projects it needs, and use its token.

**The certificate.** Nemesis uses its own certificate unless you gave it one. Point your client at it
(`infra/traefik/certs/server.crt` in the deployment's checkout) rather than turning verification off: without
verification, anyone on the network path can read the token.

**The project.** Projects are identified by their id (a UUID); the name is a label that can change. Find a
project's id by its name with `GET /api/projects?name=<name>` (case-insensitive). Without a project named, a request
reaches every project you can reach. To work in one, send its id in the `X-Nemesis-Project` header (a malformed id
is a 400); both APIs then read and write only that project.

## The REST API

The interactive reference is at `/api/docs` on your deployment (**Help > Nemesis API**). With
[httpx](https://www.python-httpx.org/):

```python
import json
import os

import httpx

nemesis = httpx.Client(
    base_url=f"{os.environ['NEMESIS_URL']}/api",
    headers={"Authorization": f"Bearer {os.environ['NEMESIS_API_TOKEN']}"},
    verify="server.crt",
    timeout=60,
)

# Who am I, and what may I do?
me = nemesis.get("/auth/me").raise_for_status().json()
print(me["username"], me["roles"], me["permissions"])

# The project's id, from its name
(project,) = nemesis.get("/projects", params={"name": "acme-2026"}).raise_for_status().json()

# Upload a file into it
with open("loot/unattend.xml", "rb") as f:
    metadata = {"agent_id": "my-script", "project_id": project["id"], "path": "C:/Windows/Panther/unattend.xml"}
    uploaded = nemesis.post("/files", files={"file": f}, data={"metadata": json.dumps(metadata)}).raise_for_status()
print(uploaded.json()["object_id"])
```

To upload whole folders or follow a folder for new files, use the [CLI](cli.md) instead of writing it yourself.

## The GraphQL API

Files, enrichments, findings and almost everything else the web interface shows come from GraphQL. Explore the
schema by introspection (or in Hasura's console, in the development environment). With
[gql](https://gql.readthedocs.io/) (`pip install "gql[requests]"`):

```python
import os

from gql import Client, gql
from gql.transport.requests import RequestsHTTPTransport

transport = RequestsHTTPTransport(
    url=f"{os.environ['NEMESIS_URL']}/hasura/v1/graphql",
    headers={
        "Authorization": f"Bearer {os.environ['NEMESIS_API_TOKEN']}",
        "X-Nemesis-Project": os.environ["NEMESIS_PROJECT_ID"],  # the project's id
    },
    verify="server.crt",
)
# Hasura rejects the includeDeprecated introspection argument that gql 4 sends by default
client = Client(
    transport=transport, fetch_schema_from_transport=True, introspection_args={"input_value_deprecation": False}
)

result = client.execute(
    gql("""
    query {
        files_enriched(limit: 10, order_by: {created_at: desc}) {
            object_id
            path
            magic_type
            size
            findingsByObjectId { finding_name category severity }
        }
    }
    """)
)
for f in result["files_enriched"]:
    print(f["path"], [x["finding_name"] for x in f["findingsByObjectId"]])
```

The results load straight into pandas (`pd.DataFrame(result["files_enriched"])`) for analysis and plots.

### Writing

GraphQL accepts the writes the web interface makes, each with the permission it needs (see [Hasura](hasura.md#access-model)).
Triage entries are recorded under your own username. For example, marking findings as false positives
(`findings:Triage`):

```python
findings = client.execute(
    gql("""
    query {
        findings(where: {finding_name: {_eq: "titus_secret"}}) { finding_id raw_data }
    }
    """)
)["findings"]

generic = [f["finding_id"] for f in findings if f["raw_data"].get("match", {}).get("rule_name") == "Generic Password"]

mutation = gql("""
    mutation Triage($objects: [findings_triage_history_insert_input!]!) {
        insert_findings_triage_history(objects: $objects) { affected_rows }
    }
""")
mutation.variable_values = {
    "objects": [{"finding_id": i, "automated": True, "value": "false_positive"} for i in generic]
}
print(client.execute(mutation)["insert_findings_triage_history"]["affected_rows"])
```

### Subscriptions

Subscriptions push new rows as they arrive. Over a websocket the token goes in the connection's `headers` payload
(`pip install "gql[websockets]"`):

```python
import os
import ssl

from gql import Client, gql
from gql.transport.websockets import WebsocketsTransport

url = os.environ["NEMESIS_URL"].replace("https://", "wss://") + "/hasura/v1/graphql"
transport = WebsocketsTransport(
    url=url,
    init_payload={"headers": {"Authorization": f"Bearer {os.environ['NEMESIS_API_TOKEN']}"}},
    ssl=ssl.create_default_context(cafile="server.crt"),
)

subscription = gql("""
    subscription {
        findings(order_by: {created_at: desc}, limit: 5) { finding_name severity created_at }
    }
""")

with Client(transport=transport) as session:
    for result in session.subscribe(subscription):
        print(result["findings"])
```

Hasura checks the token when the connection opens; the connection is closed when the token expires.

## When a request is refused

| Answer | Why |
|---|---|
| 401 | The token is missing, wrong, revoked or expired, or its owner is disabled. GraphQL also gives 401 for a token limited to projects. |
| 403 | Your role lacks the permission the route needs; the answer names it. |
| 404 on a file you know exists | It is in a project you can't reach, or not in the `X-Nemesis-Project` you named. |
| An empty GraphQL result | Same as above: rows outside your projects are filtered out rather than refused. |
