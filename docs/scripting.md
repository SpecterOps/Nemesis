# Scripting

Scripts reach Nemesis the way the web interface does: the REST API under `/api`, with your account and permissions.
Run them wherever suits you: a terminal, your own Jupyter or an editor's notebook, or a scheduled job. Nemesis doesn't run them for you.

## Before you start

**An API token.** In the web interface open **Settings > API tokens** and create one. A token acts as you, with your
current role and projects (see [authentication](authentication.md)). Keep it out of scripts and shell history: put it
in an environment variable.

```bash
export NEMESIS_URL=https://nemesis.example.com:7443
export NEMESIS_API_TOKEN=nem_...
```

A token can be limited to some of your projects. For an unattended job, create a service account
(**Settings > Accounts**), give it only the projects it needs, and use its token.

**The certificate.** Nemesis uses its own certificate unless you gave it one. Point your client at it
(`infra/traefik/certs/server.crt` in the deployment's checkout) rather than turning verification off: without
verification, anyone on the network path can read the token.

**The project.** Projects are identified by their id (a UUID); the name is a label that can change. Find a
project's id by its name with `GET /api/projects?name=<name>` (case-insensitive). Without a project named, a request
reaches every project you can reach. To work in one, send its id in the `X-Nemesis-Project` header (a malformed id
is a 400); the API then reads and writes only that project.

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

## The data API

Files, enrichments, findings and almost everything else the web interface shows come from the data routes under
`/api/data` (the **data** section of `/api/docs`). Each request runs under the database's row-level security: it
reads and writes only the rows of your projects where you hold the table's permission.

### Lists

These tables can be listed with a filter, a sort and a page: `files_enriched`, `findings`, `container_processing`,
`file_linkings`, `chromium_history`, `chromium_downloads`, `chromium_logins`, `chromium_cookies`,
`chromium_state_keys`, `chromium_chrome_keys`, `dpapi_masterkeys`, `dpapi_domain_backup_keys` and
`dpapi_system_credentials`. Their fields are the table's columns (`files_enriched` has `findings_count`, `null` unless
you hold `findings:List` in the file's project).

| Route | Answer |
|---|---|
| `POST /api/data/tables/{table}/rows` | `{"rows": [...]}`, and `"total"` with `"count": true` |
| `POST /api/data/tables/{table}/count` | `{"count": n}` |
| `POST /api/data/tables/{table}/summary` | One column's totals and most common values (`"column"`, `"top"`) |

The body takes:

- `where`: a filter. `_and` and `_or` take a list of filters, `_not` one. A field takes operators on its value:
  `_eq`, `_neq`, `_gt`, `_gte`, `_lt`, `_lte`, `_in`, `_nin`, `_is_null`, `_like`, `_ilike` (text) and `_contains`
  (lists of text). JSON fields can only be tested with `_is_null`. A few relations take a filter on the related
  rows and match when one of them does: `files_view_histories` on `files_enriched` (`username`, `timestamp`), and
  `findings_triage_history` on `findings` (the latest triage entry: `username`, `value`, `automated`, `action_id`).
- `order_by`: a list of `{field: direction}`, `asc` or `desc` (or `asc_nulls_first`, `desc_nulls_last`, ...). Rows
  are then sorted by the table's key, so pages are stable.
- `limit` (default 100, at most 2000) and `offset`.
- `columns`: the fields to return (default: every column).

An unknown table is a 404; an unknown field or operator, or a value that doesn't fit its field, is a 400 that names
it. Reusing the client from above:

```python
# The newest files, with their number of findings
files = (
    nemesis.post(
        "/data/tables/files_enriched/rows",
        json={
            "columns": ["object_id", "path", "magic_type", "size", "findings_count"],
            "order_by": [{"created_at": "desc"}],
            "limit": 10,
        },
    )
    .raise_for_status()
    .json()["rows"]
)

# Credentials and vulnerabilities of severity 7 or more, not yet triaged
findings = (
    nemesis.post(
        "/data/tables/findings/rows",
        json={
            "where": {
                "_and": [
                    {"severity": {"_gte": 7}},
                    {"category": {"_in": ["credential", "vulnerability"]}},
                    {"triage_value": {"_is_null": True}},
                ]
            },
            "columns": ["finding_id", "finding_name", "severity", "file_path"],
            "order_by": [{"severity": "desc"}, {"created_at": "desc"}],
            "limit": 500,
            "count": True,
        },
    )
    .raise_for_status()
    .json()
)
print(findings["total"], [f["finding_name"] for f in findings["rows"]])
```

The rows load straight into pandas (`pd.DataFrame(files)`) for analysis and plots.

The other data routes (a file with its enrichments, a finding, full-text search, Yara rules, ...) are listed in
`/api/docs`.

### Writing

The data routes accept the writes the web interface makes, each with the permission it needs in the row's project.
Triage entries are recorded under your own username. For example, marking findings as false positives
(`findings:Triage`, at most 5000 per request):

```python
findings = (
    nemesis.post(
        "/data/tables/findings/rows",
        json={"where": {"finding_name": {"_eq": "titus_secret"}}, "columns": ["finding_id", "raw_data"], "limit": 2000},
    )
    .raise_for_status()
    .json()["rows"]
)

generic = [f["finding_id"] for f in findings if f["raw_data"].get("match", {}).get("rule_name") == "Generic Password"]

if generic:
    triaged = nemesis.post(
        "/data/findings/triage",
        json={"entries": [{"finding_id": i, "value": "false_positive"} for i in generic]},
    ).raise_for_status()
    print(triaged.json()["affected_rows"])
```

The value is `true_positive`, `false_positive` or `needs_review`. If you may not triage one of the findings, the
request is refused with 403 and nothing is recorded.

### Following new data

`GET /api/data/changes` returns markers of the latest changes in your projects: the newest file's `created_at`
(`files`), the highest `finding_id` (`findings`), the latest triage entry and file view (`triage`, `views`), and the
number of containers being processed (`active_containers`). A script can ask for it on a timer:

```python
import time

last = nemesis.get("/data/changes").raise_for_status().json()["findings"] or 0
while True:
    time.sleep(10)
    newest = nemesis.get("/data/changes").raise_for_status().json()["findings"] or 0
    if newest > last:
        new = (
            nemesis.post(
                "/data/tables/findings/rows",
                json={
                    "where": {"finding_id": {"_gt": last}},
                    "columns": ["finding_id", "finding_name", "severity", "created_at"],
                    "order_by": [{"finding_id": "asc"}],
                    "limit": 2000,
                },
            )
            .raise_for_status()
            .json()["rows"]
        )
        print(new)
        last = max([last, *(f["finding_id"] for f in new)])
```

`GET /api/data/changes/stream` sends the same markers as they move, without asking: a
[server-sent event](https://developer.mozilla.org/en-US/docs/Web/API/Server-sent_events) stream with a `changes` event
when it opens and one each time a marker has moved for you (at most one a second). The web interface reloads what it
shows from it. The stream ends when your access does or the server restarts: connect again.

```python
import json

with nemesis.stream("GET", "/data/changes/stream", timeout=None) as stream:
    for line in stream.iter_lines():
        if line.startswith("data:"):
            print(json.loads(line[5:]))  # {"files": ..., "findings": ..., "triage": ..., ...}
```

## When a request is refused

| Answer | Why |
|---|---|
| 400 | A malformed `X-Nemesis-Project`, or a data filter, sort or page the table doesn't allow; the answer says which. |
| 401 | The token is missing, wrong, revoked or expired, or its owner is disabled. |
| 403 | Your role lacks the permission the route needs; the answer names it. |
| 404 on a file you know exists | It is in a project you can't reach, or not in the `X-Nemesis-Project` you named. |
| An empty list from `/api/data` | Same as above: rows outside your projects are filtered out rather than refused. |
