# Data Lifecycle

What Nemesis keeps, for how long, where it deletes it from, and what it can't vouch for. The mechanics of the
deletion are in [Housekeeping](housekeeping.md); who may see a project's data while it exists is in
[Users, Roles and Access](authentication.md).

## The guarantee

**Every piece of data Nemesis holds belongs to a project, and lives exactly as long as that project says.** Data has
no dates of its own.

| When | What happens to the project's data |
|------|-----------------------------------|
| Until the project's **end date** | It takes data and processes it. People with a grant on the project work with it. |
| From the end date to **end date + data retention** (default 90 days) | No new data. Only grants with retention access (Support's, the first administrator's global Lead grant, grants extended for it) can still read it. |
| At **end date + data retention** | Housekeeping deletes all of it from every store (below) and checks that nothing is left. |
| At **end date + 365 days** | Data classed as retained (anonymized or metadata only) is deleted the same way. Nothing is classed as retained yet. |

A project also has a **start date**, chosen when it is created (today unless another day is given) and changeable like the end date (it must stay before it). It is kept on record and changes nothing: access follows the grants, and a project takes data as soon as it exists. The date the project was created is recorded too. Neither that nor the 365 days of retained data can be changed, so a project's data retention is at most 365 days.

Moving the end date or a retention period moves the deletion with it, until the deletion has started. A project can
also be deleted at once (**Delete project data now**, typed confirmation). Once started, a deletion can't be stopped.

After the deletion only the project's **shell** stays: its name, dates, the history of its grants and the record of
the deletion (`project_expunge_runs`: stage, step, number of attempts, the kind of the last error, when it was
verified). No file name, count or message is kept. Nobody has access to the project any more; holders of
`projects:ViewAll` still see the shell under **Settings > Projects**, read-only.

### Where it is deleted from

| Store | How |
|-------|-----|
| Database tables | Every table holding project data names its project and is declared in `libs/common/common/data_registry.py`; its rows are deleted in batches. A test fails the build when a table isn't declared. |
| Object store (files, transforms) | Every object is stored under `<project id>/`. The prefix is emptied until two listings a minute apart find nothing, then the project's encryption key is destroyed (crypto-erasure, below). |
| Workflow state | Each service terminates and purges the project's workflows; leftover `dapr_state` rows are deleted. |
| Queues | The project's messages are removed from dead-letter queues and unconsumed queues; consumed queues must drain. Dead-lettered messages expire after 7 days in any case. |
| Temporary files | Each service deletes `/tmp/nemesis/<project id>/`; web-api deletes the project's processed containers. |

Work that was still running for the project can't put anything back: from the moment the deletion starts, the
database refuses every write of the project's rows and every new key for it, and the services drop its queued
messages unprocessed.

### Crypto-erasure

Each project's objects are encrypted by the object store with the project's own 256-bit key (S3 SSE-C). The key is
stored in the database wrapped with a key derived from `NEMESIS_SECRETS_KEY`, and is deleted with the project's data.
From then on any copy of the project's objects that survived (an object-store backup, snapshot or replica, blocks
not yet reclaimed) can't be decrypted.

### Verification

A deletion is recorded as done (`verified_at`) only when every declared store reports nothing of the project left.
A stage that fails is retried at every housekeeping run, resuming at the step it reached. One that has failed 12
runs in a row, or is more than a day past its date, is logged as an error (with the project's id) and shown to holders
of `system:Read` in a banner in the web interface (`GET /api/system/project-expunges`). Nothing is sent outside
Nemesis about it.

## Logs and traces

**Logs, traces and metrics may be kept as long as you like: they hold no sensitive data.** They never contain file
names, paths, host, user or domain names, project names, file content, extracted text, findings, secrets or
credentials. They identify things by their UUIDs (object, project, workflow, user ids); a project is named by its
`id`, never its name (find it under **Settings > Projects**, or `GET /api/projects`).

This holds at the default log levels. **Debug logging is for development only and may show sensitive data**: leave
`LOG_LEVEL` and the Dapr log levels at `INFO` or quieter on a deployment that holds real data, and discard the logs of
one that ran at `DEBUG`.

How that is kept:

| Where | What |
|-------|------|
| Python services | Log calls above debug level pass ids, counts and the class of an exception, never its message. The log setup (`common.logger`) redacts any field named like sensitive data (`path`, `file_name`, `project`, `username`, ...) from them and writes tracebacks without exception messages. A test (`libs/common/tests/test_log_call_sites.py`) fails the build when such a log call or a span attribute names sensitive data, formats an exception's text or dumps a whole object. |
| Go (titus-scanner) and C# (dotnet-service) | Log ids, counts, rule ids and error types; no paths, file names, matches or error text. |
| Traces (OpenTelemetry, Tempo) | Every span exporter drops URLs and query strings, SQL text, headers, exception messages and stack traces, status descriptions, and any long string; spans keep timings, routes, ids and counts. Dapr sidecars record no call parameters (`tracing.expandParams: false`). |
| LLM traces (Phoenix) | The agents instrument model calls without content (`include_content=False`, `include_binary_content=False`): Phoenix holds models, timings, token counts and ids, no prompts, responses or tool arguments. |
| LiteLLM | No prompts or responses in its spend logs (`store_prompts_in_spend_logs: false`), no rows for failed requests (`disable_error_logs: true`), none in its own logs (`turn_off_message_logging`, `redact_messages_in_exceptions`). |
| Traefik access log | Request headers (`Authorization`, cookies, `X-Nemesis-Project`) and the request path (query strings can name files) are dropped; the router, method, status and timings are kept. Downloads carry the object id only: the browser names the saved file itself. |
| frontend (nginx) | No access log. |
| Hasura | Only `startup` and `webhook-log`: query, HTTP and websocket logs carry GraphQL variables. |
| PostgreSQL | Errors without DETAIL (a failing row's values) and without the failing statement (`log_error_verbosity=terse`, `log_min_error_statement=panic`). |
| uvicorn (development) | Access log lines without query strings; a path segment after `/projects/` that isn't a project id is replaced by `{project}`. |

An end-to-end check, `tests/canary`, uploads files whose names, paths, content and secrets are unique markers, makes
processing and API calls fail with them, and searches every container's logs, Loki, Tempo, Phoenix and LiteLLM's
database for the markers.

Pub/sub messages, dead-letter queues and workflow state are data, not logs: they are deleted with the project.

## Your part: backups and disks

Nemesis ships no backup tooling, and can't delete what it doesn't hold:

- **Database backups and WAL archives** taken before a project's deletion still hold its rows, and its wrapped object
  key. Rotate them within the window you promise (for instance, keep backups no longer than the shortest retention
  you use). With such a backup and `NEMESIS_SECRETS_KEY`, the objects in an old object-store backup could be decrypted.
- **Object-store backups** are unreadable once the key is destroyed (above), as long as no database backup holding
  the key survives.
- **Disk residue** (freed blocks, files of a killed container) isn't overwritten. Put Nemesis's volumes on encrypted
  storage.

## What leaves Nemesis

Some features send project data out. Each is a switch, off by default in every new project (except alert notifications, which start on), and works only while it
is on for the deployment (**Settings > Tools**, `tools:ManageGlobal`) **and** in the project (the project's **Tools**
tab, `project:ManageTools`), and the project still holds its data:

| Switch | Sends | Checked by |
|--------|-------|------------|
| AI assistants (`assistants`) | File content, findings and questions to the configured LLM provider (via LiteLLM) | web-api and agents for every request; the automated triage loop for each finding |
| Alert notifications (`alerts`) | Finding names, categories and file paths to the alert destinations (the deployment's or the project's) | alerting, before each alert |
| Secret validation (`secret_validation`) | Secrets found in files, to the services they belong to (the validation APIs), when titus-scanner's `ENABLE_VALIDATION` is on too | file-enrichment, per file, in the message to titus-scanner |
| Connectors (`mcp_connectors`) | The chatbot's questions and what it read, to the outside MCP servers users connected | web-api and agents, per chat: all projects the chat reads must allow it |

**The MCP server** (`/api/mcp`, [docs](mcp.md)) is another way out, with no switch of its own beyond the tools'. An
outside AI client reads what its token's user may read (file content, findings, and with `credentials:ViewChromium`
recovered passwords and cookies), and usually passes it on to its own model provider. Nemesis can't see or limit where
the client sends it. To keep a project's data from leaving this way, don't grant access to it to the people or service
accounts whose tokens AI clients use, or switch the tools off in the project. The MCP server's records of its writes
(`mcp_actions`) belong to their project and are deleted with it; the call log holds ids and sizes only.

**Anything already sent out is outside this guarantee:** what an LLM provider, an alert channel, a validation API or
an outside MCP server or an MCP client received is theirs to keep or delete. So are the results of reads that span several projects
(the API and GraphQL answer them; Nemesis stores none), once an analyst or a script has taken them out of Nemesis.
The egress proxy logs the destination host of each outbound connection (for secret validation, a host may come from
the scanned data).

## Known limits

- Log scrubbing covers the fields and call sites Nemesis controls and what the canary checks. Text that a third-party
  component writes on its own (a library's error message, a sidecar's or the egress proxy's log line) can still
  carry data until it is found; the canary is how to find it.
- A database backup taken before a deletion still holds the deleted data; rotating backups is your duty. Disk-level
  residue needs encrypted volumes.
- Anything already sent to an LLM provider, an alert channel, a validation API or a connector, or read by an MCP
  client.
- Results of cross-project queries taken out of Nemesis by analysts or bots.
- A credential found inside a file's text is visible to whoever may read that file (through Files), whatever the
  Credentials tool says: tools are feature boundaries, not content boundaries.
