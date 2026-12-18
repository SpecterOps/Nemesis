# Housekeeping

The [housekeeping](https://github.com/SpecterOps/Nemesis/tree/main/projects/housekeeping/) service deletes the data of projects whose retention has ended.

What is guaranteed, what logs and traces may hold, your part (backups, disks) and what is outside the guarantee (data sent to an LLM provider, alert channels, validation APIs or connectors) are in [Data Lifecycle](data_lifecycle.md). This page is how the deletion works.

Data has no expiration of its own: a file, and everything derived from it, lives as long as its project. A project has an end date and two retention periods, set when it is created under **Settings > Projects** and changeable until its data is deleted:

| Value | Meaning | Default |
|-------|---------|---------|
| End date | The project takes no new data from this date. Its data stays readable. | set per project |
| Data retention | Days after the end date that the project's data is kept, at most 365. | `DEFAULT_RAW_RETENTION_DAYS` (90) |
| Retained-data retention | Days after the end date that data classed as retained (anonymized or metadata only) is kept. Nothing is classed as retained yet. | always 365, not a setting |

The `default` project of a new deployment ends 90 days after the deployment was created.

## What a project goes through

| Phase | When | What happens |
|-------|------|--------------|
| `active` | until the end date | Data is accepted and processed. |
| `retention` | end date + data retention | Uploads are refused (409). Data stays readable. |
| `expunging_raw` | retention over, or **Delete project data now** | Housekeeping deletes the project's stored files, transforms and database rows. |
| `raw_expunged` | a run found nothing left | Only retained data remains. |
| `expunging_retained`, then `expunged` | end date + retained-data retention | The rest is deleted. The project itself stays, with its name, dates, grants and access history. |

Moving the end date or a retention period moves the deletion with it, in either direction, as long as the project is `active` or in `retention`. Dates that are already past delete the data at the next run, so the change asks for the project's name. Once deletion has started it can't be stopped or undone.

The web interface warns in a banner from 14 days before a project's end date and before its data is deleted.

## How a project's data is deleted

Housekeeping deletes a claimed project in steps, one project at a time (a database lock keeps two runs off the same project):

| Step | What happens |
|------|--------------|
| `cancel_workflows` | Each service that runs workflows (web-api, file-enrichment, document-conversion, decompiler-service) terminates and purges the project's workflows, and the agents service (when the LLM services are on) cancels the project's queued and running agent runs and batches. Then any workflow state left in `dapr_state` is deleted. |
| `queues` | The project's messages are removed from the dead-letter queues and from any queue nobody consumes. A queue that has consumers must be seen empty, so the messages already in it are acknowledged unprocessed. |
| `rows` | The project's rows are deleted from every table that holds project data. |
| `objects` | Everything under the project's prefix in the object store is deleted, until two listings a minute apart find nothing. |
| `key` | The project's object key is destroyed (below). |
| `scratch` | Each service deletes the project's temporary files (`/tmp/nemesis/<project id>/`), and folder-watcher the project's processed containers and claims in the mounted-containers folder. titus-scanner and dotnet-service delete a job's files when it ends and all of theirs when they start. |
| `verify` | Every table and every other store (objects, workflow state, queues, scratch files) is checked for anything of the project. |

Every step can be run again safely. A step that can't finish stops the run, and the next run resumes at that step; `project_expunge_runs` keeps the step reached, the number of attempts and, for a failed run, only the kind of error. A stage is recorded as finished (`verified_at`) only when the last step finds nothing of the project anywhere. An expunge that has failed 12 runs, or is a day past due (whether or not it has started), is logged as an error with the project's id and shown to holders of `system:Read` in a banner in the web interface (`GET /api/system/project-expunges`). No alert is sent out.

## Agent runs, MCP actions and agent spend

Agent runs, batches of runs and MCP actions are project data: they are deleted with their project, whatever their state, and a run about a file or finding goes with it. Until then, housekeeping trims them at every run:

- **Agent runs** about no file or finding (a run on a source, on text or of a report) are deleted `DEFAULT_EXPIRATION_DAYS` (100) after they finished; queued and running ones are never trimmed. A batch of runs is deleted when it has no runs left, or when it is that old and nothing in it is still to run; its remaining runs are kept and follow their own rule.
- **Chats** (the Chat page) and the agent runs of their turns are deleted `CHAT_RETENTION_DAYS` (90) after the chat's last message. A chat with a turn in progress is kept. `0` keeps chats until the project's data is deleted.
- **MCP actions** lose their content (arguments, summary, note, result, error) `DEFAULT_EXPIRATION_DAYS` after they were decided, and keep the record of who asked, the tool, the outcome and the times ([details](mcp.md#approving-and-rejecting)).
- **Agent spend** (what each agent cost, for its budget) names no project and holds no content. It is kept as long as the longest agent budget period, and at least 30 days.

Deleting the data of every project (`POST /trigger-cleanup` with `{"all": true}`, the deployment reset) deletes every run, batch and action too. It keeps the agents' definitions and their spend, so that a reset does not reset the agents' budgets.

## Stored files are encrypted per project

Each project's files are encrypted in the object store with the project's own 256-bit key (S3 SSE-C). The key is kept in the database (`project_keys`), encrypted with a key derived from `NEMESIS_SECRETS_KEY`, and only web-api can decrypt it; the other services ask web-api for it through Dapr. A project that is no longer `active` gets no new key and accepts no new uploads. Deleting the project's data destroys its key; what that does and doesn't cover (backups, write-ahead logs, disk residue) is in [Data Lifecycle](data_lifecycle.md#crypto-erasure).

## What makes the deletion complete

- **Every row names its project.** Each table that holds project data has a `project_id` column. Rows that describe a file or a finding (enrichments, transforms, findings, triage history, extracted text, feedback, view history) take it from that file or finding in the database, whatever the writer sent.
- **Every table is declared.** `libs/common/common/data_registry.py` lists each table as project data, as part of what stays of a project (its name, dates, grants, access history and deletion record), or as belonging to the deployment. Housekeeping deletes from that list, and a test fails when the schema has a table the list doesn't.
- **A claimed project takes no more data.** From the moment deletion starts, the database refuses every insert and update of the project's rows and a new key for it, so processing that was still running can't put back what was deleted. The services acknowledge that project's queued messages without working on them.
- **Every message names its project.** Each pub/sub message carries `project_id`, so a project's queued messages can be told apart and removed; a test fails when a message type doesn't. Dead-lettered messages are dropped after 7 days in any case.
- **Every store is declared.** The data registry also lists the stores outside the tables (objects, workflow state, queues, scratch files), and a test fails when housekeeping can't check one of them.

## Knowing that cleanup runs

Retention and project deletion happen only while cleanup keeps running, so its health is recorded and checked:

- **One run at a time.** Each run takes a database lock first. With several housekeeping replicas, or during a rolling update, only one runs; a scheduled run that finds another in progress skips its turn, and a full wipe waits for it. The lock is a session advisory lock, so on Kubernetes housekeeping connects to PostgreSQL directly, not through PgBouncer's transaction pooling.
- **Every run is recorded.** The table `housekeeping_status` holds when the last run started, succeeded and failed (with the kind of error, never its message). Housekeeping creates the row when it starts, so a cleanup that never succeeds is noticed too.
- **Stale after three intervals.** Cleanup counts as stalled once its last success is older than three of `CLEANUP_SCHEDULE`'s longest intervals plus an hour: 75 minutes on the default schedule. Each replica works this out from its own schedule; the alert uses the largest. An hour of slack lets a run that deletes a large project finish.
- **Where it shows.** `GET /cleanup-status` and the `/metrics` gauges `nemesis_housekeeping_cleanup_age_seconds` and `nemesis_housekeeping_cleanup_stale_after_seconds` report it. With monitoring on, Prometheus raises `NemesisCleanupStalled`, or `NemesisCleanupStatusMissing` when housekeeping can't be scraped or can't read its status (`infra/prometheus/alerts.yml`; connect an Alertmanager to be notified). `k8s/scripts/verify.sh` fails on a stalled cleanup.

A project whose own deletion keeps failing, or is a day late, is reported separately (to holders of `system:Read` in the web interface).

## Configuration

- `CLEANUP_SCHEDULE`: Cron expression for the cleanup schedule (default: `*/5 * * * *`, every five minutes)
- `DEFAULT_EXPIRATION_DAYS`: Days an agent run about no file or finding, and the content of a decided MCP action, are kept after they ended (default: `100`)
- `CHAT_RETENTION_DAYS`: Days a chat, and the agent runs of its turns, are kept after its last message; `0` keeps them until the project's data is deleted (default: `90`)
- `LOG_LEVEL`: Set the logging level (default: `INFO`)

`DEFAULT_RAW_RETENTION_DAYS` is web-api's setting: it fills in a new project's data retention when none is given.

## Endpoints

- `GET /healthz`: Health check endpoint for Docker healthcheck
- `GET /`: Service information
- `GET /cleanup-status`: Whether cleanup runs on schedule (see [Knowing that cleanup runs](#knowing-that-cleanup-runs)); 503 when the status can't be read
- `GET /metrics`: Prometheus metrics, the cleanup's freshness among them
- `POST /trigger-cleanup`: Run the cleanup now. Internal: only housekeeping's own Dapr sidecar may call it (its app token, `HOUSEKEEPING_APP_API_TOKEN`), and the sidecar admits only web-api, which requires `system:Reset`. `{"all": true}` deletes the data of every project (the reset under **Settings > Data**, `POST /api/system/cleanup`).

Through web-api:

- `PATCH /api/projects/{project_id}`: change `ends_at`, `raw_retention_days` (`confirm_name` when the dates are already past)
- `POST /api/projects/{project_id}/expunge`: delete the project's data at the next run, whatever its dates (`confirm_name` required)
