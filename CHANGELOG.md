# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Prometheus alerts when housekeeping's cleanup has stalled or its status can't be read (`infra/prometheus/alerts.yml`); housekeeping serves the cleanup's freshness at `/metrics` and `/cleanup-status`, judged by each replica's own `CLEANUP_SCHEDULE`, and `k8s/scripts/verify.sh` checks it
- An agent whose approval queue is full (`MCP_MAX_PENDING_ACTIONS` writes waiting, the setting web-api enforces, now also passed to the agents service) starts no new run until the queue is below the cap; its runs stay queued, and the agents API (`status.held_reason`) and the `nemesis_agent_paused_info` metric (reason `approval_queue`) show it; new database function `agents.waiting_action_counts()` ([docs](docs/agents.md#the-agent-runtime))
- Agent run metrics for Prometheus (`GET /metrics` on the agents service, scraped with `--monitoring` and `--llm`; Helm: `monitoring.enabled` and `llm.enabled`): runs queued and running per agent, paused agents and why (breaker, budget, manual), the global pause, and runs finished by outcome, trigger type and failure class, with a **Nemesis Agents** Grafana dashboard ([docs](docs/agents.md#metrics))
- Settings > Agents: a table of the agents, and a page per agent (`/settings/agents/<name>`, `/settings/agents/new`) with tabs for the overview, basics, prompt (large editors with the placeholders beside them), tools with read/write marks and the effective write policy, triggers with file trigger checks and a match preview, limits and budget, and the JSON as an advanced tab; a test run of the draft that runs no write without approval and shows the run's output as it ends; new agents can start from a copy of an existing one
- Agent test runs: `POST /agents/test-runs` runs a draft definition once, unsaved, as the editor (`settings:Manage` plus what a start of the draft needs), as the agent would run except that no write runs without approval (`auto` becomes `approve`, `deny` stays); a test run (`trigger_type` `test`) counts toward no trigger dedupe, hourly cap, breaker or failure rate, and its spend counts under the agent's name ([docs](docs/agents.md#test-runs))
- Agents' `file` trigger: one run per file that matches its `mime_types`, `extensions` or `tags` (one is required) and `has_findings`, after the file's enrichment finished, as the service account, only for files that arrived since the trigger was added, changed or the agent enabled again (new nullable column `agent_definitions.file_trigger_since`); `POST /agents/file-trigger-preview` counts what it would have matched in the last 24 hours and 7 days ([docs](docs/agents.md#triggers))
- MCP Actions page shows the agent run's tool calls ("What the agent did") in the details of an action an agent queued
- Chats kept on the server (`/api/chat/sessions`): a user's own chats, each in one project, answered by the built-in, read-only `chatbot` agent through the MCP read tools, one agent run per message (`trigger_type` `chat`, seen only by its user), streamed as server-sent events with token and cost usage after each model request; new tables `chat_sessions` and `chat_messages` ([docs](docs/chatbot.md#chats-the-chat-api))
- Chatbot page on the stored chats: a list of your chats in the project (open, delete, new), the chat in the address (`/chatbot/<id>`), tool lines in answers, a token and cost bar that warns from 60% of the context limit and offers a new chat or one from a summary when it is full, a note when connector tools are withheld, and an "Ask the chatbot" button on the file page and in a finding's details that opens a chat about it; the chatbot's context limit is on its Limits tab in Settings > Agents
- A chat withholds the user's connector tools once it reads content from files or findings, for the rest of the chat and in a chat started from its summary ([docs](docs/chatbot.md#connector-tools-are-withheld-after-reading-files))
- The chatbot's `max_context_tokens` limit (default: the model's input limit from LiteLLM, else `CHAT_DEFAULT_CONTEXT_TOKENS`): a chat that reached it takes no more messages (`409 context_full`); start a new chat, or one from a summary of it
- `CHAT_DEFAULT_CONTEXT_TOKENS` (default 250000; `[llm] chat_default_context_tokens`; Helm `llm.agents.env.chatDefaultContextTokens`): a chat's context limit when the chatbot's definition sets none and the LiteLLM gateway reports no input limit for its model; the chatbot's Limits tab shows the limit in effect ([docs](docs/chatbot.md#how-long-a-chat-may-get))
- `GET /api/chat/sessions/{id}` says whether a message is still being answered (`turn_running`), and a chat opened from a file or finding keeps its name (`context.label`), so the Chatbot page shows "Answering..." and the answer after a reload, and names the file or finding in its header
- `CHAT_RETENTION_DAYS` (default 90; `0` keeps chats): housekeeping deletes chats, and the agent runs of their turns, that long after their last message ([docs](docs/housekeeping.md))
- CLI is a pip package, `specterops-nemesis` (Python 3.13+), with one `nemesis` command
- `nemesis start/stop/clean/status/logs` replace `tools/nemesis-ctl.sh`, with `--wait` and CPU-sized file-enrichment replicas
- `start`, `stop` and `clean` (CLI and `nemesis-ctl.sh`) take service names to act on only those and their Dapr sidecars, e.g. `start prod --build frontend`
- `nemesis init` deploys prod without a repo checkout ([docs](projects/cli/README.md#deploying-without-a-checkout))
- `nemesis.toml` holds every setting (no `.env` editing) and `nemesis config init/show`
- Release-tagged images (`vX.Y.Z`); `nemesis init` pins them
- CLI support for macOS
- Connectors find `settings_<connector>.yaml` without `--config`; `--showconfig` prints an example
- Connector `agent_id` to tell C2 instances apart (#111, #112 by @IC3-512)
- CA file option for every CLI command and connector; `-k` for `--ignore-cert-errors`
- Decompiler service: decompile PEs with [kuna](https://github.com/noelo-Lab/kuna), PDBs from symbol stores managed in Settings; a failed run's log opens in a tab on the file page
- Egress proxy ([VEY](https://github.com/VEY-OSS/vey)) as the only route to the internet, with per-role allowlists ([docs](docs/network.md))
- Configurable time and memory limits for modules and parsers ([docs](docs/enrichment_configuration.md#module-timeouts-and-parser-limits))
- End-to-end tracing of file deliveries
- Original file times and ownership are kept
- Warnings for old or misspelled Nemesis env vars
- Parsers: .NET, PE signatures/TLS/exports, more certificate formats and private keys, KeePass 1.x, `unattend.xml`, more GPP files, EVTX scheduled-task events, encrypted archive members
- Parser: mRemoteNG `confCons.xml` connections, decrypting AES-GCM and legacy (pre-1.75) AES-CBC passwords with the default master password, including fully encrypted files (custom-password, DPAPI and other-cipher files are detected and flagged)
- DPAPI masterkeys are verified; conflicting keys become findings
- UI: server-side paging for Files, Findings, Chromium and DPAPI; shared data table; low-storage warning; queue health on the dashboard
- `YARA_MAX_MATCHES_PER_PATTERN` (default 10000)
- The Yara page marks rules that don't compile, with the error, and filters them
- Helm: NetworkPolicies, a ServiceAccount per app, `fileEnrichment.extraEnv`
- User accounts with sign-in; system roles and project roles, both held through grants to accounts or groups, seeded under five shared names (Operator, Manager, Pm, Support, Admin; Lead in projects) that can't be changed, plus custom roles of both kinds ([docs](docs/authentication.md))
- Administrators never choose a password: a new local account or a reset gets a generated one, shown once to copy, which its user must replace at their next sign-in (`POST /api/users/{user_id}/password`)
- Projects with grants: an account or group holds a project role in a project, or in every project (global access grants), from a start to an end date (never past the project's end, or its retention with retention access) and optionally into retention; a user sees only the data their grants give, in the UI, the API and GraphQL
- A project's access history: every grant given, changed, revoked or removed, kept after its data is deleted; holders of `projects:ViewAll` still see such a project, its grants and history, read-only (`GET /api/projects?include_closed=true`)
- `projects:ViewAll` (Admin, Support, Pm, Manager): every project's description, dates, members, tools and history, read-only, without its data
- Deleting a project's data, now or by bringing its dates forward, needs `project:DeleteData` (Lead); `project:ManageDates` changes the dates otherwise
- Projects are identified by their id everywhere (database, APIs, `X-Nemesis-Project`, messages, URLs); the name is a label that can be changed (`PATCH /api/projects/{project_id}`), and the CLI, connectors and container drop folders still accept a name (`GET /api/projects?name=`); the `default` project's id is random, made when Nemesis is first installed
- Each project has a page under Settings › Projects (`/settings/projects/<project id>`), with an address for each tab, and a Make active project button
- Settings › Roles lists who holds a role and in which project, or in every project (`GET /api/roles/{role_id}/grants`)
- System grants under Settings › Global access grants › System (`/api/system-access`, `users:Manage`): dated, revoked rather than deleted, with their own history; only roles within the giver's permissions, never to their own account ([docs](docs/authentication.md#system-grants))
- Settings › Global access grants, with Project (global access grants) and System tabs; granting access picks accounts and groups, several at once, then the role, from searchable lists with each role's description and its permissions a click away
- Search boxes on the settings lists: projects, accounts, groups and their members, roles and their holders, access grants, API tokens
- Each group has a page under Settings › Groups (`/settings/groups/<group id>`) for its details and members; members are listed with their email
- Groups, optionally following identity provider groups at sign-in
- Tools switched on or off for the deployment and per project (File Triage: files, findings, credentials, reports, AI assistants, YARA rules); the AI assistants start off in new projects
- File content needs `files:View`; saving a file (`download=true`) also `files:Download`
- AI report synthesis is refused (`409 assistants_off`) while the AI assistants are off in a project the report reads
- A file's findings count shows in GraphQL only to those who may list the project's findings
- `GET /users/{user_id}/projects` lists the projects an account reaches, for its tokens' project choices
- Projects have a start and an end date, both changeable until the data is being deleted, and a data retention (`DEFAULT_RAW_RETENTION_DAYS`); a project's data is deleted when its retention ends, or at once with **Delete project data now** ([docs](docs/housekeeping.md))
- Banners warn before the active project ends and before its data is deleted
- Once a project's data is being deleted the database refuses new data for it, and its queued files are acknowledged without processing
- A project's deletion also reaches its queued messages, running workflows and scratch files, resumes where a failed run stopped, and is recorded only when no table or store holds anything of the project
- A `default` project in a new deployment; the web interface works in one active project at a time (chosen on the Dashboard), and every page, the chatbot included, shows only its data; a link to a file in another project offers to switch
- The web interface fits phones and tablets: a slide-out menu, tables that scroll sideways and wrapping toolbars
- Single sign-on with any OpenID Connect provider; groups can follow the provider's groups and hold grants; a development Keycloak in `infra/keycloak`
- Accounts made beforehand for single sign-on users: the first sign-in with the account's email address, verified by the provider, takes it ([docs](docs/authentication.md))
- A local account can be moved to single sign-on, and `OIDC_DEFAULT_ROLE` grants users created at their first sign-in a system role, holding at most an Operator's permissions and `projects:Create`; web-api logs an error at start when it names a role sign-ins would be refused for
- API tokens (optionally limited to projects) and service accounts for the CLI, C2 connectors and scripts
- At a terminal, `submit` and `monitor` offer to sign in through the browser when there is no working sign-in or token
- `submit` and `monitor` slow their uploads after a 429 (Too Many Requests) and log each one as info
- Optional acceptance of access tokens issued by the identity provider (`OIDC_ACCEPT_ACCESS_TOKENS`)
- Connectors: the chatbot can use outside MCP servers as the asking user (OAuth or a pasted token)
- [Scripting](docs/scripting.md) docs: the REST and GraphQL APIs from your own code with an API token
- Grafana searches traces (Explore, Tempo data source); **Help > Grafana Dashboard > Traces**
- Docker Compose: the Dapr sidecars and Scheduler use mTLS, each sidecar with a certificate for its own app ID only (Sentry, per-deployment CA and tokens in `infra/dapr/pki`); no app may operate on another app's workflows (Compose and Helm); each app may be invoked only by its callers; web-api's sidecar token is its own secret, `DAPR_APP_API_TOKEN` ([docs](docs/network.md#dapr-sidecar-identities))
- Each service has its own S3 identity in the bundled SeaweedFS, allowed only what it does on the bucket; SeaweedFS serves only S3 and metrics on the network ([docs](docs/network.md#object-store-identities))
- External integrations, switched like tools: alert notifications, secret validation and connectors (all off in new projects); each sends a project's data out only while on for the deployment and in the project ([docs](docs/data_lifecycle.md#what-leaves-nemesis))
- A project's finding alerts can go to its own destination, write-only, through the providers and servers the deployment allows (`PROJECT_ALERT_PROVIDERS`, `PROJECT_ALERT_SERVERS`) ([docs](docs/alerting.md#project-alert-destinations))
- Each project chooses which findings it alerts on (minimum severity, categories, file path patterns, LLM triage values) in its **Tools** tab, beside where its alerts go, with `project:ManageTools` ([docs](docs/alerting.md#alerting-configuration))
- Where the deployment's finding alerts and file feedback go is set under **Settings > Alerts**, write-only, with any supported provider; the destination forms say what to enter in each field, with examples, and Slack legacy incoming webhooks can pick their channel ([docs](docs/alerting.md#enabling-alerting))
- Holders of `system:Read` see a banner when a project's data deletion keeps failing or is a day overdue (`GET /system/project-expunges`); a long list collapses to its first few; snooze (1, 4 or 24 hours) or dismiss it for the tab, as the low-storage warning, until another deletion is late
- [Data Lifecycle](docs/data_lifecycle.md) docs: what is deleted, when and from where, what logs may hold, backups, and what leaves Nemesis
- MCP server at `/api/mcp` for outside AI clients, under the caller's grants, permissions and tool switches: read tools over files, content, findings and extracted browser data; `read_file` also reads raw bytes (`hex`, `base64`, `strings`) and zip members (`MCP_MAX_ZIP_BYTES`); DPAPI key counts, a decompilers reference topic and three prompts ([docs](docs/mcp.md))
- MCP write tools (with `MCP_ENABLE_WRITE_TOOLS` on), each acting in one project and needing its permission there: `triage_finding` (`findings:Triage`; `true_positive`, `false_positive`, `needs_review` or `not_triaged`), `create_finding` (`findings:Create`), `tag_file` (`files:Tag`), `add_transform` (`files:AddTransform`; text inline or by one upload to `PUT /api/transform-uploads/{token}`), `run_enrichment` and `start_decompile` (`files:RunEnrichment`), `submit_dpapi_credential` (`credentials:SubmitDpapi`); `get_action` follows the work they start ([docs](docs/mcp.md#write-tools))
- MCP approval queue: each write is recorded as an action (`mcp_actions`, deleted with its project) that runs at once, waits for approval or is refused per `MCP_EXTERNAL_WRITE_POLICY`; `MCP_ACTION_TTL_HOURS`, `MCP_MAX_PENDING_ACTIONS`; `/api/mcp-actions` routes and an MCP Actions page to approve and reject (`mcp:ApproveActions` in the action's project; browser sign-in only); an `mcp_action_decided` event on the `mcp` pub/sub component ([docs](docs/mcp.md#write-tools-and-approval))
- New `mcp` tool in File Triage with `mcp:ApproveActions` (Lead, Operator); `findings:Create` and `files:AddTransform` for Lead and Operator
- Agent runtime tables: `agent_definitions`, `agent_spend` and `agent_global_pause`, and `agent_runs` and `agent_batches`, which belong to a project by ID (`project_id`) and are deleted with it (all owner only: no API or GraphQL access); `mcp_actions.agent_run_id` references `agent_runs` and is cleared when the run is deleted; housekeeping deletes runs about no file or finding and empty or old batches `DEFAULT_EXPIRATION_DAYS` after they ended, and trims spend to the longest agent budget period (at least 30 days)
- Seeded project role **Agent** (`files:List`, `files:View`, `findings:List`, `findings:View`, `findings:Triage`, `findings:Create`, `files:Tag`, `files:AddTransform`, `assistants:RunTriage`), given once, at the first start, to the agents' service account `triage-agent` through a global access grant; an administrator can revoke it and grant the role per project instead ([docs](docs/authentication.md#the-agents-service-account))
- Agent runtime settings: the global pause `AGENTS_PAUSED`, `AGENTS_MAX_CONCURRENT_RUNS`, `AGENT_MAX_DEPTH`, `AGENT_MAX_BATCH_SIZE`; each agent's default limits `AGENT_MAX_ATTEMPTS`, `AGENT_SINGLE_SHOT_MAX_REQUESTS`, `AGENT_SINGLE_SHOT_TIMEOUT_SECONDS`, `AGENT_TOOL_LOOP_MAX_REQUESTS`, `AGENT_TOOL_LOOP_MAX_TOOL_CALLS`, `AGENT_TOOL_LOOP_TIMEOUT_SECONDS`, `AGENT_MAX_TOTAL_TOKENS`, `AGENT_MAX_CONCURRENT_RUNS`, `AGENT_MAX_RUNS_PER_HOUR` and budget `AGENT_MAX_BUDGET` per `AGENT_BUDGET_DURATION`; the breaker `AGENT_BREAKER_THRESHOLD`; the run queue's `AGENT_LEASE_SECONDS` and `AGENT_SHUTDOWN_GRACE_SECONDS`; and `AGENT_LITELLM_KEY_MODE` (a LiteLLM key per agent, or one key with budgets kept from recorded spend). All in `nemesis.toml` `[llm]`, `env.example` and the Helm values, with defaults ([docs](docs/agents.md#the-agent-runtime))
- Agent runtime: every agent run is queued and recorded in `agent_runs` (status, attempts, usage, error); a run is checked against its principal's access before anything is read, files and findings reach the model in untrusted-data fields under a fixed preamble, long input can be split into pieces (`chunking`), a LiteLLM budget refusal is never retried, and finding triggers queue runs for the findings of the projects where the agent's service account holds `assistants:RunTriage` ([docs](docs/agents.md#how-a-run-is-built)). `agent_definitions` gains the optional `transform_type` and `transform_title` columns
- Agents control API ([docs](docs/agents.md#controlling-the-agents)): `GET/POST /agents/definitions`, `GET/PUT/DELETE /agents/definitions/{name}` (with effective limits, budget and write policy, status, spend per agent and the recent failure rate), `POST /agents/definitions/{name}/reset` and `/resume`, the global pause switch `GET/PUT /agents/pause` (shared by every replica; it or `AGENTS_PAUSED` pauses every agent; new owner-only table `agent_global_pause`), `POST /agents/{name}/runs` (any agent, with the input its kind takes, optionally waiting up to 60 s for the output), `GET /agent-runs`, `GET /agent-runs/{id}`, `POST /agent-runs/{id}/cancel` and `/rerun`. Reading needs `assistants:RunAnalysis` or `assistants:RunTriage` (definitions and the pause also open with `settings:Manage`), changing `settings:Manage` (naming an agent's service account also `users:Manage`); a run is started, cancelled or re-run with its agent's `run_permission` in the run's project (`assistants:RunAnalysis` unless the definition says otherwise), and seen by those who hold it there
- Agent batches ([docs](docs/agents.md#batches)): `POST /agents/{name}/batches` runs a file or finding agent on everything in the caller's project (the active one) that a selection matches (the trigger words plus source, path prefix and triage values, or explicit ids), as the caller and only on what they can see; `dry_run` previews the counts and the worst-case spend (priced from LiteLLM when its admin key is set), items the agent already succeeded on are skipped unless `rerun`, and more than `AGENT_MAX_BATCH_SIZE` runs is refused. `GET /agent-batches`, `GET /agent-batches/{id}` (status `running`, `completed`, `cancelled` or `stopped` while the agent is paused, progress per run status, the first failures) and `POST /agent-batches/{id}/cancel`. Batch runs queue behind triage and are exempt from `max_runs_per_hour`
- UI for the agents ([docs](docs/agents.md#agent-settings)): Settings > Agents shows each agent's status, runs, failure rate and spend, edits its definition (JSON), resets, resumes and deletes agents, and has the global pause switch with a banner that names the source; a new **Agent Runs** page lists runs (filters, paging) and shows a run's output, error, usage and tool calls with cancel and run again
- Agent runs can authenticate to the MCP server (`/api/mcp`) with a delegated token the agents service mints per run attempt (audience `web-api`, limited to the run's project, lasting the run's timeout plus two minutes); web-api accepts it on the MCP route only, and only while the run is running, its agent enabled and not paused, agents not paused globally and the AI assistants on in the run's project (a 403 names the reason otherwise). New nullable column `auth.delegated_tokens.agent_run_id`, deleted with its run. The agents service reaches `web-api:8000` directly (Helm NetworkPolicy) ([docs](docs/mcp.md#agent-runs))
- The MCP server applies each agent's definition to its runs' calls: a run sees and may call only the tools in its `toolsets` allowlist that its principal holds the permission for, and its writes follow its `write_policy` (`deny` tools are not listed) after the untrusted-read rule, computed by the same code the agents service shows the policy with; read at every call, so edits apply to running runs. An agent's findings and transforms are written under `agent:<name>`, and its queued writes count per agent against `MCP_MAX_PENDING_ACTIONS` ([docs](docs/mcp.md#agent-runs))
- Agents with MCP `toolsets` call web-api's MCP server: each attempt mints its token, the model is offered the allowlisted tools the server lists (others are named in the run's usage), and every call is recorded in order in the run's `tool_calls` (masked arguments, the ids it names, result size, a write's status and `action_id`, or its error). A queued write is a success; tool errors go back to the model and count toward `max_tool_calls`; the token refused mid-run ends the run as `tool` (or stops it silently if it was cancelled), the server unreachable as `transient` (but as `tool`, not retried, once the attempt has made a write, so a retry never repeats one), a full approval queue as `limit`; a retried run keeps every attempt's calls, each marked with its `attempt`. `NEMESIS_MCP_URL` (default `http://web-api:8000/mcp`) ([docs](docs/agents.md#how-a-run-is-built))
- MCP `run_agent` (with the `--llm` profile; registered when the LLM services are configured, an error saying so when the agents service is down): starts an agent run acting as the caller (never the approver), in the file's or finding's project or the caller's working project, with the agents service's checks (`assistants:RunAnalysis` for the tool, the agent's `run_permission` and what its writes need); waits up to `wait_seconds` (at most 45; never for an agent run's call, which follows up with `get_action`) for the output, returned as untrusted data; waits for approval by default for outside clients, and counts as a content tool for agents' untrusted-read rule. An agent run's call starts a child run (`parent_run_id` from the run's own token, `depth` + 1, refused at `AGENT_MAX_DEPTH`; an approved call may start it after the parent ended, checked through the new function `agents.approved_run_agent_action`). The `agents` reference topic (`nemesis://agents`; `GET /agents/available` on the agents service) lists the enabled agents, their input and where the caller may run them, and `get_action` shows the run's status, usage, output or error and the writes it made ([docs](docs/mcp.md#run_agent))
- UI for agent batches ([docs](docs/agents.md#batches)): **Run agent on...** from the picked rows of the Files and Findings lists and from a source's report previews a batch (counts, worst-case tokens and price) before starting it, and a batch page (reached from Agent Runs) shows progress, failures and cancel
- The bundled LiteLLM can chain to another LiteLLM: `[llm] litellm_config`, `upstream_litellm_api_base` and the `upstream_litellm_api_key` secret (`LITELLM_CONFIG_FILE`, `UPSTREAM_LITELLM_API_BASE`, `UPSTREAM_LITELLM_API_KEY`), with `infra/litellm/config.upstream.example.yml` as the model list to copy ([docs](docs/agents.md#chaining-to-another-litellm))
- MCP `search_content` searches inside one file by regular expression: `pattern` (RE2 syntax: no backreferences or lookaround) with `object_id` lists the matching lines with line numbers and character offsets (`context_lines`, `ignore_case`), paged with `offset`/`next_offset` within a per-call cap of 50 million characters and 5 seconds; `group_by=["match"]` counts the distinct matches (or the first capture group). `object_id` also limits a word search to one file ([docs](docs/mcp.md#a-pattern-in-one-file))
- Each way to submit a container can be turned off: the mounted folder with `[processing] mounted_containers` (`ENABLE_MOUNTED_CONTAINERS`; Helm `mountedContainers.enabled`), uploads to `POST /containers` with `[processing] container_upload_api` (`ENABLE_CONTAINER_UPLOAD_API`; Helm `webApi.env.enableContainerUploadApi`); with both off the Container Upload tab is hidden ([docs](docs/containers.md#turning-container-uploads-off))
- Archives and disk images are opened by a new `archive-worker` service: no internet, no database or queue access, read-only and non-root, with its own S3 keys, a size-limited scratch and only file-enrichment allowed to schedule its work ([docs](docs/network.md#the-archive-worker)); settings in `nemesis.toml` `[archive]`, `env.example` (`ARCHIVE_*`, `ARCHIVE_WORKER_APP_API_TOKEN`) and Helm `archiveWorker`, with defaults ([docs](docs/enrichment_configuration.md#archive-worker))
- Helm: archive-worker scales from zero with KEDA on the archive work waiting in PostgreSQL (`autoscaling.archiveWorker`), read as the `nemesis_keda` login (`credentials.kedaDbPassword`, generated)
- The mounted containers folder is watched by a new `folder-watcher` service (one instance; no database, object store or internet access), which submits each file to file-enrichment as an import: `[processing] cleanup_mounted_containers` and `mounted_container_settle_seconds` (`CLEANUP_CONTAINERS_AFTER_PROCESSING`, `MOUNTED_CONTAINER_SETTLE_SECONDS`), `FOLDER_WATCHER_APP_API_TOKEN` (Helm `folderWatcher`, `credentials.folderWatcherAppApiToken`) ([docs](docs/containers.md#large-containers), [isolation](docs/network.md#the-folder-watcher))
- Archive import settings: `[archive] import_max_seconds`, `import_batches_per_run`, `listing_timeout_seconds` and `stored_max_extracted_bytes` (`ARCHIVE_IMPORT_MAX_SECONDS`, `ARCHIVE_IMPORT_BATCHES_PER_RUN`, `ARCHIVE_LISTING_TIMEOUT_SECONDS`, `STORED_ARCHIVE_MAX_EXTRACTED_BYTES`; Helm `fileEnrichment.env`) ([docs](docs/enrichment_configuration.md#archive-worker))
- Helm on EKS: Amazon S3 and RDS for PostgreSQL without static AWS secrets, each service with its own IAM role (IRSA) and RDS IAM authentication (`storage.s3.auth: iam`, `postgres.mode: rds`, `aws.*`); `setup-cluster-eks.sh --managed-data` creates the bucket, database, STS endpoint and roles (CloudFormation) and writes their values; a full teardown keeps the data, and `deploy.sh install` refuses an upgrade that removes a volume claim without `--allow-volume-removal` ([docs](docs/eks.md#optional-aws-managed-services))

### Changed

- housekeeping's Dapr sidecar no longer loads the state store or the workflow access policy (it runs no workflows); on EKS its IAM role can no longer connect as `nemesis_dapr`
- One cleanup runs at a time across housekeeping replicas and rolling updates; a wipe waits for a run in progress. On Kubernetes housekeeping connects to PostgreSQL directly, not through PgBouncer, so its locks hold
- Chatbot page: the temperature and "use history" settings, "Clear History", the history kept in the browser and the page's token warning are replaced by the stored chats; the chatbot's prompt is edited on its agent page (Settings > Agents > Chatbot > Prompt), not in a separate card there
- Agent definitions with the `action_decided` trigger are refused on save (422, "not built yet"); the trigger never started runs ([docs](docs/agents.md#not-built-yet))
- The Dashboard is every user's landing page: it always shows the active project's phase and dates, and each other part (files, findings, workflows, queues) only with its permission, and the MCP Actions entry in the navigation counts the actions waiting; `GET /api/reports/dashboard-stats` answers with `files:List` or `findings:List`
- The default token limit of one agent run is 300,000 (`AGENT_MAX_TOTAL_TOKENS`, was 1,000,000); set it in `[llm] agent_max_total_tokens` or per agent with `limits.max_total_tokens`
- The web interface explains errors in plain words, with the underlying error under **Details**, and logs them to the browser console; web-api logs failed AI and decompiler requests. A failed download, AI action or decompilation can be dismissed
- UI: the logo opens the dashboard (no Dashboard link); Files leads the sidebar; Containers is now **Container Upload**, a tab of **File Upload**, which shows a badge while containers are being processed
- UI: controls a user lacks the permission for are hidden rather than refused by the server, and those that wait on a state (an agent paused or disabled, AI assistants off, MCP write tools off) are shown disabled with the reason; `GET /api/users` and the groups API say whether the caller may manage each account or group (`manageable`), agent runs and batches whether they may be cancelled or rerun (`can_cancel`, `can_rerun`, and `rerun_waits` for why not), MCP actions whether they may be approved (`can_approve`)
- UI: a page or Settings section opened without its permission shows **Access denied**, naming the permission it needs and whom to ask
- UI: on narrow screens, Settings opens on a list of its sections (no dropdown), and each section links back to it
- The low-storage warning stays hidden when storage can't be checked
- File Upload: uploaded files link to their page; files added after an upload start a new list (**Upload More Files**)
- BREAKING: Yara rules belong to each project and run only on its files, not while its `yara` tool is off; `yara:View` and `yara:Manage` are tool permissions (Lead, Operator; Support views), no longer a system permission; the mounted rule files seed each new project; `yara_rules.alert_enabled` is gone ([docs](docs/yara.md))
- Saved Yara rule changes are in use for the project's next scan on every file-enrichment worker, and whether they compile shows within `YARA_RULESET_CHECK_SECONDS` (default 5)
- Smaller service images (up to 350 MB less): locked `uv sync` installs, no pip, pytest or Rust; .NET runtime only
- OCR languages are a runtime setting: English is built in, others come from the `ocr-languages` image (pulled only for them); no rebuild
- PII detection's spaCy model is a separate `pii-model` image, pulled only with PII detection on (file-enrichment is ~350 MB smaller)
- Prod containers run as a non-root user; base images are pinned by digest (Dependabot keeps them current)
- The Python base images build with the services (`docker buildx bake`, compose): no separate base-image step; published images use zstd layers
- The bundled SeaweedFS creates its bucket itself: no aws-cli init container and no admin S3 identity
- RabbitMQ runs on Alpine; third-party images are pinned by digest in compose and Helm
- One SemVer version for all of Nemesis, the Helm chart included; the web API reports it
- `tools/nemesis-ctl.sh` is deprecated
- Every setting is required and listed in `env.example`; no hidden defaults
- Microsoft's symbol store is an explicit `SYMBOL_STORES` entry
- Connector state is in SQLite (no native deps), per framework, URL, project and `agent_id`; previously collected downloads may upload once more
- Cobalt Strike's default `agent_id` is `cobaltstrike`
- Modules run with per-file time limits; heavy parsers run in killable processes
- Every file needs a `source` (default `unknown://unknown`); DPAPI data is scoped to a project
- Manual and bulk enrichment run as single-module workflows
- Failing pub/sub messages are retried, then dead-lettered
- Re-running a module replaces its transforms
- Alerting starts without waiting for Hasura or agents
- Settings use pydantic-settings; connectors no longer use dynaconf
- `DOCUMENTCONVERSION_WORKERS` is now `DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS`; `MCP_MAX_RESULTS` defaults to 100
- Without `--llm` (Helm: `llm.enabled`), the LLM features are hidden in the web interface and refused by the API, and no service calls the agents (findings alert at once) ([docs](docs/agents.md#setup)); `GET /system/features` replaces `/system/available-services`
- Grafana Tempo replaces Jaeger for traces (72h, as before); Tempo has no UI or route: Grafana searches it
- Grafana Alloy replaces Promtail, node-exporter and cAdvisor (same Prometheus jobs and dashboards); Traefik doesn't mount the Docker socket, Alloy in Compose does (read-only) only to name containers in their metrics
- Workflow timeouts run on a Dapr job, once across replicas; Dapr's retention policy alone purges finished workflows
- Dapr 1.19.3 (Python SDK 1.19.1), Debian 13, Java 21, Node 24, Go 1.27, .NET 11, Tika 4.3.0, Titus v1.3.0, Traefik v3.8.0, Gotenberg 9.9.0 and other upgrades
- Workflow, database and UI performance work
- Rendered markdown (finding summaries, file tabs, reports, chat) no longer loads images from other sites: they show as a placeholder with their alt text and URL
- Triage written by an AI client through MCP is shown as "via MCP", linked to its action, with an MCP Triage filter on the findings page
- Full-text document search (web interface, chatbot, MCP `search_content`) also finds words inside XML/HTML tags, attribute values included (e.g. the passwords in `tomcat-users.xml`); tag and attribute names match too
- CLI `submit`/`monitor` and the C2 connectors authenticate with an API token (`--token` / `NEMESIS_API_TOKEN`) and need `--project`; basic-auth credentials are no longer accepted
- A project must be created (Settings > Projects) before data is submitted to it
- `NEMESIS_USER`/`NEMESIS_PASSWORD` is the first administrator account
- The operations tools (Grafana, RabbitMQ, LiteLLM, Phoenix, Hasura's console) need a Nemesis user with `system:Operate` instead of a separate basic-auth login ([docs](docs/authentication.md#the-operations-tools)); RabbitMQ's UI then asks for its own account and keeps an encrypted token (`RABBITMQ_UI_TOKEN_KEY`) in the browser, not the password
- Grafana has no accounts: its default `admin`/`admin` login, login form and basic auth are gone; everyone is its anonymous Editor, so Explore works
- AI agents act with the access of the user who started them; the chatbot reads as the user, within their grants and tool switches; automatic triage is recorded as `triage-agent` and runs only where the AI assistants are on
- Agent runs and batches belong to a project by ID, and agent permissions are checked in that project: `assistants:RunAnalysis` to start an agent, `assistants:RunTriage` for automatic triage
- The five LLM agents run on the agent runtime, as definitions seeded from `projects/agents/agents/builtin` (`finding-validator`, `text-summarizer`, `translator`, `credential-analyzer`, `report-synthesizer`); their routes and answers stay the same, with the run's id ([docs](docs/agents.md))
- BREAKING: the built-in agents write their results through the MCP server's write tools, as the run's principal (`triage_finding`, `add_transform`, `create_finding`; an output handler's tools are allowed for the run's token but never offered to the model, and its definition's `write_policy` must name each, or the definition is refused). Each write is an MCP action: the finding validator's triage is shown "via MCP" and included in the MCP Triage filter; the run's `tool_calls` lists the writes (`"by": "handler"`). A credential analyzer finding's `origin_name` is `agent:credential-analyzer` (was `credential_analyzer`) and its summary and details are cut to `MCP_INLINE_TEXT_CHARS`; the agents' transforms are named `agent:<agent>:<type>[:<variant>]`; a blank triage explanation is recorded as "(no explanation given)" and a decision other than `true_positive` has no context ([docs](docs/agents.md#how-a-run-is-built))
- `MCP_ENABLE_WRITE_TOOLS` governs outside MCP clients only: agent runs get the write tools (and `get_action`) their definitions allow whether it is on or off, and a person can approve their queued writes and they can upload either way; with it off, outside clients still see and call no write tool ([docs](docs/mcp.md#enabling-writes))
- An agent run's `add_transform` document opens as the file's default tab, as the built-in agents' documents did; an outside client's never does
- BREAKING: starting an agent (the new route, the old file routes, a re-run, a batch) is refused up front, naming the permission, when the caller lacks, in the run's project, one its results are written with (`files:AddTransform`, `findings:Create`, `findings:Triage`) ([docs](docs/agents.md#controlling-the-agents))
- Cancelling a triage run (by itself or with its batch, queued or running) writes no triage row: the finding stays untriaged and alerting sends its held alert at once as an untriaged finding, noting "LLM triage was cancelled", once per finding and not if it has been triaged since, another triage run of it is pending or the project's alerts are off ([docs](docs/agents.md#finding-validator)). The agents service publishes `finding_triage_cancelled` on the `alerting` pub/sub component
- Finding triage runs per finding, several at once within the concurrency limits (it ran one finding at a time), acting as `triage-agent` within its grants: only projects where that account holds `assistants:RunTriage` are triaged, so where the AI assistants are on ([docs](docs/authentication.md#the-agents-service-account)); a triage that fails for good is recorded as `not_triaged` so alerts are not held, and the consensus shortcut reads each finding's latest decision in a fixed order
- Summaries, credential analyses and translations replace the agent's previous one on the file (per language for translations) instead of adding another tab
- The file page's summarize, credential and translate buttons start a run of the agent and follow it through the file's runs (a failed run shows its error and links to it); they need `assistants:RunAnalysis` in the file's project. Settings > Agents edits the chatbot's prompt only: the other agents' prompts are part of their definitions
- The agents' `/healthz` answers 503 unless its run worker is running and Postgres answers; alerting then sends alerts without waiting for LLM triage
- The agents service subscribes to `finding_alert`, `workflow_completed` and `mcp_action_decided` through its own `agents` pub/sub component (and `mcp`) instead of a Hasura subscription, and runs no Dapr workflows; web-api sends it the caller's active project, by ID
- GraphQL clients send a session or API token; `username` fields are set by the server
- Logs and traces hold ids only: no file names, paths, host or user names, project names (a project is logged by its id), content or secrets; tracebacks leave out exception messages; spans leave out URLs, SQL, exception text and LLM prompts and responses (Phoenix keeps models, timings and token counts); LiteLLM stores no prompts and no failed requests
- Traefik's access log leaves out the request path; the frontend has no access log; Hasura logs only `startup` and `webhook-log`; PostgreSQL logs errors without their detail or statement
- Titus validates found secrets only for projects with secret validation on (`validate_secrets` in its input message)
- `nemesis start` and `nemesis-ctl.sh start` add the generated secrets an existing `.env` lacks instead of failing: they append only missing names with fresh random values, never change a line or a key that is present, and skip a secret set in `nemesis.toml`'s `[secrets]`
- `LITELLM_API_URL` is `[llm] litellm_url` in `nemesis.toml` and `LITELLM_API_KEY` is `[secrets] litellm_api_key` (optional): a LiteLLM you don't run, used with one key ([docs](docs/agents.md#a-litellm-you-dont-run))
- Decided MCP actions keep their record but lose their content (arguments, summary, note, result, error) `DEFAULT_EXPIRATION_DAYS` after the decision; the MCP Actions page, `/api/mcp-actions` (`content_expired_at`) and `get_action` say the details expired ([docs](docs/mcp.md#approving-and-rejecting))
- BREAKING: containers are extracted by the archive worker, coordinated by file-enrichment: `GET /containers/{id}/status` always returns `current_file` as null and now returns `error`; a mounted container's path is its path relative to the folder (`/<relative path>`); every file dropped into the mounted folder is imported whatever its name (configs, hidden files and partial downloads aside) and the worker decides by content: one that is no archive or disk image moves to `failed/<project id>/` instead of staying in the folder, and `POST /containers` answers 422 for it; a closed project's file moves to `failed/<project id>/`, deleted with the project ([docs](docs/containers.md#large-containers))
- BREAKING: the mounted containers folder is off by default on Docker Compose too: set `[processing] mounted_containers = true` (`ENABLE_MOUNTED_CONTAINERS=true`) to run folder-watcher ([docs](docs/containers.md#large-containers))
- Extraction skips empty archive members and refuses symbolic links in ZIPs; `container_contents` is no longer offered for bulk enrichment runs (use **Extract/Process Container Contents** on the file page)
- **Extract/Process Container Contents**: its `extraction_summary` report also counts the files not extracted by reason and lists at most 500 extracted paths; asking again while the file's extraction runs returns that extraction; a failed or timed-out extraction leaves no report, so the button offers it again ([docs](docs/containers.md#regular-containers))
- BREAKING: a file extracted from a container keeps the container's path, then `!/`, then its path inside it (`C:/collect.zip!/Users/bob/notes.txt`; nested `outer.zip!/inner.7z!/file.txt`) instead of joining the container's folder, so two archives in one folder no longer mix; modules and file links that read the drive, user or host path from the start of a path don't apply inside containers ([docs](docs/containers.md#paths-of-extracted-files))
- File Browser: a container's extracted files are browsed inside it (an archive row or entry, **Browse contents**, archive breadcrumbs and notice); the browser's address keeps the folder shown, and Container Upload shows each container's path (`container_processing.container_path`) and links its files ([docs](docs/containers.md#browsing-a-containers-files))
- MCP `read_file`'s ZIP listing and reads run on the archive worker, and `MCP_MAX_ZIP_BYTES` now sets the archive worker's limit; its errors still give the sizes and limits that apply and what to do next ([docs](docs/mcp.md#zip-members))

### Removed

- Per-file expiration: the `expiration` upload field and column, the connectors' `expiration_days` and the UI's data expiration setting; data now lives as long as its project. `DEFAULT_EXPIRATION_DAYS` stays, and now only sets how long finished agent runs about no file or finding, and the content of decided MCP actions, are kept ([docs](docs/housekeeping.md#agent-runs-mcp-actions-and-agent-spend))
- Dated cleanup: `POST /system/cleanup` takes no body and always wipes every project
- Default `n:n` login, shipped TLS key and default passwords
- `tools/tests` scripts, `/llm_enrichments` route, `file_enriched` topic, unused env vars, unrouted Agents and Titus pages
- The old external `/mcp` endpoint and `tools/mcp_bridge.py` (replaced by the MCP server at `/api/mcp`)
- `GET /system/container-monitor/status`
- `CHATBOT_DB_PASSWORD`, the `chatbot_readonly` database role and genai-toolbox: the chatbot's data tools run in the agents service as the asking user
- `POST /api/chatbot/stream` (and the agents service's `/agents/chatbot/stream`): the chatbot is answered through the stored chats (`/api/chat/sessions`); its 19 SQL query tools (`agents/mcp/tools.yaml`), the `agent_prompts` prompt manager and the `use_history` and `temperature` request fields go with it
- The `agent_prompts` table (and its GraphQL table): nothing has read it since the old chatbot went. An existing database keeps it until a clean
- `MCP_MAX_RESULTS` (`[llm] mcp_max_results`, Helm `llm.agents.env.mcpMaxResults`; the CLI ignores the key in an old `nemesis.toml` with a warning) and Helm's `llm.agents.mcpPort`: nothing reads them. The agents service no longer takes `NEMESIS_API_DB_PASSWORD`
- Self-declared username and free-text project prompt in the UI
- HTTP basic auth at the proxy, with `BASIC_AUTH_USERS` and Helm's `credentials.basicAuthUsers`
- Jupyter (the `jupyter` profile, `JUPYTER_PASSWORD`, its egress-proxy role); see [Scripting](docs/scripting.md) instead
- The `/prometheus` and `/jaeger` routes; Grafana shows the metrics and traces
- `tools/jaeger_perf_stats.sh`; `tools/trace_perf_stats.sh` reads the same span durations from Tempo with an API token
- `name` on file downloads (`GET /files/{object_id}?name=`): the client names the saved file, so no file name travels in a URL
- `filename` of workflows: the column, and the field in `/workflows/status` and `/workflows/failed`; a workflow is identified by its id and object id
- `POST /system/yara/reload` and the Yara page's **Reload Yara Engine** button: saved rules apply on their own
- The deployment-wide alert settings (the **Settings > Alerts** filters, its on/off switch, and the `alert_settings` GraphQL table); each project now has its own alert filters
- `APPRISE_URLS` (`apprise_urls` under `[alerts]` in `nemesis.toml`, Helm `alerting.env.appriseUrls`) and `GET /system/apprise-info`; set the deployment's alert destinations under **Settings > Alerts** instead. Without one, no alerts are sent (they went to a test endpoint)
- The LLM .NET assembly analysis agent: `POST /agents/dotnet_analysis`, its button in the file viewer, and the `DOTNET_ANALYSIS_RUN_REQUEST_LIMIT` and `DOTNET_ANALYSIS_RUN_TOKENS_LIMIT` settings (`dotnet_analysis_run_request_limit` and `dotnet_analysis_run_tokens_limit` under `[llm]` in `nemesis.toml`, Helm `llm.agents.env.dotnetAnalysisRun*`); remove them from existing configs. Results already stored stay viewable. The decompiler and deserialization analysis are unchanged

### Fixed

- Submitting DPAPI credential material (API, web interface, MCP) failed with a 500 (the project id was not sent as JSON)
- A Chromium Local State whose path names no user (one inside a container) added another state key row each time it was processed again; such a profile's keys are now kept by its file's path
- A file link with a placeholder (Chrome's `<WINDOWS_SECURITY_IDENTIFIER>` masterkey) stayed **Needs Collection** when the file it names was listed at the same time
- File Browser: with row-level security every folder read all of the source's listings (seconds per folder at a million files), and a folder with thousands of sub-folders or containers timed out; a folder now reads only its own rows from an index (`file_listings.parent_path`)
- File Browser: a slow query kept running in PostgreSQL after the request gave up; its queries are now read-only and cancelled after 30 seconds, answered with a 504 that the page shows
- web-api could open a second database pool when its first requests arrived together, dropping one with its connections still open (a `ConnectionPool.__del__` traceback in the log); it now makes one
- MCP `search_content` is faster on large data: a search limited to one file (`object_id`) took about 2 s at 200,000 files and now takes milliseconds, later pages cost as much as the first (they re-walked the files before the cursor), and a page of hits in very large files no longer re-reads the file's earlier text for every hit (25 hits late in a 200 MB file: 8 s, now 0.5 s) ([docs](docs/mcp.md#search_content))
- Two runs of one agent starting together on a deployment without its LiteLLM key both tried to create it, and LiteLLM refused the second (a duplicate alias), failing that run; the agents now create each key once
- The translator failed on documents over about 12,000 characters (each 50,000-character piece's translation was cut off at the model's output limit); it now translates pieces of 8,000 characters, up to 40 of them
- A credential the credential analyzer found could be alerted a second time when its file was enriched again; its finding is now marked as alerted when it is created, and its triage alerts it
- A finding an agent had already been run on by hand, in a rerun or in a batch was triggered again; a run of any kind now keeps the agent's finding trigger from starting another
- The built-in agents asked for a temperature of 0.2 or 0.3, which current Claude models refuse (a 400: only their default is accepted); they now send none, and a definition sets one only for a model that takes it
- A run LiteLLM refused recorded only "400 Bad Request"; its error now carries LiteLLM's message (shortened, key-like strings masked)
- The agents called LiteLLM at `http://litellm:4000` whatever `LITELLM_API_URL` said; they now use it (a LiteLLM you don't run), Phoenix's pricing sync included
- A file whose text couldn't be read from storage was treated as having no text; the run is now retried
- Phoenix labelled concurrent agent runs' spans with each other's metadata
- Document conversion on arm64 (`JAVA_HOME` named the amd64 JRE); prod Python images now install exactly the locked packages
- Many parser fixes (Chromium, DPAPI, EVTX, PDF, Office, keytab, KeePass, PuTTY, SAM/LSA, certificates, .NET and more; see the linked issues in the history)
- Findings are stored and alerted once on redelivery
- A restart of the alerting service no longer re-sends the alerts of every finding LLM triage had already decided on
- Alerting sends the alert released by a cancelled triage run once, even after a restart or with several replicas (claimed in the database)
- Titus and .NET no longer retry hopeless files forever
- Bulk enrichment failed every task
- JSON views rounded integers above 2^53
- AI actions on a file (summarize, extract credentials, translate) that failed looked started forever; the file page now shows the failure and why as it happens, with **Retry**. A rejected LLM API key fails at once instead of being retried for minutes
- File page: CSV transforms opened empty, files with a UTF-32 byte-order mark didn't load, a path linked twice showed an empty badge, and a text transform without a file name crashed the page
- Leaving the chatbot or clearing its history didn't stop a streaming reply
- Web interface crashes on missing data: search results with no extension or text, YARA rules with no source, keyboard shortcuts while a file loads, ZIP archives holding a file and a folder of the same name, empty chatbot replies
- The markdown views and chatbot no longer rebuild the whole message on every update (lost text selection while a reply streamed)
- SeaweedFS used up to 200% CPU while idle (#120)
- File page tab bar overflowed with many tabs (#110)
- Various UI bugs
- C2 connectors ignored unexpected HTTP statuses
- Helm: Alloy crash-looped (its storage path), and Prometheus couldn't scrape the OpenTelemetry collector
- Workflows of files extracted from archives were hidden from every user (GraphQL and the API)
- A workflow Dapr lost, or that finished without recording it, stayed RUNNING forever; it now times out
- Macros in a PowerPoint 97-2003 file that embeds zipped parts were not extracted

### Security

- `setup-cluster-eks.sh` turns on NetworkPolicy enforcement in the VPC CNI add-on and verifies it; the chart's network policies were ignored on the clusters it created
- No default credentials: secrets are generated on first start; requests are rate-limited
- Per-deployment self-signed TLS certificate; TLS 1.2 forward-secret AEAD ciphers only
- Dapr sidecars need the API token; apps read only their own secrets
- RabbitMQ and LiteLLM UIs are behind the Nemesis login; cross-site requests are blocked; HTTPS only
- The browser no longer gets the Hasura admin secret
- CLI and connectors verify TLS certificates
- Compose services are on internal networks; Helm uses an internal-only DNS resolver
- All internet egress goes through the authenticated, allowlisted egress proxy
- Gotenberg is sandboxed; a PDF-report SSRF and a Java4Shell-vulnerable JRE are fixed
- Crafted files can no longer hang or exhaust enrichment (archive, decompression-bomb, KDF and ReDoS limits)
- XML from collected files is parsed without entity expansion or external entities
- Helm: no ServiceAccount reads Secrets; pods don't mount API tokens
- Debug ports bind to localhost; `.env` stays out of the frontend; SVG previews open as text
- Every API route requires a signed-in user and a permission; Hasura no longer serves unauthenticated requests
- Project access is enforced in the database (row-level security) for the API and by the same rule in Hasura
- The API's database role reads container imports (`container_processing`) only: file-enrichment alone writes them
- The alerting service logs in to the database as `nemesis_alerting` (`NEMESIS_ALERTING_DB_PASSWORD`, generated), which may only read what an alert says, of projects whose alerts are on; it no longer holds the Hasura admin secret or the database owner's password
- The agents service logs in to the database as `nemesis_agents` (`NEMESIS_AGENTS_DB_PASSWORD`, generated; Helm `credentials.agentsDbPassword`), which writes only the agents' own tables: an agent changes Nemesis data only through the MCP tools, as its run's principal. The one other write, a failed triage run's `not_triaged` entry, and the start-up revocation of the agents' accounts' API tokens go through two database functions that do only that ([docs](docs/agents.md#database-access))
- No service holds the Hasura admin secret any more: only Hasura has it; LLM triage reads and writes the database directly
- Every component logs in to the database as its own role, never as the owner `nemesis`, and holds only its own password: new generated settings `NEMESIS_<NAME>_DB_PASSWORD` for `WEB`, `ENRICHMENT`, `CONVERSION`, `DECOMPILER`, `HOUSEKEEPING`, `AGENTS`, `HASURA`, `LITELLM`, `PHOENIX`, `DAPR`, `EXPORTER` and `PGBOUNCER` (Helm `credentials.<name>DbPassword`); only the postgres container gets the owner's password. PgBouncer's `auth_user` is `nemesis_pgbouncer`, the Dapr state store logs in as `nemesis_dapr` with its tables in the schema `dapr` in every mode, and each Helm Dapr app mounts its own secrets file ([docs](docs/database_roles.md))
- EKS with RDS: each IAM role may log in only as its service's own database user; titus-scanner and dotnet-service, and the sidecars that don't load the state store, no longer reach the database
- The agents service reaches Phoenix's and LiteLLM's databases as `nemesis_agents`, through one function in each (no table of theirs is readable): the Phoenix pricing sync and the LLM spend totals (`GET /agents/spend-data`). Its LiteLLM keys move from the Dapr state store to its own table `agent_litellm_keys`, its sidecar loads no state store, and its pub/sub components allow it only the topics it uses (Dapr topic scopes). Other limited roles may no longer connect to the `phoenix` and `litellm` databases. Helm: its container gets no RabbitMQ login, and it reaches Postgres only through PgBouncer, which now routes the `phoenix` and `litellm` databases. The internal settings `PHOENIX_SQL_DATABASE_URL` and `DAPR_STATE_STORE` of the agents service are gone ([docs](docs/agents.md#database-access))
- Stored files are encrypted with a key per project (S3 SSE-C), kept wrapped by `NEMESIS_SECRETS_KEY` and destroyed when the project's data is deleted; an external object store must support SSE-C
- Internal routes of agents, file-enrichment, document-conversion, decompiler-service and housekeeping (`/trigger-cleanup`) require each service's own sidecar token: `AGENTS_APP_API_TOKEN`, `FILE_ENRICHMENT_APP_API_TOKEN`, `DOCUMENT_CONVERSION_APP_API_TOKEN`, `DECOMPILER_APP_API_TOKEN`, `HOUSEKEEPING_APP_API_TOKEN` (generated; Helm `credentials.<service>AppApiToken`)
- Dead-lettered queue messages are dropped after 7 days
- The accounts agents act as take no API tokens: creating one for `triage-agent` or for any account an agent definition names as its `service_account` is refused (409), a definition can't name an account that has active tokens (409), and the agents service revokes such tokens of service accounts at every start, logging each by token id ([docs](docs/authentication.md#the-agents-service-account))
- Other audit and Dependabot fixes
- Python parsers for collected XML use `defusedxml`, including Office encryption headers and nested Office XML. XML config files over 10 MB are skipped, as are oversized Office XML and PDF XMP during decoding. An oversized Office encryption descriptor leaves the encryption status indeterminate.
- Tika parses text and runs OCR in forked JVMs with deadlines, heap limits and bounded scratch space. Document conversion can continue after a worker times out.

### Development

- The secret-pattern hook (`tools/check-secret-patterns.sh`) also refuses AWS credentials: access key ids, secret access keys and session tokens next to their names, and Amazon Bedrock API keys
- `env.example` generates `LITELLM_SALT_KEY` without the `sk-` prefix (only the master key takes it), so a generated salt no longer looks like an API key; existing salts are kept
- Git hooks with [prek](https://prek.j178.dev) (`prek.toml`): lint and file checks on commit, type checks on push; CI runs the commit hooks
- Stricter checks: TypeScript `strict` and typed ESLint in the frontend, ty in CI, and more ruff and ESLint rules; warnings fail
- Frontend tests run on Vitest, with component tests against a stubbed API
- A **Release** workflow: `tools/version.py` picks the next version from the changelog's Unreleased headings and writes it everywhere, then the release is tagged, published and its images built
- `start dev` rebuilds a service when its dependencies or Dockerfile change; alerting reloads code in dev
- `start dev --seed` writes an account per role (`admin`:`admin`, ..., `lead`:`lead`) and example projects for trying them
- Dev images keep their dependency layers across code edits; the venv lives at `/venv`
- Opt-in smoke test suite (`tests/smoke`)
- The opt-in database tests cover grants, groups, global access grants, tool switches and project dates per seeded role
- Tests check that every pub/sub payload names its project and that the Dapr access lists match the services' calls
- `tools/nemesis-ctl.sh` reads its settings from `--env-file PATH` or `NEMESIS_ENV_FILE` instead of `.env`
- A test fails the build when a log call or span attribute names sensitive data, formats an exception's text or dumps a whole object (Python; titus-scanner has its own)
- Opt-in log canary (`tests/canary`): files and failures carrying marker strings, then a search of container logs, Loki, Tempo and the LiteLLM and Phoenix databases
- The tests that need a real PostgreSQL run in CI (`database-tests.yml`, replacing `web-api-tests.yml`) for web_api, agents, housekeeping, alerting and `common`, against a Postgres 18 service loaded from the schema; with `NEMESIS_TEST_POSTGRES_REQUIRED=1` and `tools/pytest_postgres_required.py`, a database test that skips fails the job; `libs/common`'s OIDC clock-skew test no longer fails late in a long run
- Replacing a file's transforms by module is shared code, `common.transforms_store`, used by enrichment and by the MCP `add_transform`
- Services call Dapr (secrets, state, publishing, workflows) through its async clients, not blocking calls on worker threads
- The agents project no longer depends on `gql`, `websockets` or Dapr's workflow extension
- Documentation: a guide to using another LiteLLM as the model provider ([docs](docs/llm_upstream.md)), with `infra/litellm/README.md`
- Commit and push hooks refuse an added line that looks like an API key (`sk-...`) or holds a string of a local denylist kept inside `.git`; `tools/check-secret-denylist.sh --history` scans every commit
- XML parsing rules for contributors ([.agents/xml-parsing.md](.agents/xml-parsing.md)); `msoffcrypto-tool` 6.1.2
- archive-worker's image is built in CI and by the k3d/k3s scripts; tests check its isolation in Compose and Helm
- folder-watcher's image is built in CI and by the k3d/k3s scripts, and is in dependabot's projects; tests check its isolation, its Dapr access (file-enrichment's `/imports` routes only) and that every service invocation in the code is allowed and every allowed one is called
- A database-backed test checks that the File Browser's lookups stay index conditions under row-level security (`NEMESIS_TEST_POSTGRES_URL`, `NEMESIS_TEST_POSTGRES_API_URL`)
- Helm render tests for the EKS IAM and RDS modes (`k8s/helm/tests/test_aws_render.sh`)
- cfn-lint runs on the CloudFormation templates in `k8s/aws` as a pre-commit hook and in CI
- Render and compose tests check each component's database role and password, and the IAM roles' database users in `k8s/aws/managed-data.cfn.yaml`
- KEDA 2.21.2 on Kubernetes 1.36: the k3d and k3s scripts pin k3s v1.36.8 (`K3S_IMAGE`, `K3S_VERSION`), EKS defaults to 1.36

## [2.2.3]

### Changed

- Replaced Minio (as it's deprecated) with SeaweedFS for backend storage.

## [2.2.2]

### Added

- `evtx` Windows Event Log parsing module

### Changed

- `noseyparker_scanner` Rust project replaced with Golang `titus_scanner` project based on Praetorian's new Titus scanner
  - can enable/disable validation, add custom rules, and optionally disable specific built-in (noisy) rules

## [2.2.1]

### Added

- `CLAUDE.md` and `AGENTS.md` project files
- `enrichment-module-builder` Claude Code skill triggered by `/new-enrichment-module` command for rapid file enrichment module development
- `enrichment-module-builder` Codex Code skill triggered by `$enrichment-module-builder` command for rapid file enrichment module development
- `prefetch` and `ccache` enrichment modules (developed by skills)
- Proper GitHub issue templates


## [2.2.0]

### Added

- **DPAPI Auto-Decryption Pipeline**
  - Auto-decryption of Chromium cookies, saved passwords (Login Data), and Local State files
  - CNG/Chromekey file enrichment module with parsing and decryption
  - Chromium ABE v3 decryption via decrypted CNG keys
  - Retroactive decryption of Chromium data when plaintext masterkeys are submitted
  - `nemesis_dpapi` support library with Postgres backend, Dapr pubsub integration, and v3 masterkey support

- **File Linking System**
  - Enhanced file linking with path placeholders that resolve once matching files are collected
  - Programmatic registry hive and SYSTEM masterkey file linkings (replaces rule-based approach)
  - File Viewer support for deleting file linkings
  - File Browser displays collection reason and "Linked to by" fields

- **Large Container Processing**
  - Support for disk image formats and large archive processing
  - File monitoring for containers copied to `MOUNTED_CONTAINER_PATH` with automatic extraction and processing
  - Live-updating container tracking in dashboard ("Containers" tab)
  - Include/exclude filters for `/containers` API with CLI and submit.sh support

- **AI Agents & Triage**
  - Expanded agent infrastructure with JWT validation, finding triage, and text translation agents
  - Reporting summarization agent
  - LiteLLM integration with cost limits and Arize Phoenix tracing
  - Triage consensus scoring with confidence, explanation, and risk details
  - UI for editing agent prompts and viewing token spend statistics

- **Reporting**
  - System-wide and per-source reporting functionality
  - API endpoints for statistics and report PDF generation

- **Frontend**
  - Chromium page displaying history, downloads, cookies, logins, and state keys with filtering and CSV export
  - File Browser for navigating collected files
  - DPAPI viewer and submission pages
  - Drag/drop folder uploads
  - Agents page showing current agents and token spend stats

- **Infrastructure/Misc**
  - Velociraptor connector (server event YAML option)
  - NoseyParker scanning for zip files and .git repositories
  - Configurable alerting with enable/disable and filtering options
  - Multi-language Tika OCR support via `TIKA_OCR_LANGUAGES` environment variable
  - CLI `--folder` option to specify root folder path for uploads

### Changed

- Converted file_enrichment modules to async with shared DB connection pool and LRU caching
- Dapr pubsub components converted to task queues for improved performance and scaling
- Enrichment modules consolidated into single Dapr activity to reduce file download operations
- Bumped Dapr version to 1.16.1
- Updated Dapr state store to Postgres v2
- Path normalization standardized at initial ingestion
- DPAPIck3 now used for blob decryption
- CLI `--repeat` option renamed to `--times` (or `-x`), now defaults to 1

### Fixed

- Race condition when NoseyParker/DotNET findings arrive after file enrichment workflow completes
- Proper entropy handling for DPAPI blob decryption
- Path normalization bugs and duplicate normalization removed
- Tag search functionality
- Strings.txt exclusion from SQLite database processing
- Queue/workflow persistence with proper RabbitMQ queue restoration
- Various async issues and security dependency updates


## [2.1.4]

### Added

- Auto-decryption of Chromium and DPAPI related data:
  - Cookie and Login Data(saved passwords) DPAPI value decryption
  - Added Chromium UI page to display Cookie/Login Data
  - CNG/Chromekey file enrichment module (parser + decryptor)
  - Chromium ABE v3 decryption (via decrypted CNG keys)
- nemesis_dpapi support library:
  - Added Postgres support for DPAPI backend
  - Dapr pubsub integration for DPAPI-related event broadcasting
  - Added uniqueness and write constraints to prevent duplicate master/backup keys
  - Can now differentiate between user/system masterkeys
  - Added docs, examples, tests, and decryption benchmarks
  - Added support for v3 masterkeys decrypted with backup key
- New file enrichment modules:
  - `dpapi_masterkey` - Extracts encrypted masterkeys from user/system DPAPI masterkey files and decrypts them, if possible.
  - `exif_metadata` file enrichment module for supported image files
  - Added `cng_file`
- Added support for async code in Dapr activities used in enrichment modules
- Findings Page: Modified the Severities filter button to use checkboxes
- Multi-language Tika OCR support (`TIKA_OCR_LANGUAGES` ENV var, see `compose.yaml`)
- Text translation agent
- Retroactive DPAPI decryption:
  - Chromium Local State files when plaintext masterkeys are submitted/decrypted
  - Google Chromekeys (CNG file based), including decrypting applicable Local State files
  - Chromium Cookies/Login Data files
- File linking:
  - Enchanced file linking with placeholders in the path that resolve once a matching file is collected.
  - File Viewer: Added ability to delete file linkings from the FileViewer
  - File Browser: Added the collection reason and "Linked to by" fields on the "Files that need collection" option
- CLI: add a `--folder` option to the submit command that allows you to specify the path to the root folder of uploaded files.
- Reporting functionality
  - SYSTEM wide and per SOURCE
  - API endpoints for statistic and PDF generation (via Gotenberg conversion)
  - Reporting summarization agent
- Ability to enable/disable alerting, and filter alerts on specific criteria
- Performance:
  - Convert almost all of file_enrichment/file_enrichment_modules to using async
  - Made Dapr activities run in the asyncio loop
  - Use a shared DB connection pool
  - Use LRU cache for get_basic_enrichment calls
  - Identify how to manually scale containers in docker compose by manually creating replicas
  - Identified how to scale Dapr scheduler, if needed.
  - OTEL spans for various enrichment module components
  - Obtain prometheus metrics from Dapr components and other services.
- Allow configuring logging settings of various containers via env vars in compose file.
- `group_policy_preferences` and `mcafee_sitelist` file enrichment modules

### Changed

- Now use DPAPIck3 for blob decryption
- Bumped Dapr version to 1.16.1
- DPAPI_SYSTEM key pulled from registry parsing is now registered with the backend
- Updated category filters for frontend
- Collapsed inbound/outbound labels for linked files in dashboard
- Update Prometheus endpoints
- Chromium Local State, Cookies, and Login Data files now don't require hard paths
- Reg hive file linkings now done programmatically instead of via rules
- SYSTEM masterkey file linkings now done programmatically instead of via rules
- Added more details to errors that cause a workflow to die
- Optimized DPAPI masterkey decryption based on the type of masterkey
- Converted several DB calls to async code
- Optimized the housekeeping code to run in parallel and use transactions (where possible)
- CLI: Renamed `--repeat` option to `--times` (or `-x`) in submit command. Now defaults to 1 and represents total number of submissions (not additional submissions).
- UI: Changed the Dashboard "Files over time" graph adjust based on minutes/hours/days (rather than just default of days)
- Refactored how activities, subscriptions, and routes are created in the file_enrichment service.
- Simplified workflow tracking code
- Updated Dapr state store to Postgres v2
- Converted several subscriptions to use strongly typed Pydantic models
- UI - File Viewer:
  - Fixed "View Raw" triggering a download instead of opening in the browser
  - Restrict strings to 1 MB.
  - Cache files in memory to prevent re-downloading.
- Enabled Python dev mode in file_enrichment dev container
- Temporarily disable re-running of Yara rules until internal architecture for bulk enrichment re-running is fixed

### Fixed

- Properly use entropy for DPAPI blob decryption
- Lots of async issues
- Fixed tag search issue
- Fix to keep strings.txt from sqlite dbs from processing
- Path normalization: Fixed many bugs, removed lots of duplicate normalization, standardized normalization upon initial ingestion.
- Countless linting and other fixes
- Race condition when Nosey Parker / DotNET findings come in after the file enrichment workflow completes
  - TODO: in the future, remove pub/sub from these containers and have `file_enrichment` remotely schedule workflows in these containers
- Fixed container extraction status updates for large containers
- Converted all Dapr pubsub components to be task queues (not broadcast queues) to help with performance/scaling.
- Fixed several File resource leaks in office2john
- Normalized paths on upload instead of sprinkling normalization throughout codebase
- dotnet_service serialization errors on some assemblies
- Bumped various package versions to fix exposed dependabot security issues


## [2.1.3]

### Added

- "Chromium" page in the web frontend to display history, downloads, cookies, logins, and state keys
  - Includes filtering + CSV downloads for displayed data
- "File Browser" in the web frontend
- "DPAPI" viewer/submission pages in the web frontend
- Linked file tracking (via the ./libs/file_linking/ library)
  - Linked files exposed in the "File Browser" frontend and file viewer pages
- Adaptation of @Dreadnode's .NET reversing agent to `agents`
- "chromium" standard library in ./libs/ for parsing Chromium based files
- "nemesis_dpapi" library in ./libs/ for handling DPAPI related data/decryption
  - Includes in-memory storage of keys as well as postgres
  - Allows subscriptions to react to DPAPI-related events (e.g. new backup key, new plaintext masterkey, etc.)
- `registry_hive` parsing module that extracts bootkeys + local accounts + lsa secrets from linked hives
- Refactored file enrichment web API code to be more modular
- API route to submit DPAPI credential material
- Auto-building API documents for ./docs/api.md from the FastAPI routes in `web_api` container
- Documentation for "Containers" and LLM functionality
- Changed default FileList view to All Files, added unviewed indicator dot, and change search default to always include wildcards.

### Changed

- Standardize logging + fix suppressed logs
- DPAPI keys carved from LSASS dumps now saved via the nemesis_dpapi library

### Fixed

- Frontend live file reload
- `certificate` and `keytab` file enrichment modules


## [2.1.2] - 2025-08-22

### Added

- Ability to drag/drop folders onto the file upload page
- basic `triage` container greatly expanded to `agents`
  - JWT + finding validator agents implemented
  - Generalized/expandable agent infrastructure built
  - Confidence score, explanation, and risk detail returned by finding triage
  - "triage consensus" added for multiple triage values for the same file
- Tracing for `agents` added with Arize Phoenix (/phoenix, if --monitoring is enabled)
  - Token costs pulled from LiteLLM instance and manually synced to Phoenix for cost tracking
- Triage details added to finding table entries and findings modal
- Settings frontend page now has commit/build date/etc. info and Slack alert channel info (if configured)
- Repeat option added to submit script
- Conditionally shown "Agents" page in the frontend that shows current agents and token spend stats
  - Also allows for editing Agent prompts in the UI

### Changed

- "explanation" field added to the findings_triage_history table in the schema
- Help page in frontend only shows routes for services that are enabled
- Logs suppressed during Dapr replay (only show on first run)
- Removed loud FastAPI tracer
- Enrichment modules rolled into one activity (no longer each their own) for optimization
  - Also means a reduction in file download actions for enrichment modules - modules modified to support this
- LLM credential analysis and text summarization enrichment modules ported to `agents`

### Fixed

- Markdown escape for displayed extracted hashes
- Fixed PE parsing not throwing an exception
- Fixed runtime deprecation warning
- Maintain references to various asyncio tasks


## [2.1.1] - 2025-08-01

### Added

- LiteLLM server (with "llm" profile in Docker) to serve future LLM integrations
  - Includes cost limits
- Display/linking to originating container for files derived from containers
- Support for include/exclude filters for the `/containers` API
  - Added filter support into `cli` container + submit.sh
- Processing for a number of disk image formats
- File monitoring for (large) containers copied to MOUNTED_CONTAINER_PATH
  - Containers have files extracted + processed
  - Used for workflows with very large containers/disk images
- Velociraptor connector (server event .yaml option)
- `noseyparker_scanner` now can scan zips and .git repos
  - Includes relevant match info in results (can be set by ENV vars)

### Changed

- Expired containers now cleaned up
- Made "timestamp" and "expiration" submission fields optional (filled with defaults)
- Bumped Dapr version to 1.15.8
- Filtering by URL for containers
- Bulk enrichment system now uses pub/sub
- `triage` connecter now uses LiteLLM for models via Rigging
- Pagination in FileList view for large number of files

### Fixed

- "source" field propagation for containers
- Container filtering in dashboard
- Arguments with value ordering error in submit.sh


## [2.1.0] - 2025-07-20

### Added

- Retries for submit.py
- `3_workflow_performance.ipynb` Jupyter notebook to assess pipeline performance
- "source" field (to represent hostname, source site, etc.) integrated into schema + frontend
- Start of bulk-enrichment re-rerunning, including re-running Yara rules from the dashboard
- New system for large "container" triaging
  - New `/api/containers` route
  - Container process tracking system using pub/sub from `file_enrichment` -> `web_api`
  - Live updating container tracking in the dashboard (new "Containers" tab)
  - submit.sh/monitor.sh scripts now can submit "containers"
- Internal queues now cleaned on up system delete/reset
- PostgreSQL NOTIFY/LISTEN system for `file_enrichment` workers

### Changed

- Timeouts/improved submit logic for the web_api
- Bumped Dapr version to 1.15.6
- Combined `dotnet_api` and `InspectAssembly` into single, streamlined pure .NET `dotnet_service` container
- Eliminated the internal file-enrichment queue
  - Now relies on the Dapr pub/sub queue (RabbitMQ) to provide backpressure
- Stale workflows periodically cleaned up

### Fixed

- Limits/concurrency fixes for NoseyParker scanner to prevent OOM errors
- Implemented queue/workflow persistence
  - RabbitMQ queues now restored properly even if containers are completely removed
  - In-flight workflows re-submitted for processing


## [2.0.1]

### Changed

- Conditionally start trace logging
- Reverted Grafana to anonymous auth (still behind common basic auth)
- Dashboard status updates on Yara engine reloads for rule changes

### Fixed

- Yara rule match errors when a rule description wasn't present
- Don't exit when `cli` folder monitoring starts on an empty folder
- Fix for using custom SSL certificates


## [2.0.0] - 2025-06-27

Complete, nearly ground-up rewrite of the 1.0 branch.

### Changed

- Almost too many things to count.
- k3s support dropped (for now) for Docker for more rapid development
- General-data-modeling approach abandoned to focus (for now) solely on file enrichment
    - MASSIVELY simplify the data schema: just `file` and `file_enriched`
- Droped rarely-used, performance heavy functionality (NLP embedding models, top 10k password cracking, etc.)
- Eliminated Elasticsearch, relying solely on Postgres for final data storage.
- Heavy [Dapr](https://dapr.io/) integration including Dapr workflows for durability + tracing
- Completely new, custom React dashboard (dropping Streamlit)
- Introduced "findings" and "transforms" concepts emitted from process files
- Alerting generalized with [Apprise](https://github.com/caronc/apprise/)
- New alerting/logging/tracing infrastructure (Loki, Jaeger, etc.)
- Dynamic Yara rule deployment
- Dropped S3 support (for now) - solely local Minio for datalake
- Dropped Protobufs for increased flexibility
- `cli` now Docker based
- Production now building + publishing via GitHub actions/workflows
- Customized Nosey Parker Rust service
- Several file enrichment modules added
- Jupyter notebooks added


## [1.0.0] - 2024-04-25

### Added

- Proper host and temporal modeling
- Helm charts for deployment and publishing of images to [Dockerhub](https://hub.docker.com/u/specterops)
- Hasura API endpoint
- Additional documentation, including (finally) a usage guide
- Hosting of documentation on [GitHub Pages](https://specterops.github.io/Nemesis/)
- `monitor` command to submit_to_nemesis.sh for continual file submission
- Jupyter notebooks back into the stack
- Processing for Chromium JSON cookie dumps
- Automatic expunging of expired data via the `data_expunge` task

### Changed

- Dropped Docker/Minikube support, replaced with k3s
- Drastically simplified/streamlined setup process
- Any compatible file is now handled by Apache Tika instead of a subset
- Removed the Tensorflow model hosting and DeepPass as the model just wasn't accurate enough to be useful
- Streamlined NLP indexing to prevent choking and exposed a /nlp/ route for search
- Streamlined hash cracking and added in deduplication so hashes aren’t cracked twice
- Revamped text search to use fuzzy search fused with semantic search
- Countless Dashboard changes

### Fixed

- Too many bugs to count
