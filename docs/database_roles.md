# Database roles

Every PostgreSQL object Nemesis creates belongs to the role `nemesis`, and no component logs in as it. Each component
logs in as a role of its own, granted only what its code does. The same SQL sets this up for both deployments:

- **Bundled PostgreSQL** (Docker Compose, and the Helm chart's default behind PgBouncer). The image runs the files in
  `infra/postgres` when its volume is first created, as its bootstrap superuser `nemesis`:
  - `01-schema.sql` and `02-seed.sql`: the schema, the roles and their grants;
  - `03-bundled.sh`: what only this server has, which is the `litellm` and `phoenix` databases (with
    `litellm-database.sql.in` and `phoenix-database.sql.in`), `nemesis_exporter` and `nemesis_pgbouncer`;
  - `04-api-password.sh`: each role's password, from `NEMESIS_<NAME>_DB_PASSWORD`.
- **Amazon RDS** (`POSTGRES_AUTH=rds-iam`). `python -m common.db_bootstrap` creates the same roles, each with `rds_iam`
  and no password. It also creates the databases and then runs the same files as `nemesis`. Here `nemesis` cannot log in.

The tables below are the declared privileges. `libs/common/tests/test_database_roles_postgres.py` reads them and fails
when a database initialised either way grants a role more or less than they say. Change them together with the SQL.

## The roles

| Role | Used by | Logs in to |
|---|---|---|
| `nemesis` | nobody at run time: it owns the application's objects (the bundled server's bootstrap superuser; on RDS it cannot log in) | |
| `nemesis_web` | web-api's own pool: sign-in, accounts, grants, projects, the MCP server's actions and the agent runs calling it, container uploads, object keys | enrichment |
| `nemesis_api` | web-api's per-request pool. It sees only the caller's projects (row-level security) | enrichment |
| `nemesis_enrichment` | file-enrichment, with libs/file_enrichment_modules, libs/chromium, libs/nemesis_dpapi and libs/file_linking | enrichment |
| `nemesis_conversion` | document-conversion | enrichment |
| `nemesis_decompiler` | decompiler-service | enrichment |
| `nemesis_housekeeping` | housekeeping | enrichment |
| `nemesis_agents` | the agents service | enrichment, litellm, phoenix |
| `nemesis_alerting` | alerting (only the functions of the `alerting` schema) | enrichment |
| `nemesis_hasura` | Hasura (its data source and its metadata) | enrichment |
| `nemesis_litellm` | LiteLLM; owns the `litellm` database | litellm |
| `nemesis_phoenix` | Phoenix; owns the `phoenix` database | phoenix |
| `nemesis_dapr` | the Dapr state store, loaded by the sidecars of file-enrichment, document-conversion and archive-worker; owns the schema `dapr` | enrichment |
| `nemesis_exporter` | postgres-exporter (bundled only), a member of `pg_monitor` | enrichment |
| `nemesis_pgbouncer` | PgBouncer's `auth_user` (bundled only) | enrichment |

No role but `nemesis` (the bundled server's bootstrap user) is a superuser. No role may create databases or roles,
replicate or bypass row-level security.

## Tables and views

Letters: `r` SELECT, `a` INSERT, `w` UPDATE, `d` DELETE, `m` MAINTAIN (VACUUM, ANALYZE). A `*` after a letter means
only some columns; [Column privileges](#column-privileges) lists them. An empty cell means nothing. No other role has
any privilege on a table or view. `nemesis_alerting` has none at all: it calls functions.

<!-- matrix:tables -->
| Object | web | api | enrichment | conversion | decompiler | housekeeping | agents | hasura |
|---|---|---|---|---|---|---|---|---|
| public.projects | raw | r | r | r | r | rw | r | r |
| public.project_lifecycle | r | r |  |  |  | r |  |  |
| public.project_expunge_runs | r |  |  |  |  | raw |  |  |
| public.project_keys | ra |  |  |  |  | rd |  |  |
| public.housekeeping_status |  |  |  |  |  | raw |  |  |
| public.files |  | rawd | raw |  |  | rdm |  | r |
| public.files_enriched |  | rawd | raw | r | r | rdm | r | rw* |
| public.enrichments |  | rawd | raw |  | r | rdm |  | r |
| public.transforms |  | rawd | rawd | r*a | rw | rdm | r | r |
| public.plaintext_content |  | rawd | rad |  |  | rdm |  | r |
| public.document_search_results |  |  |  |  |  |  |  | r |
| public.file_tags |  | ra |  |  |  |  |  | ra* |
| public.files_view_history |  | rawd |  |  |  | rdm |  | ra* |
| public.files_feedback |  | rawd |  |  |  | rdm |  | ra*w* |
| public.findings |  | rawd | raw |  |  | rdm | r | r |
| public.findings_triage_history |  | rawd |  |  |  | rdm | r | ra* |
| public.workflows | d | r | raw | raw |  | rdm | r* | r |
| public.container_processing | r | r | raw |  |  | rdm |  | r |
| public.archive_worker_requests | rad |  | rad |  |  | rdm |  |  |
| public.file_listings |  | r | raw |  |  | rdm |  | r |
| public.file_linkings |  | r | raw |  |  | rdm |  | rd |
| public.yara_seed_rules |  |  | rawd |  |  |  |  |  |
| public.yara_rules |  | r | rw |  |  | rdm |  | ra*w* |
| public.yara_rulesets |  |  | rw |  |  |  |  |  |
| public.symbol_stores |  |  |  |  | raw |  |  | ra*w*d |
| public.mcp_actions | raw |  |  |  |  | rwdm | r* |  |
| public.agent_definitions | r |  |  |  |  | r | rawd |  |
| public.agent_runs | r* |  |  |  |  | rdm | rawd |  |
| public.agent_batches |  |  |  |  |  | rdm | rawd |  |
| public.agent_spend |  |  |  |  |  | rd | rawd |  |
| public.agent_global_pause | r* |  |  |  |  |  | rawd |  |
| public.agent_litellm_keys |  |  |  |  |  |  | rawd |  |
| public.chat_sessions |  |  |  |  |  | rwdm | rawd |  |
| public.chat_messages |  |  |  |  |  | rdm | rawd |  |
| chromium.history |  | rawd | raw |  |  | rdm |  | r |
| chromium.downloads |  | rawd | raw |  |  | rdm |  | r |
| chromium.logins |  | rawd | raw |  |  | rdm |  | r |
| chromium.cookies |  | rawd | raw |  |  | rdm |  | r |
| chromium.state_keys |  | rawd | raw |  |  | rdm |  | r |
| chromium.chrome_keys |  | rawd | raw |  |  | rdm |  | r |
| dpapi.masterkeys |  | rawd | raw |  |  | rdm |  | r |
| dpapi.domain_backup_keys |  | rawd | raw |  |  | rdm |  | r |
| dpapi.system_credentials |  | rawd | ra |  |  | rdm |  | r |
| dapr.dapr_state |  |  |  |  |  | rd |  |  |
| auth.users | rawd |  |  |  |  |  | r* |  |
| auth.roles | rawd |  |  |  |  |  | r |  |
| auth.role_permissions | rad |  |  |  |  |  |  |  |
| auth.grants | rawd |  |  |  |  |  |  |  |
| auth.grant_events | r |  |  |  |  |  |  |  |
| auth.groups | rawd |  |  |  |  |  |  |  |
| auth.group_members | rad |  |  |  |  |  |  |  |
| auth.sessions | rad |  |  |  |  |  |  |  |
| auth.login_failures | rawd |  |  |  |  |  |  |  |
| auth.operations_passes | rad |  |  |  |  |  |  |  |
| auth.oidc_logins | rad |  |  |  |  |  |  |  |
| auth.sso_codes | rad |  |  |  |  |  |  |  |
| auth.api_tokens | raw |  |  |  |  |  | r* |  |
| auth.delegated_tokens | rad |  |  |  |  |  | rad |  |
| auth.cli_codes | rawd |  |  |  |  |  |  |  |
| auth.cli_logins | raw |  |  |  |  |  |  |  |
| auth.cli_access_tokens | rad |  |  |  |  |  |  |  |
| auth.connectors | rawd |  |  |  |  |  |  |  |
| auth.user_connections | rawd |  |  |  |  |  |  |  |
| auth.connector_logins | rad |  |  |  |  |  |  |  |
| auth.tool_settings | raw |  | r |  |  |  | r |  |
| auth.project_tools | raw |  | r |  |  |  | r |  |
| auth.project_alert_destinations | rawd |  |  |  |  |  |  |  |
| auth.project_alert_settings | raw |  |  |  |  |  |  |  |
| auth.deployment_alert_destinations | rawd |  |  |  |  |  |  |  |
| auth.effective_system_grants | r |  |  |  |  |  | r |  |
| auth.effective_grants | r |  |  |  |  |  |  |  |
| auth.user_permissions | r |  |  |  |  |  | r | r |
| auth.project_access | r |  |  |  |  |  | r | r |
<!-- /matrix:tables -->

### Column privileges

Hasura writes only the columns its insert and update permissions in `infra/hasura/metadata/tables.yaml` name.
Columns that a permission's `set` fills (`automated`, `username`) are included. Hasura reads whole rows: its mutations
return every column. Document conversion reads only the two columns its insert's conflict target names. web-api reads
of an agent run only what deciding whether its delegated token may call the MCP server takes, never its input or output.
The agents service reads no password or token hash, and of `mcp_actions` and `workflows` only what its triage consensus
and file trigger use.

<!-- matrix:columns -->
| Object | Role | Privilege | Columns |
|---|---|---|---|
| public.transforms | conversion | r | object_id, transform_object_id |
| public.files_enriched | hasura | w | file_tags |
| public.file_tags | hasura | a | tag_name |
| public.files_view_history | hasura | a | automated, object_id, username |
| public.files_feedback | hasura | a | automated, comments, missing_file_viewer, missing_parser, object_id, sensitive_info_not_detected, username |
| public.files_feedback | hasura | w | automated, comments, missing_file_viewer, missing_parser, sensitive_info_not_detected, username |
| public.findings_triage_history | hasura | a | automated, finding_id, username, value |
| public.yara_rules | hasura | a | content, enabled, name, project_id, source |
| public.yara_rules | hasura | w | content, enabled, updated_at |
| public.symbol_stores | hasura | a | auth_secret, auth_type, enabled, name, priority, url |
| public.symbol_stores | hasura | w | auth_secret, auth_type, enabled, priority, url |
| public.workflows | agents | r | object_id, runtime_seconds, start_time, status |
| public.mcp_actions | agents | r | agent_name, id |
| public.agent_runs | web | r | agent_name, definition_snapshot, id, principal_user_id, project_id, status, trigger_type |
| public.agent_global_pause | web | r | id, paused |
| auth.users | agents | r | disabled, id, kind, password_must_change, username |
| auth.api_tokens | agents | r | expires_at, id, revoked_at, user_id |
<!-- /matrix:columns -->

### Sequences

A role may use a table's sequence (`USAGE`) exactly when it may insert into that table, whether into the whole table
or into some of its columns. A `DO` block at the end of `01-schema.sql` grants these, and the test checks the rule.

### Row-level security

Every table with row-level security has two kinds of policy:

- `project_access` is for `nemesis_api`. A row is visible only in the caller's projects that grant the table's
  permission.
- `service_access` is for the other roles granted anything on the table. Every row is visible to them: these services
  work across projects, and each checks its callers itself where it acts for one.

The chats (`chat_sessions`, `chat_messages`) are the exception. Each belongs to one user, so `nemesis_agents` has
`chat_owner` there instead of `service_access`. It sees only the chats of the user that its transaction names
(`SET LOCAL nemesis.chat_user_id`), and a transaction that names none sees no chat. `service_access` names the other
roles, which is only housekeeping.

A role that is not in a table's policies sees no row of it, even if it were ever granted the table by mistake. The
test checks that `service_access` names exactly the roles of the matrix above, apart from `nemesis_api` (and
`nemesis_agents` on the chats), and that `chat_owner` is as `01-schema.sql` makes it. Policies are
used rather than `BYPASSRLS` for two reasons: they keep the rule per table, and on RDS only `rds_superuser` can grant
`BYPASSRLS`.

## Functions

`EXECUTE` on functions that run as their owner (`SECURITY DEFINER`) is revoked from `PUBLIC` and granted as listed.
Every such function pins `search_path` and ends it with `pg_temp`, so no caller's object can stand in for one it uses.

Trigger functions that change tables other than their own also run as `nemesis`:

- `set_project_from_file` and `set_project_from_finding`;
- `set_finding_latest_triage`, `set_finding_file_path`, `propagate_file_path_to_findings`, `update_file_findings_count`;
- `bump_yara_ruleset_version`;
- `auth.record_grant_event` and `auth.drop_alert_destination`;
- `reject_closed_project` and `start_project_yara_ruleset` (these two already did).

So a role that writes a table needs no rights on the tables its triggers keep in step. For example, inserting a
triage entry updates the finding without the role holding `UPDATE` on `findings`. PostgreSQL does not check `EXECUTE`
when a trigger fires, and nobody can call a trigger function directly, so these keep `PUBLIC`'s default.

Other functions keep `PUBLIC`'s `EXECUTE` and run as their caller, who needs the rights on what they read:

- `search_documents`, `files_enriched_findings_count`, `file_listing_parent`, the `get_path_*` helpers;
- the extensions' functions.

<!-- matrix:functions -->
| Function | Callers |
|---|---|
| auth.current_projects(text) | agents, api, web |
| public.seed_yara_rules(uuid) | enrichment |
| public.archive_worker_demand() |  |
| alerting.alerts_on(uuid) | alerting |
| alerting.project_name(uuid) | alerting |
| alerting.alert_destination(uuid) | alerting |
| alerting.deployment_destination(text) | alerting |
| alerting.alert_settings(uuid) | alerting |
| alerting.pending_feedback(integer) | alerting |
| alerting.mark_feedback_sent(uuid) | alerting |
| alerting.claim_triaged_findings(integer) | alerting |
| alerting.claim_untriaged_finding(bigint, text[]) | alerting |
| agents.record_triage_failure(uuid, text) | agents |
| agents.revoke_agent_account_tokens() | agents |
| agents.approved_run_agent_action(bigint, uuid, uuid, uuid, text) | agents |
| agents.waiting_action_counts() | agents |
| pgbouncer.user_lookup(text) | pgbouncer |
<!-- /matrix:functions -->

`public.archive_worker_demand()` (how much work the archive worker has) is called by no service. The Helm chart's
bundled server grants it to `nemesis_keda`, the login of KEDA's scaler, which may do nothing else
(`k8s/helm/nemesis/files/05-keda-role.sh`; not on RDS).

`pgbouncer.user_lookup` exists on the bundled server only. In the `litellm` and `phoenix` databases `nemesis_agents`
may call one function each, owned by that database's role (see [LiteLLM and Phoenix](#litellm-and-phoenix)).

## Schemas and databases

`PUBLIC` has no privilege on the schema `public` or on the database `enrichment`. No role but `nemesis` may create
anything in either: no schema, table or temporary table.

<!-- matrix:schemas -->
| Schema | USAGE |
|---|---|
| public | agents, api, conversion, decompiler, enrichment, hasura, housekeeping, web |
| auth | agents, api, enrichment, hasura, web |
| chromium | api, enrichment, hasura, housekeeping |
| dpapi | api, enrichment, hasura, housekeeping |
| alerting | alerting |
| agents | agents |
| dapr | housekeeping |
| pgbouncer | pgbouncer |
<!-- /matrix:schemas -->

The schema `dapr` belongs to `nemesis_dapr` and `hdb_catalog` to `nemesis_hasura`. Their owners may do anything in
them; nobody else is granted anything there but the above.

<!-- matrix:databases -->
| Database | CONNECT |
|---|---|
| enrichment | agents, alerting, api, conversion, dapr, decompiler, enrichment, exporter, hasura, housekeeping, pgbouncer, web |
| litellm | agents, litellm |
| phoenix | agents, phoenix |
<!-- /matrix:databases -->

`litellm` and `phoenix` are owned by their product's role. `nemesis_exporter` and `nemesis_pgbouncer` exist on the
bundled server only. That server's maintenance databases `postgres` and `template1` take only its bootstrap superuser.

## Why each role has what it has

### nemesis_web

The audit covered the `projects/web_api` code that runs outside a request. That covers:

- authentication on every request (tokens, sessions, CLI sign-ins, permissions);
- the account, group, role and grant pages, and sign-in with SSO;
- projects and their tools and alert settings;
- connectors;
- the MCP server's actions (`mcp_actions`), with `auth.current_projects` for the caller's projects;
- the imports of archives and disk images, which it reports and releases object keys for (`container_processing`,
  read only: file-enrichment runs them), and its requests to the archive worker (`archive_worker_requests`);
- the object-key keyring (`project_keys`, insert only);
- the deletion of every workflow row in a full wipe (`DELETE` on `workflows`, nothing else there).

It reads `agent_definitions` to keep tokens away from the agents' service accounts. When an agent run calls the MCP
server with its delegated token, web-api checks the run first: that it is running, its agent's switches and policy,
and the global pause (`agent_runs` and `agent_global_pause`, a few columns each). It mints the delegated tokens it
calls the agents service with (`auth.delegated_tokens`). It writes no project data: a request's own queries run as
`nemesis_api`, and so do an agent run's MCP calls, as the run's principal. `UPDATE` on a table is also needed where the code locks rows with
`SELECT ... FOR UPDATE`.

### nemesis_api

Unchanged. Its grants and its `project_access` policies are in the "ROW-LEVEL SECURITY FOR web-api" section of
`01-schema.sql`. It has `USAGE` only on the sequences of the tables it may insert into. Before, it had them on every
sequence of its schemas.

### nemesis_enrichment

The broadest writer, because file enrichment produces most of the project data:

- the file and its results (`files`, `files_enriched`, `enrichments`, `transforms`, `plaintext_content`, `findings`);
- workflow tracking (`workflows`), including the timeout sweep and the expunge route's cancellation;
- the imports of archives and disk images it runs (`container_processing`) and its listing requests to the archive
  worker (`archive_worker_requests`, inserted and deleted);
- the file browser tables (libs/file_linking);
- the YARA seed rules, rule sets and compile errors (`seed_yara_rules` copies the seed rules into new projects as
  `nemesis`);
- Chromium and DPAPI material, through libs/chromium and libs/nemesis_dpapi.

It reads `projects` and the tool switches (`auth.tool_settings`, `auth.project_tools`) to skip closed projects and
tools that are switched off. `DELETE` is granted only where the code deletes:

- `transforms`, when a module's transforms are replaced;
- `plaintext_content`, when the chunks are replaced;
- `yara_seed_rules`.

The DPAPI storage's unused delete functions are not granted.

### nemesis_conversion and nemesis_decompiler

- `nemesis_conversion` inserts its transforms and tracks its workflows. Its insert skips duplicates (`ON CONFLICT
  (object_id, transform_object_id) DO NOTHING`), and PostgreSQL requires `SELECT` on the columns a conflict target
  names, so it may read those two columns and no others. It needs no `UPDATE`.
- `nemesis_decompiler` keeps its symbol stores and updates the progress of its transforms. Its `UPDATE` filters on the
  status, so it needs `SELECT` too.
- Both read `files_enriched` and a project's state; the decompiler also reads `enrichments`.

### nemesis_housekeeping

Housekeeping deletes everything a project holds when its retention ends. That is why it has `SELECT` and `DELETE` on
every table of project data (`common.data_registry.PROJECT_TABLES`, plus `project_keys`):

- it deletes in batches by `ctid`;
- it verifies with `EXISTS` that nothing is left;
- it vacuums each table afterwards, hence `MAINTAIN`, which PostgreSQL 17+ grants without ownership.

It also:

- claims a project for expunging (`UPDATE` on `projects`);
- records each stage in `project_expunge_runs`;
- records each cleanup run in `housekeeping_status`, for the stalled-cleanup check;
- deletes an expunged project's workflow state from `dapr.dapr_state`;
- trims old agent runs, batches and spend;
- deletes the chats whose last turn is older than `CHAT_RETENTION_DAYS`, with their turns' runs. It locks each chat
  while it does (`SELECT ... FOR UPDATE`, hence `UPDATE` on `chat_sessions`);
- clears the content of decided MCP actions (`UPDATE` on `mcp_actions`).

It has no DDL and no `UPDATE` on project data. The triggers its deletes fire run as `nemesis`: the findings count of a
file, a YARA rule set's version, and a closed project's alert destination.

### nemesis_agents

The agents service changes Nemesis data only through web-api's MCP tools, as each run's principal. The built-in
agents' output handlers write findings, triage entries and transforms that way too. As itself it writes only:

- its own tables (`agent_definitions`, `agent_runs`, `agent_batches`, `agent_spend`, `agent_global_pause`,
  `agent_litellm_keys`, which holds the LiteLLM keys it made);
- the chats (`chat_sessions`, `chat_messages`), one user's at a time (`chat_owner`, see
  [Row-level security](#row-level-security)).

It reads what its dispatcher, input builders, triage consensus and the access check before a run need. That is
`projects`, `files_enriched`, `findings`, `findings_triage_history` and `transforms`, plus two columns of `mcp_actions`
(whether a triage entry's action was an agent's) and four of `workflows` (whether a file's enrichment finished, for the
`file` trigger). It reads across projects on purpose: the runner checks the run's principal before a builder reads
anything.

It authenticates its callers with web-api's delegated tokens only, and checks a run's principal itself. For that it
reads:

- `auth.delegated_tokens`;
- the columns of `auth.users` and `auth.api_tokens` that hold no secret;
- roles, the tool switches and the access views (`auth.project_access`, `auth.effective_system_grants`,
  `auth.user_permissions`);
- `auth.current_projects`.

It mints each run's delegated token for web-api's MCP server and deletes it after the run (`INSERT` and `DELETE` on
`auth.delegated_tokens`). Minting means it can act as any user, so it stays as trusted as web-api.

What else it does is a `SECURITY DEFINER` function of the schema `agents`, each doing one narrow thing:

- `record_triage_failure`: the `not_triaged` entry of a failed triage run, so that alerting sends the alert it held;
- `revoke_agent_account_tokens`: at its start, revoking the API tokens of the agents' service accounts;
- `approved_run_agent_action`: whether a `run_agent` action was approved, without reading the action;
- `waiting_action_counts`: how many writes each agent has waiting for approval, for the dispatcher's cap.

### nemesis_hasura

Hasura serves the tables, views and functions in `infra/hasura/metadata` to its one client role, `user`. Its
permissions (project filters, columns) are Hasura's. The database grants:

- `SELECT` on every tracked table and view (Hasura's mutations return whole rows);
- the insert, update and delete privileges its permissions use, on the columns they name.

Row-level security lets it see every row (`service_access`); Hasura's own filters do the rest.

Hasura has no event triggers, actions, remote schemas or cron triggers here. So it needs no `TRIGGER` and creates
nothing outside `hdb_catalog`. That schema is its role's, made by `01-schema.sql`, and Hasura fills it at its first
start. `pgcrypto` is installed up front: Hasura refuses to start without it and only creates it when it is missing.
Hasura's function introspection lists the tables a function returns through `information_schema`, which shows only
tables its user holds a privilege on. That is satisfied, because `document_search_results` is readable.

### nemesis_alerting

Unchanged: `USAGE` on `alerting` and `EXECUTE` on its functions. These run as `nemesis` and hand over only what an
alert says.

### nemesis_dapr

It owns the schema `dapr` and its two tables, `dapr.dapr_state` and `dapr.dapr_metadata`, and nothing else. Dapr's
PostgreSQL state store (v2) does DDL on its tables at every start, so it must own them:

- `CREATE TABLE IF NOT EXISTS`, which needs `CREATE` on the schema even when the table exists;
- its migrations, which add an index and a `row_id` column.

`01-schema.sql` makes the tables first, without that index, so they get their autovacuum settings. The components
name the tables with the schema (`tablePrefix: dapr.dapr_`, `metadataTableName: dapr.dapr_metadata`), so the role
needs no `search_path`.

Only the sidecars of file-enrichment, document-conversion, archive-worker and agents log in as it. With the bundled
database each holds its URL in its own secrets file; on RDS each of those pods' IAM roles may connect as
`nemesis_dapr` (archive-worker's as nothing else), which the pod's app container can use too
([Network](network.md#the-archive-worker)).

### LiteLLM and Phoenix

Each owns its database and creates its tables there at its start: Prisma migrations, Alembic. Neither creates
extensions. `nemesis_agents` may connect to both, but the schema `public` there is closed to it (and to everyone but
the owner). That is because the tables don't exist when the database is set up, and a default privilege would reach
every one of them, including LiteLLM's keys and credentials. Instead, each database has a schema `nemesis` with one
function the owner runs for the agents:

- `litellm`: `nemesis.spend_totals()`, the summed cost and tokens of `LiteLLM_SpendLogs` (the agents'
  `GET /agents/spend-data`);
- `phoenix`: `nemesis.set_model_pricing(model, input_rate, output_rate)`. It creates the model in `generative_models`
  if missing and replaces its `token_prices`. This is the pricing sync at the agents' start, which writes, not reads.

Both were tried against LiteLLM v1.111.0 and Phoenix 22.1.0 with their databases set up this way. Their migrations
ran, the functions worked, and the role was refused the tables.

### nemesis_exporter and nemesis_pgbouncer

These two exist on the bundled server only.

- `nemesis_exporter` is a member of `pg_monitor` and may connect to `enrichment`.
- `nemesis_pgbouncer` may connect to `enrichment` and call `pgbouncer.user_lookup(name)`, nothing else. PgBouncer's
  `auth_query` is `SELECT * FROM pgbouncer.user_lookup($1)`, run in `enrichment` (`auth_dbname`). The function returns
  the name and SCRAM secret of a login role that is not a superuser, or no row. It runs as the bootstrap superuser,
  because only superusers may read `pg_shadow`.

## Unchanged behaviour to keep in mind

- `REVOKE ALL ON SCHEMA public FROM PUBLIC` also removes `PUBLIC`'s use of the extensions' functions in `public`, such
  as `pg_trgm` and `pgcrypto`. The roles granted `USAGE` above keep them.
- On RDS, `nemesis` is a member of `nemesis_dapr` and `nemesis_hasura`, so that `01-schema.sql`, run as `nemesis`,
  can make their schemas. The master user is a member of `nemesis`, `nemesis_litellm` and `nemesis_phoenix`, to create
  what they own.
