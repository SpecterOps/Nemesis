# Enrichment API

**Version:** 0.1.0

API for file enrichment services

This documentation is automatically generated from the OpenAPI specification.

---

## Agents

### `GET /agent-batches`

List agent batches

The batches the caller may see (their projects', the active project's in the web interface, within their token's limit), newest first, with their status (running, completed, cancelled, or stopped while the agent can't run, with the reason) and their runs counted by status. Needs agents:Run.

**Parameters:**

- `agent` (unknown, optional): Only this agent's batches
- `status` (unknown, optional): Only batches in this status: running, completed, cancelled, stopped
- `limit` (integer, optional): At most this many batches (has_more says if there are more)
- `offset` (integer, optional): Skip this many batches

**Returns:** 200 on success

---

### `GET /agent-batches/{batch_id}`

Get an agent batch

One batch: its selection, status, runs counted by status and its first failed runs (run id, error kind, error); 404 when the caller may not see it. Needs agents:Run.

**Parameters:**

- `batch_id` (string, **required**): The batch's ID

**Returns:** 200 on success

---

### `POST /agent-batches/{batch_id}/cancel`

Cancel an agent batch

Cancel a batch the caller can see, with its agent's run_permission: its queued runs are cancelled and its running ones finish (409 once it was cancelled or has completed).

**Parameters:**

- `batch_id` (string, **required**): The batch's ID

**Returns:** 200 on success

---

### `GET /agent-runs`

List agent runs

The runs the caller may see, newest first: those in their projects (the active project's), and a run with no project only to whoever started it and to holders of projects:AccessAll, never through a token limited to projects. Needs agents:Run.

**Parameters:**

- `agent` (unknown, optional): Only this agent's runs
- `status` (unknown, optional): Only runs in this status: queued, running, succeeded, failed, cancelled, budget_exceeded, skipped
- `object_id` (unknown, optional): Only runs about this file
- `finding_id` (unknown, optional): Only runs about this finding
- `batch_id` (unknown, optional): Only runs of this batch
- `limit` (integer, optional): At most this many runs (has_more says if there are more)
- `offset` (integer, optional): Skip this many runs

**Returns:** 200 on success

---

### `GET /agent-runs/{run_id}`

Get an agent run

One run in full (input, output, attempts, usage, error, tool calls); 404 when the caller may not see it. Needs agents:Run.

**Parameters:**

- `run_id` (string, **required**): The run's ID

**Returns:** 200 on success

---

### `POST /agent-runs/{run_id}/cancel`

Cancel an agent run

Cancel a queued or running run the caller can see, with its agent's run_permission (409 once it has ended).

**Parameters:**

- `run_id` (string, **required**): The run's ID

**Returns:** 200 on success

---

### `POST /agent-runs/{run_id}/rerun`

Re-run an agent run

Start a run the caller can see again, acting as the caller, checked as a start.

**Parameters:**

- `run_id` (string, **required**): The run's ID

**Returns:** 201 on success

---

### `GET /agents/definitions`

List agent definitions

Every agent definition with its effective limits, budget and write policy, its status (enabled, paused and why, the global pause, the dispatcher's last word), its spend over its budget period and its runs (queued, running, and the failure rate of those that ended in the last 24 hours). Needs agents:Run.

**Returns:** 200 on success

---

### `POST /agents/definitions`

Create an agent definition

Save a new, UI-defined agent (generic hooks only); 422 lists every problem in `problems`, 409 when the name is taken. Naming a service_account also needs users:Manage. Needs settings:Manage.

**Request Body:** JSON object

**Returns:** 200 on success

---

### `DELETE /agents/definitions/{name}`

Delete an agent definition

Delete a UI-defined agent; a built-in one can't be deleted (409): disable or reset it. Needs settings:Manage.

**Parameters:**

- `name` (string, **required**): The agent's name (its definition's slug)

**Returns:** 200 on success

---

### `GET /agents/definitions/{name}`

Get an agent definition

One agent definition, as the list shows it. Needs agents:Run.

**Parameters:**

- `name` (string, **required**): The agent's name (its definition's slug)

**Returns:** 200 on success

---

### `PUT /agents/definitions/{name}`

Save an agent definition

Save the definition (a built-in one keeps the edit over its default); 422 lists every problem in `problems`. Changing its service_account also needs users:Manage. Needs settings:Manage.

**Parameters:**

- `name` (string, **required**): The agent's name (its definition's slug)

**Request Body:** JSON object

**Returns:** 200 on success

---

### `POST /agents/definitions/{name}/reset`

Reset a built-in agent to its default

Restore a built-in agent's definition to its default, which it then follows again (409 for an agent that isn't built in). Needs settings:Manage.

**Parameters:**

- `name` (string, **required**): The agent's name (its definition's slug)

**Returns:** 200 on success

---

### `POST /agents/definitions/{name}/resume`

Resume a paused agent

Clear the agent's pause (after failed runs in a row, or a spent budget); `resumed` says whether it was paused. Needs settings:Manage.

**Parameters:**

- `name` (string, **required**): The agent's name (its definition's slug)

**Returns:** 200 on success

---

### `GET /agents/pause`

Get the global agent pause

Whether every agent is paused: by the AGENTS_PAUSED setting or by the switch (either one). Needs agents:Run.

**Returns:** 200 on success

---

### `PUT /agents/pause`

Switch the global agent pause

Body `{"paused": true, "reason": "..."}`. While on, no agent run starts; queued runs wait. It doesn't lift AGENTS_PAUSED. Needs settings:Manage.

**Request Body:** JSON object

**Returns:** 200 on success

---

### `POST /agents/{name}/batches`

Start or preview an agent batch

Body `{"selection": {...}, "input": {...}, "rerun": false, "dry_run": false}`. Runs the agent on every file (object_id agents: source, path_prefix, extensions, mime_types, tags, has_findings, or object_ids) or finding (finding_id agents: source, categories, min_severity, untriaged_only, triage_values, or finding_ids) of the active project (required) that the caller can see, acting as the caller. Items this agent already succeeded on are skipped unless rerun. With dry_run (200): matched, skipped_done, not_visible, would_create, over_limit against AGENT_MAX_BATCH_SIZE and the worst-case spend (price null with the reason when LiteLLM's prices can't be read); nothing is created. Without (201): batch_id and total. 422 for an agent that takes other input, a bad selection, no active project, too many items or nothing to run; 403 without the project or the agent's permissions; 409 while the agent is disabled or paused.

**Parameters:**

- `name` (string, **required**): The agent's name (its definition's slug)

**Request Body:** JSON object

**Returns:** 201 on success

---

### `POST /agents/{name}/runs`

Start an agent run

Body `{"input": {...}, "wait_seconds": optional, at most 60}`. The input is what the agent's input_kind takes: object_id (and target_language), finding_id, source (in the active project), text, or report_data. The run acts as the caller. Refused (403, naming it) when the caller lacks the agent's run_permission or a permission its writes need; 409 while the agent is disabled or paused.

**Parameters:**

- `name` (string, **required**): The agent's name (its definition's slug)

**Request Body:** JSON object

**Returns:** 201 on success

---


## Auth

### `POST /auth/cli/authorize`

Allow a command-line sign-in

The web interface's /cli-login page calls it when the signed-in user allows the CLI. The code goes to the CLI (by its loopback redirect URI, or pasted), which exchanges it at POST /auth/cli/token.

**Request Body:** `CliAuthorizeRequest` (JSON)

**Returns:** 200 on success

---

### `GET /auth/cli/logins`

List your command-line sign-ins

**Returns:** 200 on success

---

### `DELETE /auth/cli/logins/{login_id}`

Revoke a command-line sign-in

Its access and refresh tokens stop working at once. `nemesis logout` calls it with the sign-in's own access token.

**Parameters:**

- `login_id` (string, **required**):

**Returns:** 204 on success

---

### `POST /auth/cli/token`

Get command-line tokens

grant_type authorization_code (with code, code_verifier and redirect_uri) starts a sign-in; grant_type refresh_token swaps the refresh token for a new access token and refresh token. A refresh token used a second time revokes its sign-in.

**Request Body:** `CliTokenRequest` (JSON)

**Returns:** 200 on success

---

### `GET /auth/config`

How users can sign in

**Returns:** 200 on success

---

### `GET /auth/hasura`

Who a GraphQL request acts as

Hasura's authentication hook: Hasura calls it with the caller's Authorization header for every request and every new subscription connection, and applies the answer to its row filters.

**Returns:** 200 on success

---

### `POST /auth/login`

Sign in with a username and password

**Request Body:** `LoginRequest` (JSON)

**Returns:** 200 on success

---

### `POST /auth/logout`

End the current session

**Returns:** 204 on success

---

### `GET /auth/me`

The signed-in user

**Returns:** 200 on success

---

### `PUT /auth/me/project`

Choose the project the web interface works in

Remembered on the account, so every browser and sign-in starts there. It only tells the web interface where to start: requests are narrowed by the X-Nemesis-Project header alone.

**Request Body:** `SetActiveProjectRequest` (JSON)

**Returns:** 204 on success

---

### `GET /auth/oidc/callback`

Finish single sign-on

Where the identity provider sends the browser back. Redirects to the sign-in page.

**Parameters:**

- `state` (string, optional):
- `code` (string, optional):
- `error` (string, optional):

---

### `GET /auth/oidc/login`

Start single sign-on

Redirects the browser to the identity provider.

---

### `POST /auth/operations`

Open the operations tools in this browser

Sets the cookie the proxy asks for on the operations tools' paths. It ends with the session.

**Returns:** 204 on success

---

### `GET /auth/operations/check`

Whether a request may reach the operations tools

The proxy's forwardAuth check (Traefik forwards the request's headers): 204 lets the request through. A
browser opening a tool without a pass is sent to the web interface to get one; anything else gets 401.

**Returns:** 200 on success

---

### `PUT /auth/password`

Change your password

**Request Body:** `ChangePasswordRequest` (JSON)

**Returns:** 204 on success

---

### `POST /auth/sso/token`

Exchange a completed single sign-on for a session token

The sign-in page calls this after the identity provider sent the browser back. The one-time code is in a cookie the callback set; it works once, for a minute.

**Returns:** 200 on success

---

### `GET /permissions`

The permissions a role can hold

**Returns:** 200 on success

---

### `GET /roles`

List roles

**Returns:** 200 on success

---

### `POST /roles`

Create a role

**Request Body:** `CreateRoleRequest` (JSON)

**Returns:** 201 on success

---

### `DELETE /roles/{role_id}`

Delete a role

**Parameters:**

- `role_id` (string, **required**):

**Returns:** 204 on success

---

### `PATCH /roles/{role_id}`

Change a role

**Parameters:**

- `role_id` (string, **required**):

**Request Body:** `UpdateRoleRequest` (JSON)

**Returns:** 200 on success

---

### `GET /tokens`

List your API tokens

**Returns:** 200 on success

---

### `POST /tokens`

Create an API token

The token is in the response and can't be read again. It acts as you, with your current role and projects; `projects` limits it further.

**Request Body:** `CreateTokenRequest` (JSON)

**Returns:** 201 on success

---

### `DELETE /tokens/{token_id}`

Revoke an API token

**Parameters:**

- `token_id` (string, **required**):

**Returns:** 204 on success

---

### `GET /users`

List users

**Returns:** 200 on success

---

### `POST /users`

Create a user

**Request Body:** `CreateUserRequest` (JSON)

**Returns:** 201 on success

---

### `DELETE /users/{user_id}`

Delete a user

**Parameters:**

- `user_id` (string, **required**):

**Returns:** 204 on success

---

### `PATCH /users/{user_id}`

Change a user

**Parameters:**

- `user_id` (string, **required**):

**Request Body:** `UpdateUserRequest` (JSON)

**Returns:** 200 on success

---

### `GET /users/{user_id}/tokens`

List a user's API tokens

**Parameters:**

- `user_id` (string, **required**):

**Returns:** 200 on success

---

### `POST /users/{user_id}/tokens`

Create an API token for a service account

**Parameters:**

- `user_id` (string, **required**):

**Request Body:** `CreateTokenRequest` (JSON)

**Returns:** 201 on success

---

### `DELETE /users/{user_id}/tokens/{token_id}`

Revoke a user's API token

**Parameters:**

- `user_id` (string, **required**):
- `token_id` (string, **required**):

**Returns:** 204 on success

---


## Chatbot

### `POST /chatbot/stream`

Stream chatbot responses

Stream interactive chatbot responses for querying Nemesis data

**Request Body:** `ChatbotRequest` (JSON)

**Returns:** 200 on success

---


## Connectors

### `GET /connectors`

List connectors

The connectors, each with whether you have connected to it. Switched-off ones are listed only for holders of connectors:Manage.

**Returns:** 200 on success

---

### `POST /connectors`

Add a connector

The server's host must also be on the egress proxy's connectors allow-list.

**Request Body:** `CreateConnectorRequest` (JSON)

**Returns:** 201 on success

---

### `GET /connectors/oauth/callback/{connector_name}`

Finish connecting to a connector

Where a connector's authorization server sends the browser back. Redirects to the Connections settings.

**Parameters:**

- `connector_name` (string, **required**):
- `state` (string, optional):
- `code` (string, optional):
- `error` (string, optional):
- `iss` (string, optional):

---

### `DELETE /connectors/{connector_id}`

Delete a connector

Also removes every user's stored credential for it.

**Parameters:**

- `connector_id` (string, **required**):

**Returns:** 204 on success

---

### `PATCH /connectors/{connector_id}`

Change a connector

**Parameters:**

- `connector_id` (string, **required**):

**Request Body:** `UpdateConnectorRequest` (JSON)

**Returns:** 200 on success

---

### `POST /connectors/{connector_id}/connect`

Connect your account to a connector

For a `static_bearer` connector, send your token. For an `mcp_oauth` connector, send nothing and open the returned `authorization_url` in the same browser.

**Parameters:**

- `connector_id` (string, **required**):

**Request Body:** `ConnectRequest` (JSON)

**Returns:** 200 on success

---

### `DELETE /connectors/{connector_id}/connection`

Disconnect your account from a connector

Removes your stored credential. Access you approved at the server itself is revoked there.

**Parameters:**

- `connector_id` (string, **required**):

**Returns:** 204 on success

---


## Decompilation

### `POST /decompile`

Decompile a file

Start decompiling a PE, ELF or Mach-O file. With resolve_symbols (the default), the PDB of a PE is fetched from the enabled symbol stores first. The run shows as the file's `decompilation` transform with status queued, then running (with progress), and its output replaces it as the file's transforms. 409 while a run with the same decompiler is queued or running for the file. `options` are the decompiler's settings (GET /decompilers lists them); left out ones take their default, and an unknown option or value is a 400.

**Request Body:** `DecompileRequest` (JSON)

**Returns:** 202 on success

---

### `GET /decompilers`

List decompilers

The decompilers the Decompile button offers, the file formats each one loads, and whether it is installed

**Returns:** 200 on success

---


## Dpapi

### `POST /dpapi/credentials`

Submit DPAPI credential for masterkey decryption

Submit credential material to decrypt DPAPI master keys. Supports passwords, NTLM hashes, cred keys, domain backup keys, decrypted master keys, and Chromium app-bound-encryption keys.

**Request Body:** See OpenAPI spec for details

**Returns:** 200 on success

---


## Enrichments

### `GET /enrichments`

List enrichment modules

Get a list of all available enrichment modules

**Returns:** 200 on success

---

### `POST /enrichments/{enrichment_name}`

Run enrichment module

Start a run of a specific enrichment module on a file (returns once the run is scheduled)

**Parameters:**

- `enrichment_name` (string, **required**): Name of the enrichment module to run

**Request Body:** `EnrichmentRequest` (JSON)

**Returns:** 200 on success

---

### `POST /enrichments/{enrichment_name}/bulk`

Start bulk enrichment

Start bulk enrichment for a specific module against all files in the system using distributed processing

**Parameters:**

- `enrichment_name` (string, **required**): Name of the enrichment module to run

**Returns:** 200 on success

---

### `GET /enrichments/{enrichment_name}/bulk/status`

Get bulk enrichment status

Bulk enrichment status tracking has been simplified

**Parameters:**

- `enrichment_name` (string, **required**): Name of the enrichment module to check status for

**Returns:** 200 on success

---

### `POST /enrichments/{enrichment_name}/bulk/stop`

Stop bulk enrichment

Bulk enrichment cannot be stopped once tasks are published

**Parameters:**

- `enrichment_name` (string, **required**): Name of the enrichment module to stop

**Returns:** 200 on success

---


## File-Browser

### `GET /file-browser/children`

List one folder level of a source's file listings

Immediate sub-folders (first page only) and a keyset-paged list of files directly in `path`.

**Parameters:**

- `project` (string, **required**): Project the source belongs to
- `source` (string, **required**): file_listings source
- `path` (string, optional): Folder path without leading slash ('' for the root)
- `cursor` (unknown, optional): Return files after this path (next_cursor of the previous page)
- `limit` (integer, optional): Files per page
- `search` (unknown, optional): Case-insensitive substring filter on folder/file names

**Returns:** 200 on success

---

### `GET /file-browser/collection`

List paths that still need collection

Paged list of a source's needs_to_be_collected paths with the linkings that require them.

**Parameters:**

- `project` (string, **required**): Project the source belongs to
- `source` (string, **required**): file_listings source
- `offset` (integer, optional):
- `limit` (integer, optional):
- `search` (unknown, optional): Case-insensitive substring filter on the path

**Returns:** 200 on success

---

### `GET /file-browser/sources`

List file listing sources

Each project's sources in file_listings with their total and per-status listing counts.

**Returns:** 200 on success

---


## Files

### `POST /containers`

Submit large container file for processing with optional filtering

...

**Request Body:** See OpenAPI spec for details

**Returns:** 200 on success

---

### `GET /containers/{container_id}/status`

Get container processing status

Get the current processing status and progress of a submitted container

**Parameters:**

- `container_id` (string, **required**): Unique identifier of the container

**Returns:** 200 on success

---

### `POST /files`

Upload file with metadata

Upload a file using multipart/form-data with metadata.
    Returns an object_id for the uploaded file and submission_id for the metadata submission.

    `timestamp` and `expiration` must be ISO 8601 datetimes with a timezone (`Z` or an offset such as
    `+02:00`); times without one are rejected with 400. They are stored in UTC.

    Optional fields describe the file on its original system: `creation_time`, `access_time` and
    `modification_time` (timezone-aware like the above) and `security_info`
    (`{"owner": ..., "group": ..., "mode": <st_mode int>, "extra": {...}}`).

    Example:
    ```
    curl -k -H "Authorization: Bearer $NEMESIS_API_TOKEN" -F "file=@example.txt"          -F 'metadata={"agent_id":"agent123","project":"proj1","timestamp":"2024-01-29T12:00:00Z","expiration":"2024-02-29T12:00:00Z","path":"/tmp/example.txt"}'          https://nemesis:7443/api/files
    ```

    Example:
    ```
    curl -k -H "Authorization: Bearer $NEMESIS_API_TOKEN" -F "file=@example.txt"          -F 'metadata={"agent_id":"agent123","project":"proj1","path":"/tmp/example.txt"}'          https://nemesis:7443/api/files
    ```

    Example with original file times and ownership:
    ```
    curl -k -H "Authorization: Bearer $NEMESIS_API_TOKEN" -F "file=@example.txt"          -F 'metadata={"agent_id":"agent123","project":"proj1","path":"/tmp/example.txt","modification_time":"2024-01-28T09:15:00Z","security_info":{"owner":"alice","group":"staff","mode":33188}}'          https://nemesis:7443/api/files
    ```

**Request Body:** See OpenAPI spec for details

**Returns:** 200 on success

---

### `GET /files/{object_id}`

Download a file

Download a file by its object ID with optional raw format and custom filename

**Parameters:**

- `object_id` (string, **required**): Unique identifier of the file to download
- `raw` (boolean, optional): Whether to return the file in raw format
- `name` (string, optional): Custom filename for the downloaded file
- `offset` (integer, optional): Byte offset to start reading from
- `length` (integer, optional): Number of bytes to read (0 = entire file)

**Returns:** 200 on success

---

### `GET /files/{object_id}/image`

Show a file as an image

Serve a file for an image preview. Raster images are served as their image type; anything else is served as SVG only to an <img> (Sec-Fetch-Dest: image) and as plain text otherwise, so a preview opened in its own tab shows the source instead of running it.

**Parameters:**

- `object_id` (string, **required**): Unique identifier of the file to show

**Returns:** 200 on success

---

### `GET /files/{object_id}/project`

Which project a file is in

The project of a file (or a file's transform) in any of the caller's projects, whatever project the request names as active: the web interface uses it to offer switching to a linked file's project. 404 as for a file that doesn't exist when the file is in none of them.

**Parameters:**

- `object_id` (string, **required**): The file's object ID

**Returns:** 200 on success

---


## Projects

### `GET /people`

List who can be assigned to projects

Names and roles only, for those who assign people to projects without managing accounts.

**Returns:** 200 on success

---

### `GET /projects`

List the projects you can reach

**Returns:** 200 on success

---

### `POST /projects`

Create a project

Data can only be submitted to a project that exists. Needs projects:AccessAll too (which every role holding projects:Manage has).

**Request Body:** `CreateProjectRequest` (JSON)

**Returns:** 201 on success

---

### `DELETE /projects/{name}`

Delete a project that holds no data

**Parameters:**

- `name` (string, **required**):

**Returns:** 204 on success

---

### `PATCH /projects/{name}`

Describe, archive or reopen a project

**Parameters:**

- `name` (string, **required**):

**Request Body:** `UpdateProjectRequest` (JSON)

**Returns:** 200 on success

---

### `GET /projects/{name}/members`

List the people assigned to a project

**Parameters:**

- `name` (string, **required**):

**Returns:** 200 on success

---

### `DELETE /projects/{name}/members/{user_id}`

Remove someone from a project

Takes effect on their next request, including queries and subscriptions that are already open.

**Parameters:**

- `name` (string, **required**):
- `user_id` (string, **required**):

**Returns:** 204 on success

---

### `PUT /projects/{name}/members/{user_id}`

Assign someone to a project

**Parameters:**

- `name` (string, **required**):
- `user_id` (string, **required**):

**Returns:** 204 on success

---


## Queues

### `GET /queues`

Get queue statistics

Get comprehensive queue metrics for all workflow topics

**Returns:** 200 on success

---

### `GET /queues/{queue_name}`

Get single queue statistics

Get metrics for a specific queue topic

**Parameters:**

- `queue_name` (string, **required**): Name of the queue to get metrics for

**Returns:** 200 on success

---


## Reports

### `GET /reports/dashboard-stats`

Dashboard file and triage counts

File counts (total, submitted, derived, containers, unviewed) and findings counts by latest triage value (true_positive, false_positive, needs_review, untriaged), aggregated server-side.

**Returns:** 200 on success

---

### `GET /reports/source`

Get source report

Get detailed report for a specific source. Use query parameter to support sources with special characters (e.g., URLs)

**Parameters:**

- `source` (string, **required**): Source name (supports URLs and special characters, case-insensitive)
- `start_date` (unknown, optional): Filter by start date
- `end_date` (unknown, optional): Filter by end date

**Returns:** 200 on success

---

### `POST /reports/source/pdf`

Download source report as PDF

Generate and download a PDF report for a specific source. POST allows including pre-generated AI synthesis.

**Parameters:**

- `source` (string, **required**): Source name (supports URLs and special characters, case-insensitive)
- `start_date` (unknown, optional): Filter by start date
- `end_date` (unknown, optional): Filter by end date

**Request Body:** See OpenAPI spec for details

**Returns:** 200 on success

---

### `POST /reports/source/synthesize`

Generate LLM synthesis for source report

Generate AI-based risk assessment synthesis for a specific source. NOT CACHED - regenerated each time.

**Parameters:**

- `source` (string, **required**): Source name (supports URLs and special characters, case-insensitive)
- `include_findings_details` (boolean, optional): Include detailed findings in the analysis
- `max_tokens` (integer, optional): Maximum tokens for LLM analysis
- `start_date` (unknown, optional): Filter by start date (same filter as the source report/PDF)
- `end_date` (unknown, optional): Filter by end date (same filter as the source report/PDF)

**Returns:** 200 on success

---

### `GET /reports/sources`

List all sources

Get a list of all sources with summary statistics

**Parameters:**

- `project` (unknown, optional): Filter by project name
- `start_date` (unknown, optional): Filter by start date
- `end_date` (unknown, optional): Filter by end date

**Returns:** 200 on success

---

### `GET /reports/system`

Get system-wide report

Get system-wide statistics and findings across all sources

**Parameters:**

- `start_date` (unknown, optional): Filter by start date
- `end_date` (unknown, optional): Filter by end date
- `project` (unknown, optional): Filter by project name
- `sources_limit` (integer, optional): Max number of (most recently active) sources to include; 0 = all sources

**Returns:** 200 on success

---

### `GET /reports/system/pdf`

Download system-wide report as PDF

Generate and download a PDF report for the entire system

**Parameters:**

- `start_date` (unknown, optional): Filter by start date
- `end_date` (unknown, optional): Filter by end date
- `project` (unknown, optional): Filter by project name

**Returns:** 200 on success

---

### `POST /reports/system/synthesize`

Generate LLM synthesis for system report

Generate AI-based risk assessment synthesis for the entire system. NOT CACHED - regenerated each time.

**Parameters:**

- `max_tokens` (integer, optional): Maximum tokens for LLM analysis
- `start_date` (unknown, optional): Filter by start date
- `end_date` (unknown, optional): Filter by end date
- `project` (unknown, optional): Filter by project name

**Returns:** 200 on success

---


## System

### `GET /agents`

Get available agents

Get a list of available AI agents with their metadata and capabilities

**Returns:** 200 on success

---

### `POST /agents/llm_credential_analysis`

Run credential analysis

Trigger credential analysis in background (non-blocking)

**Request Body:** JSON object

**Returns:** 200 on success

---

### `GET /agents/spend-data`

Get LLM spend and usage data

Get total spend and token usage statistics from LiteLLM logs

**Returns:** 200 on success

---

### `POST /agents/text_summarizer`

Run text summarization

Trigger text summarization in background (non-blocking)

**Request Body:** JSON object

**Returns:** 200 on success

---

### `POST /agents/translate`

Run text translation

Trigger text translation in background (non-blocking)

**Request Body:** JSON object

**Returns:** 200 on success

---

### `GET /system/apprise-info`

Get Apprise alert information

Get information about configured alert channels (currently Slack only)

**Returns:** 200 on success

---

### `POST /system/cleanup`

Trigger database and datalake cleanup

Trigger the housekeeping service to clean up expired files and database entries. Optionally specify an ISO datetime with a timezone, or 'all' to remove all files. Only 'all' also purges the RabbitMQ queues and resets the workflow manager state, and only once housekeeping accepted the request. If housekeeping reports an error the request fails with 502 (504 on timeout, 503 if unreachable) and nothing is purged.

**Request Body:** `CleanupRequest` (JSON)

**Returns:** 200 on success

---

### `GET /system/container-monitor/status`

Container monitor status

Get the status of the container file monitor

**Returns:** 200 on success

---

### `GET /system/features`

Get the optional features

Which optional parts this deployment runs: monitoring (Grafana; --monitoring, Helm's monitoring.enabled) and the LLM services (agents, chatbot, LiteLLM, Phoenix; --llm, Helm's llm.enabled). The web interface hides what isn't there.

**Returns:** 200 on success

---

### `GET /system/health`

Health check

Reports 'healthy' when PostgreSQL and object storage are reachable, otherwise 'degraded' (always HTTP 200 so liveness probes don't restart the API over a dependency outage).

**Returns:** 200 on success

---

### `GET /system/info`

API information

Root endpoint that shows API information

**Returns:** 200 on success

---

### `GET /system/storage-status`

Get object storage capacity status

Free space on each SeaweedFS data disk (from its Prometheus metrics, cached for 30 seconds) and whether it is below DISK_SPACE_ALERT_THRESHOLD_PERCENT. The UI shows a warning while it is.

**Returns:** 200 on success

---

### `GET /system/upload-health`

Check upload readiness

**Returns:** 200 on success

---

### `POST /system/yara/reload`

Reload Yara rules

Trigger a reload of all Yara rules in the backend across all workers/replicas

**Returns:** 200 on success

---


## Workflows

### `GET /workflows/failed`

Get failed workflows

Get the set of failed enrichment workflows

**Returns:** 200 on success

---

### `GET /workflows/status`

Get workflow enrichment workflow status

Get the current status of the enrichment workflow system

**Returns:** 200 on success

---
