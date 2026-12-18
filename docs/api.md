# Enrichment API

**Version:** 2.2.3

API for file enrichment services

This documentation is automatically generated from the OpenAPI specification.

---

## Agents

### `GET /agent-batches`

List agent batches

The batches the caller may see (their projects', the active project's in the web interface, within their token's limit), newest first, with their status (running, completed, cancelled, or stopped while the agent can't run, with the reason) and their runs counted by status. Needs assistants:RunAnalysis or assistants:RunTriage.

**Parameters:**

- `agent` (unknown, optional): Only this agent's batches
- `status` (unknown, optional): Only batches in this status: running, completed, cancelled, stopped
- `limit` (integer, optional): At most this many batches (has_more says if there are more)
- `offset` (integer, optional): Skip this many batches

**Returns:** 200 on success

---

### `GET /agent-batches/{batch_id}`

Get an agent batch

One batch: its selection, status, runs counted by status, its first failed runs (run id, error kind, error) and can_cancel (it is running or stopped and the caller holds its agent's run_permission in its project); 404 when the caller may not see it. Needs assistants:RunAnalysis or assistants:RunTriage.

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

The runs the caller may see, newest first: those in their projects (the active project's), and a run with no project only to whoever started it, never through a token limited to projects. Needs assistants:RunAnalysis or assistants:RunTriage.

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

One run in full (input, output, attempts, usage, error, tool calls), with what the caller may do with it now: can_cancel (it is queued or running and they hold its agent's run_permission in its project) and can_rerun (a re-run would start: not a test run or chat turn, the agent's run_permission and the permissions its writes need, and the agent is neither disabled nor paused); 404 when the caller may not see it. Needs assistants:RunAnalysis or assistants:RunTriage.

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

Every agent definition with its effective limits, budget and write policy, its status (enabled, paused and why, the global pause, the dispatcher's last word), its spend over its budget period and its runs (queued, running, and the failure rate of those that ended in the last 24 hours). Needs assistants:RunAnalysis, assistants:RunTriage or settings:Manage.

**Returns:** 200 on success

---

### `POST /agents/definitions`

Create an agent definition

Save a new, UI-defined agent (generic hooks only); 422 lists every problem in `problems`, 409 when the name is taken or the service_account has active API tokens. Naming a service_account also needs users:Manage. Needs settings:Manage.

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

One agent definition, as the list shows it. Needs assistants:RunAnalysis, assistants:RunTriage or settings:Manage.

**Parameters:**

- `name` (string, **required**): The agent's name (its definition's slug)

**Returns:** 200 on success

---

### `PUT /agents/definitions/{name}`

Save an agent definition

Save the definition (a built-in one keeps the edit over its default); 422 lists every problem in `problems`; 409 when its service_account has active API tokens. Changing its service_account also needs users:Manage. Needs settings:Manage.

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

### `POST /agents/file-trigger-preview`

Preview a file trigger

Body `{"trigger": {"mime_types": [...], "extensions": [...], "tags": [...], "has_findings": null}, "agent": optional name}`. How many files the trigger would have matched in the last 24 hours and 7 days (files that arrived then and finished their enrichment), in the projects the request reaches where the caller holds files:View (the active project when one is selected, else every project of theirs). 422 for a trigger without a mime_types, extensions or tags filter. Needs settings:Manage.

**Request Body:** JSON object

**Returns:** 200 on success

---

### `GET /agents/pause`

Get the global agent pause

Whether every agent is paused: by the AGENTS_PAUSED setting or by the switch (either one). Needs assistants:RunAnalysis, assistants:RunTriage or settings:Manage.

**Returns:** 200 on success

---

### `PUT /agents/pause`

Switch the global agent pause

Body `{"paused": true, "reason": "..."}`. While on, no agent run starts; queued runs wait. It doesn't lift AGENTS_PAUSED. Needs settings:Manage.

**Request Body:** JSON object

**Returns:** 200 on success

---

### `POST /agents/test-runs`

Test-run a draft agent definition

Body `{"definition": {...}, "input": {...}, "project": optional project id, "wait_seconds": optional, at most 60}`. Runs the draft (saved or not; it is not saved) once, as the caller, as the agent would run except that no write runs without approval (the draft's `auto` writes become `approve`; `deny` stays): an agent run with trigger_type `test` under the draft's name. 422 lists every problem of a draft that couldn't be saved (`problems`), or a bad input; 403 when the caller lacks, in the run's project, the draft's run_permission or a permission its writes need, or the AI assistants are off there; 409 while every agent is paused. Needs settings:Manage.

**Request Body:** JSON object

**Returns:** 201 on success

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

### `GET /auth/cli/authorize`

Whether a command-line sign-in was allowed already

The /cli-login page asks before offering to allow: a challenge is allowed once, so a reloaded page says so instead.

**Parameters:**

- `code_challenge` (string, **required**):

**Returns:** 200 on success

---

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

With every project the caller has access to now: its phase and dates, when the caller's access ends, the project and tool permissions they hold there (the web interface shows only what they allow), and the read permissions the AI assistants would lack for them there.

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

Signs out your other sessions and CLI sign-ins. A password an administrator generated (`password_must_change` in GET /auth/me) must be replaced here before anything else answers.

**Request Body:** `ChangePasswordRequest` (JSON)

**Returns:** 204 on success

---

### `POST /auth/sso/token`

Exchange a completed single sign-on for a session token

The sign-in page calls this after the identity provider sent the browser back. The one-time code is in a cookie the callback set; it works once, for a minute.

**Returns:** 200 on success

---

### `GET /permissions`

The permission catalogue

Every permission, in its group: system permissions (system roles), project permissions and tool permissions (project roles), each tool permission with its tool and workspace, and what each allows.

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

### `GET /roles/{role_id}/grants`

Who holds a role, and where

The grants that give the role (revoked ones left out), each with its holder. A project role's with their project (null: a global access grant), only those the caller may see: in the projects whose grants they may list (project:View there, or every project with projects:ViewAll), and the global access grants. A system role's only to holders of users:Manage (an empty list otherwise). 404 for an unknown role.

**Parameters:**

- `role_id` (string, **required**):

**Returns:** 200 on success

---

### `GET /system-access`

List system-role grants

Who holds which system role: accounts and groups (whose members all hold it), each grant with its dates. An account's system permissions are those of all its grants in force, its own and its groups'.

**Parameters:**

- `include_revoked` (boolean, optional): Revoked grants too

**Returns:** 200 on success

---

### `POST /system-access`

Give an account or a group a system role

From `starts_at` (omitted: now) until `ends_at` (omitted: no end). 422 for a project role or `retention_access`. You must hold every permission of the role: to give it, and to change or revoke a grant of it (its current role and the new one), or 403. A grant to your own account can't be given, changed or revoked by you (409); one to a group you belong to can.

**Request Body:** `CreateGrantRequest` (JSON)

**Returns:** 201 on success

---

### `GET /system-access/history`

The system-role grants' history

Every system-role grant given, changed, revoked or removed, newest first, with the names as they were then.

**Parameters:**

- `limit` (integer, optional): At most this many entries, newest first
- `before` (unknown, optional): Entries older than this id (the last one of a page)

**Returns:** 200 on success

---

### `DELETE /system-access/{grant_id}`

Revoke a system-role grant

Takes effect on the holder's next request. The grant stays in the history. You must hold every permission of the role: to give it, and to change or revoke a grant of it (its current role and the new one), or 403. A grant to your own account can't be given, changed or revoked by you (409); one to a group you belong to can.

**Parameters:**

- `grant_id` (string, **required**):

**Returns:** 204 on success

---

### `PATCH /system-access/{grant_id}`

Change a system-role grant

Its role or dates (`ends_at: null`: no end). A revoked grant doesn't change (409). You must hold every permission of the role: to give it, and to change or revoke a grant of it (its current role and the new one), or 403. A grant to your own account can't be given, changed or revoked by you (409); one to a group you belong to can.

**Parameters:**

- `grant_id` (string, **required**):

**Request Body:** `UpdateGrantRequest` (JSON)

**Returns:** 200 on success

---

### `GET /tokens`

List your API tokens

**Returns:** 200 on success

---

### `POST /tokens`

Create an API token

The token is in the response and can't be read again. It acts as you, with your current roles and projects; `project_ids` limits it further. 409 for an account an agent acts as (an agent definition's `service_account`, or `triage-agent`).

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

A person's local account gets a generated password, in the response this once (`password`): hand it to them, and they choose their own at their first sign-in. Nobody sets another person's password.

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

### `POST /users/{user_id}/password`

Reset a user's password

Generates a new password for another person's account, in the response this once: hand it to them, and they choose their own at their next sign-in. Their sessions, CLI sign-ins and API tokens end. An account waiting for its first single sign-on becomes a local one.

**Parameters:**

- `user_id` (string, **required**):

**Returns:** 200 on success

---

### `GET /users/{user_id}/projects`

List the projects an account reaches

The projects the account reaches now and its permissions there (the choices for its tokens' projects), as far as you reach them too.

**Parameters:**

- `user_id` (string, **required**):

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

The token is in the response and can't be read again. 409 for a person's account, and for a service account an agent acts as (an agent definition's `service_account`, or `triage-agent`): create a separate service account for the tool instead.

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

### `GET /chat/sessions`

List your chats

Your chats in the project you work in, the most recently used first.

**Parameters:**

- `limit` (integer, optional):
- `offset` (integer, optional):

**Returns:** 200 on success

---

### `POST /chat/sessions`

Start a chat

A new chat in the project you work in, opened from a file's or finding's page (context: kind and id) or from a summary of another of your chats (from_session: one model request). A chat started from a summary of one whose connector tools were withheld starts with them withheld.

**Request Body:** `NewChatRequest` (JSON)

**Returns:** 201 on success

---

### `DELETE /chat/sessions/{session_id}`

Delete one of your chats

Deletes the chat, its turns and their agent runs. 409 while a turn of it is running.

**Parameters:**

- `session_id` (string, **required**): The chat's ID

**Returns:** 200 on success

---

### `GET /chat/sessions/{session_id}`

Get one of your chats

One of your chats with its turns, token and cost totals, size limit (max_context_tokens), whether its connector tools are withheld, and turn_running (a message of it is still being answered). Each turn has its reply (all the text) and, in order, its steps (the tool calls and the working notes written before them) and its answer (the text after the last tool call). A chat opened from a file or finding has context {kind, id, label}, the label being its name. Another user's chat is not found.

**Parameters:**

- `session_id` (string, **required**): The chat's ID

**Returns:** 200 on success

---

### `POST /chat/sessions/{session_id}/messages`

Send a message in one of your chats

Answers as server-sent events: start, text, tool_start, tool_end, usage (after each model request), connectors_withheld, then done or error (docs/chatbot.md). Refused before any stream with {detail, code}: 404 not_found, 409 context_full, turn_in_progress, unavailable or budget_exceeded, 429 busy.

**Parameters:**

- `session_id` (string, **required**): The chat's ID

**Request Body:** `ChatMessageRequest` (JSON)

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

**Request Body:** `DecompileStart` (JSON)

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

Immediate sub-folders (first page only) and a keyset-paged list of files directly in `path`. Files extracted from a container have its path, `!/`, then their path inside it, so a container's contents are the folder `<container path>!`: a stored archive's file row gives it as `contents_path` (the folder is then not listed beside it), and an unstored one (an uploaded or mounted container) is a folder with `container: true`. `containers` lists the containers `path` is inside, outermost first.

**Parameters:**

- `project_id` (string, **required**): Id of the project the source belongs to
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

- `project_id` (string, **required**): Id of the project the source belongs to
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

Submit an archive (ZIP, 7z, tar) or a disk image. Its files are extracted by the archive worker
    and each is submitted for enrichment like an uploaded file, with the container's path, `!/`, then its path inside
    the container as its path (`C:/collect.zip!/Users/bob/notes.txt`; without a path, the file name stands for it). The response comes once extraction has ended; the
    files' enrichment goes on after it (GET /containers/{container_id}/status follows it). If the connection drops
    after the upload was accepted, the extraction still runs to its end.

    422: the container could not be read, or is no archive or disk image. 409: the project takes no new data. 503:
    the import could not be started now (nothing was kept: send it again).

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

    `timestamp` must be an ISO 8601 datetime with a timezone (`Z` or an offset such as `+02:00`); a time
    without one is rejected with 400. It is stored in UTC.

    The file is kept as long as its project keeps data: a file has no expiration of its own. A project that has
    ended takes no new files (409).

    Optional fields describe the file on its original system: `creation_time`, `access_time` and
    `modification_time` (timezone-aware like the above) and `security_info`
    (`{"owner": ..., "group": ..., "mode": <st_mode int>, "extra": {...}}`).

    Example:
    ```
    curl -k -H "Authorization: Bearer $NEMESIS_API_TOKEN" -F "file=@example.txt"          -F 'metadata={"agent_id":"agent123","project_id":"00000000-0000-0000-0000-000000000001","timestamp":"2024-01-29T12:00:00Z","path":"/tmp/example.txt"}'          https://nemesis:7443/api/files
    ```

    Example:
    ```
    curl -k -H "Authorization: Bearer $NEMESIS_API_TOKEN" -F "file=@example.txt"          -F 'metadata={"agent_id":"agent123","project_id":"00000000-0000-0000-0000-000000000001","path":"/tmp/example.txt"}'          https://nemesis:7443/api/files
    ```

    Example with original file times and ownership:
    ```
    curl -k -H "Authorization: Bearer $NEMESIS_API_TOKEN" -F "file=@example.txt"          -F 'metadata={"agent_id":"agent123","project_id":"00000000-0000-0000-0000-000000000001","path":"/tmp/example.txt","modification_time":"2024-01-28T09:15:00Z","security_info":{"owner":"alice","group":"staff","mode":33188}}'          https://nemesis:7443/api/files
    ```

**Request Body:** See OpenAPI spec for details

**Returns:** 200 on success

---

### `GET /files/{object_id}`

Read or download a file

A file's (or a transform's) content by its object ID, for viewing: files:View in the file's project. With download=true it is served for saving as an attachment (named after its object ID: the client names the saved file, so no file name travels in the URL), which needs files:Download there too.

**Parameters:**

- `object_id` (string, **required**): Unique identifier of the file to read
- `raw` (boolean, optional): Show the file inline as plain text (for viewing)
- `download` (boolean, optional): Serve the file as an attachment to save (needs files:Download)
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


## Groups

### `GET /groups`

List groups

**Returns:** 200 on success

---

### `POST /groups`

Create a group

With `oidc_group`, its members follow that identity provider group at each single sign-on.

**Request Body:** `CreateGroupRequest` (JSON)

**Returns:** 201 on success

---

### `DELETE /groups/{group_id}`

Delete a group

Its grants go with it (their history stays). 403 when its system-role grants give permissions you don't hold.

**Parameters:**

- `group_id` (string, **required**):

**Returns:** 204 on success

---

### `PATCH /groups/{group_id}`

Change a group

Changing `oidc_group` changes who is in it: 403 when its system-role grants give permissions you don't hold.

**Parameters:**

- `group_id` (string, **required**):

**Request Body:** `UpdateGroupRequest` (JSON)

**Returns:** 200 on success

---

### `GET /groups/{group_id}/members`

List a group's members

**Parameters:**

- `group_id` (string, **required**):

**Returns:** 200 on success

---

### `DELETE /groups/{group_id}/members/{user_id}`

Remove an account from a group

Takes effect on their next request. 409 for a group that follows the identity provider; 403 when the group's system-role grants give permissions you don't hold.

**Parameters:**

- `group_id` (string, **required**):
- `user_id` (string, **required**):

**Returns:** 204 on success

---

### `PUT /groups/{group_id}/members/{user_id}`

Add an account to a group

409 for a group that follows the identity provider; 403 when the group's system-role grants give permissions you don't hold.

**Parameters:**

- `group_id` (string, **required**):
- `user_id` (string, **required**):

**Returns:** 204 on success

---


## Mcp

### `GET /mcp-actions`

List MCP writes: your own, and everyone's in the projects where you hold mcp:ApproveActions

**Parameters:**

- `status` (unknown, optional):
- `user` (unknown, optional): A user id or username
- `agent` (unknown, optional):
- `tool` (unknown, optional):
- `limit` (integer, optional):
- `before` (unknown, optional): Only actions with a smaller id (paging)

**Returns:** 200 on success

---

### `POST /mcp-actions/approve`

Approve several queued MCP writes (each on its own: one that can't be approved doesn't stop the rest)

**Request Body:** `BulkDecisionRequest` (JSON)

**Returns:** 200 on success

---

### `POST /mcp-actions/reject`

Reject several queued MCP writes (each on its own)

**Request Body:** `BulkDecisionRequest` (JSON)

**Returns:** 200 on success

---

### `GET /mcp-actions/{action_id}`

One MCP write you may see

**Parameters:**

- `action_id` (integer, **required**):

**Returns:** 200 on success

---

### `POST /mcp-actions/{action_id}/approve`

Approve a queued MCP write: it runs now, as the caller who asked

**Parameters:**

- `action_id` (integer, **required**):

**Request Body:** See OpenAPI spec for details

**Returns:** 200 on success

---

### `POST /mcp-actions/{action_id}/reject`

Reject a queued MCP write

**Parameters:**

- `action_id` (integer, **required**):

**Request Body:** See OpenAPI spec for details

**Returns:** 200 on success

---

### `PUT /transform-uploads/{token}`

Send the content of an MCP add_transform call made with upload=true (the URL it returned; no sign-in)

**Parameters:**

- `token` (string, **required**):

**Returns:** 200 on success

---


## Projects

### `GET /global-project-access`

List global access grants

Grants in every project, including projects created later.

**Parameters:**

- `include_revoked` (boolean, optional): Revoked grants too

**Returns:** 200 on success

---

### `POST /global-project-access`

Give a global access grant

**Request Body:** `CreateGrantRequest` (JSON)

**Returns:** 201 on success

---

### `GET /global-project-access/history`

The global access grants' history

**Parameters:**

- `limit` (integer, optional): At most this many entries, newest first
- `before` (unknown, optional): Entries older than this id (the last one of a page)

**Returns:** 200 on success

---

### `DELETE /global-project-access/{grant_id}`

Revoke a global access grant

**Parameters:**

- `grant_id` (string, **required**):

**Returns:** 204 on success

---

### `PATCH /global-project-access/{grant_id}`

Change a global access grant

**Parameters:**

- `grant_id` (string, **required**):

**Request Body:** `UpdateGrantRequest` (JSON)

**Returns:** 200 on success

---

### `GET /people`

List the accounts grants can be given to

Names and system roles only, for those who give grants (a project's people, global access grants, a new project's Lead) without managing accounts.

**Returns:** 200 on success

---

### `GET /people/groups`

List the groups grants can be given to

**Returns:** 200 on success

---

### `GET /projects`

List the projects you have access to, or every project

Each with the project and tool permissions you hold there now and when your access ends. Holders of projects:ViewAll get every project still holding its data, those they have no access to with no permissions (their details read-only), and with `include_closed` also the projects whose data is being deleted or is gone, which nobody has access to any more: their dates, grants and access history stay on record. `name` narrows the list to the project of that name (case-insensitive, at most one), to find a project's id from its name.

**Parameters:**

- `include_closed` (boolean, optional): Also projects whose data is being deleted or is gone (projects:ViewAll)
- `name` (unknown, optional): Only the project of this name (case-insensitive): resolves a name to its id

**Returns:** 200 on success

---

### `POST /projects`

Create a project

Data can only be submitted to a project that exists. A project is worked on until its end date, kept for its retention, and then its data is deleted. The response carries the project's `id`, which every other API takes; the name is a label that can change (unique, case-insensitively: 409). Creating a project gives no access to it: `lead` makes someone its first Lead, and global access grants reach it at once.

**Request Body:** `CreateProjectRequest` (JSON)

**Returns:** 201 on success

---

### `GET /projects/alert-destination-options`

The alert providers a project's finding alerts may go to

The providers the deployment allows (PROJECT_ALERT_PROVIDERS), each with its configuration methods, their fields and, for a self-hosted provider, its approved servers (PROJECT_ALERT_SERVERS). For those who create projects or switch a project's tools.

**Returns:** 200 on success

---

### `GET /projects/{project_id}`

A project

**Parameters:**

- `project_id` (string, **required**):

**Returns:** 200 on success

---

### `PATCH /projects/{project_id}`

Rename or describe a project, move its start and end dates and its retention

Needs project:ManageDates in the project (`name` renames it: 409 when another project has that name), and project:DeleteData as well for dates that bring the data's deletion forward. Everything the project holds follows its dates, and so do grants without an end date of their own: there is nothing to update on the data. The start date is only on record. Dates that are already past delete the data at the next cleanup, which takes confirm_name. 409 once the data is being deleted.

**Parameters:**

- `project_id` (string, **required**):

**Request Body:** `UpdateProjectRequest` (JSON)

**Returns:** 200 on success

---

### `DELETE /projects/{project_id}/alert-destination`

Send a project's finding alerts to the deployment's destination again

**Parameters:**

- `project_id` (string, **required**):

**Returns:** 200 on success

---

### `PUT /projects/{project_id}/alert-destination`

Send a project's finding alerts to its own destination

Instead of the deployment's alert destination, while alert notifications are on in the project. The destination is write-only: it is never shown again, only whether one is set. Needs project:ManageTools.

**Parameters:**

- `project_id` (string, **required**):

**Request Body:** `DestinationInput` (JSON)

**Returns:** 200 on success

---

### `GET /projects/{project_id}/alert-filters`

Which of a project's findings are alerted on

Its minimum severity, categories and file paths to alert on or not, and (with LLM triage) the triage values that alert; the defaults until they are saved. Whether alerts go out at all is the project's Alert notifications switch.

**Parameters:**

- `project_id` (string, **required**):

**Returns:** 200 on success

---

### `PUT /projects/{project_id}/alert-filters`

Choose which of a project's findings are alerted on

Replaces all of them (422 for a regular expression that doesn't compile). Needs project:ManageTools.

**Parameters:**

- `project_id` (string, **required**):

**Request Body:** `AlertFilters` (JSON)

**Returns:** 200 on success

---

### `POST /projects/{project_id}/expunge`

Delete a project's data now

Hands the project to the housekeeping service, which deletes its data at its next run (CLEANUP_SCHEDULE), whatever the project's dates say. This can't be undone. The project itself stays, with its dates, grants and their history. Needs project:DeleteData.

**Parameters:**

- `project_id` (string, **required**):

**Request Body:** `ExpungeProjectRequest` (JSON)

**Returns:** 200 on success

---

### `GET /projects/{project_id}/grants`

Who has access to a project

The project's grants, then the global access grants, which reach every project.

**Parameters:**

- `project_id` (string, **required**):
- `include_revoked` (boolean, optional): Revoked grants too

**Returns:** 200 on success

---

### `POST /projects/{project_id}/grants`

Give an account or a group a project role in a project

Any project role can be given, including ones you don't hold. Your own access (or a group's you belong to) only changes if you already hold a tool permission in the project. 409 once the project's data is being deleted (only holders of projects:ManageGlobalAccess still see such a project).

**Parameters:**

- `project_id` (string, **required**):

**Request Body:** `CreateGrantRequest` (JSON)

**Returns:** 201 on success

---

### `DELETE /projects/{project_id}/grants/{grant_id}`

Revoke a grant

Takes effect on the holder's next request, including queries and subscriptions that are already open. The grant stays in the history.

**Parameters:**

- `project_id` (string, **required**):
- `grant_id` (string, **required**):

**Returns:** 204 on success

---

### `PATCH /projects/{project_id}/grants/{grant_id}`

Change a grant

**Parameters:**

- `project_id` (string, **required**):
- `grant_id` (string, **required**):

**Request Body:** `UpdateGrantRequest` (JSON)

**Returns:** 200 on success

---

### `GET /projects/{project_id}/history`

A project's access history

Every grant given, changed, revoked or removed in the project, newest first, with the names as they were then. Kept after the project's data is deleted.

**Parameters:**

- `project_id` (string, **required**):
- `limit` (integer, optional): At most this many entries, newest first
- `before` (unknown, optional): Entries older than this id (the last one of a page)

**Returns:** 200 on success

---

### `GET /projects/{project_id}/tools`

The tools switched on in a project

**Parameters:**

- `project_id` (string, **required**):

**Returns:** 200 on success

---

### `PUT /projects/{project_id}/tools/{tool}`

Switch a tool on or off in a project

Off, the tool's data is hidden from everyone in the project at once, through every API (it is kept, and processing goes on); on again, it is back.

**Parameters:**

- `project_id` (string, **required**):
- `tool` (string, **required**):

**Request Body:** `SetToolRequest` (JSON)

**Returns:** 200 on success

---

### `GET /system/project-expunges`

Expunges that need attention

Projects whose data is more than a day past its deletion date, or whose deletion has failed many times in a row: the data is still stored. Each names the stage (raw or retained data), when it was due, how many runs failed and the kind of the last failure. Empty when all is well. Needs system:Read.

**Returns:** 200 on success

---

### `PUT /tools/{tool}`

Switch a tool on or off for the deployment

Off, the tool's data is hidden from every user in every project (it is kept, and processing goes on).

**Parameters:**

- `tool` (string, **required**):

**Request Body:** `SetToolRequest` (JSON)

**Returns:** 200 on success

---

### `GET /workspaces`

The workspaces and their tools

Each tool with its permissions and whether it is switched on for the deployment.

**Returns:** 200 on success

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

Generate AI-based risk assessment synthesis for a specific source. NOT CACHED - regenerated each time. 409 assistants_off unless the AI assistants are on for the deployment and in each project the report reads.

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

- `project_id` (unknown, optional): Filter by project id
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
- `project_id` (unknown, optional): Filter by project id
- `sources_limit` (integer, optional): Max number of (most recently active) sources to include; 0 = all sources

**Returns:** 200 on success

---

### `GET /reports/system/pdf`

Download system-wide report as PDF

Generate and download a PDF report for the entire system

**Parameters:**

- `start_date` (unknown, optional): Filter by start date
- `end_date` (unknown, optional): Filter by end date
- `project_id` (unknown, optional): Filter by project id

**Returns:** 200 on success

---

### `POST /reports/system/synthesize`

Generate LLM synthesis for system report

Generate AI-based risk assessment synthesis for the entire system. NOT CACHED - regenerated each time. 409 assistants_off unless the AI assistants are on for the deployment and in each project the report reads.

**Parameters:**

- `max_tokens` (integer, optional): Maximum tokens for LLM analysis
- `start_date` (unknown, optional): Filter by start date
- `end_date` (unknown, optional): Filter by end date
- `project_id` (unknown, optional): Filter by project id

**Returns:** 200 on success

---


## System

### `GET /agents`

Get available agents

Get a list of available AI agents with their metadata and capabilities: for those who run them (assistants:RunAnalysis) and those who edit their prompts (settings:Manage)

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

### `GET /system/alert-destination-options`

The alert providers the deployment's alerts may go to

Every provider, each with its configuration methods, their fields and, for a self-hosted provider, its approved servers (PROJECT_ALERT_SERVERS; one without any is left out). Needs settings:Manage.

**Returns:** 200 on success

---

### `GET /system/alert-destinations`

Where the deployment's alerts go

For finding alerts (`alerts`: those of projects without a destination of their own) and file feedback (`feedback`: without one it goes with the alerts), the provider of the destination, or null when none is set (no alert of that kind is sent). Destinations are write-only: only the provider is shown. Needs settings:Manage or system:Read.

**Returns:** 200 on success

---

### `DELETE /system/alert-destinations/{purpose}`

Remove a destination of the deployment's alerts

Without an `alerts` destination no finding alert of a project without its own is sent; without a `feedback` one, feedback goes with the alerts. Needs settings:Manage.

**Parameters:**

- `purpose` (string, **required**):

**Returns:** 200 on success

---

### `PUT /system/alert-destinations/{purpose}`

Send the deployment's alerts to a destination

`alerts` or `feedback`. Any provider may be used; allow the host it calls in the alerting egress allowlist. The destination is write-only: it is never shown again, only its provider. Needs settings:Manage.

**Parameters:**

- `purpose` (string, **required**):

**Request Body:** `DestinationInput` (JSON)

**Returns:** 200 on success

---

### `POST /system/cleanup`

Delete the data of every project

Wipe the deployment: the housekeeping service deletes every file and database entry of every project, then the RabbitMQ queues are purged and the workflow manager state is reset. To delete the data of one project, use POST /projects/{project_id}/expunge. If housekeeping reports an error the request fails with 502 (504 on timeout, 503 if unreachable) and nothing is purged.

**Returns:** 200 on success

---

### `GET /system/features`

Get the optional features

Which optional parts this deployment runs: monitoring (Grafana; --monitoring, Helm's monitoring.enabled) the LLM services (agents, chatbot, LiteLLM, Phoenix; --llm, Helm's llm.enabled) and the two ways to submit a container: the mounted folder (ENABLE_MOUNTED_CONTAINERS, Helm's mountedContainers.enabled) and uploads to POST /containers (ENABLE_CONTAINER_UPLOAD_API, Helm's webApi.env.enableContainerUploadApi). The web interface hides what isn't there.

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
