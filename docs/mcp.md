# MCP Server

!!! info "What is available"
    The **read tools** are available. So are seven **write tools** (`triage_finding`, `tag_file`, `create_finding`, `add_transform`, `run_enrichment`, `submit_dpapi_credential`, `start_decompile`), which outside clients have only while `MCP_ENABLE_WRITE_TOOLS` is on (Nemesis's own agents use them as their definitions allow either way) and go through the **approval queue** (with `get_action`, the `/api/mcp-actions` routes and the MCP Actions page in the web interface). With the LLM services configured (`--llm`), **agent control** is available too: the write tool `run_agent` and the `agents` reference topic. Three [prompts](#prompts) (slash commands in clients that show them) are available. Every tool, option and setting below that is not available yet is marked **Planned**. The [chatbot](chatbot.md) uses its read tools (its former query tools are listed under [Replacing the chatbot's old tools](#replacing-the-chatbots-old-tools)).

Nemesis serves a [Model Context Protocol](https://modelcontextprotocol.io) server so that an AI client (Claude Code, Claude Desktop, or an agent you wrote) can search and read the data in Nemesis. It is part of `web_api`, so it is always on and does not need the `--llm` profile.

- [Connecting](#connecting)
- [What a client can see and do](#what-a-client-can-see-and-do)
- [Tools](#tools)
- [Shared behaviour](#shared-behaviour)
- [The tools one by one](#the-tools-one-by-one)
- [Resources](#resources)
- [Write tools and approval](#write-tools-and-approval)
- [Content from files is data, not instructions](#content-from-files-is-data-not-instructions)
- [Logging](#logging)
- [Settings](#settings)
- [Rate limit](#rate-limit)
- [Replacing the chatbot's old tools](#replacing-the-chatbots-old-tools)
- [For contributors](#for-contributors)

## Connecting

The endpoint is `https://<your Nemesis host>/api/mcp`, over Streamable HTTP. Every request needs a bearer token; there is no anonymous access.

**Write the URL without a trailing slash.** A request to `/api/mcp/` is answered with a redirect rather than served, and a client may refuse to follow it (the redirect's address can use `http://`).

**Get a token.** Either of:

- Your own API token, created under **Settings > API tokens** (`tokens:Manage`). The token starts with `nem_` and is shown once. The client then acts as you.
- A service account's token, created by an administrator under **Settings > Accounts**. Use this for an unattended agent: give the account a role that holds only what the agent needs.

An access token from your identity provider also works when the deployment accepts them (`OIDC_ACCEPT_ACCESS_TOKENS=true`; see [authentication.md](./authentication.md#access-tokens-from-the-identity-provider)). A token that has expired, been revoked, or belongs to a disabled account is refused with `401` and `WWW-Authenticate: Bearer`.

**Claude Code.** Add it as an HTTP server:

```bash
claude mcp add --transport http nemesis https://<host>/api/mcp \
  --header "Authorization: Bearer nem_..."
```

**Claude Desktop and other clients.** Add a remote MCP server of the Streamable HTTP kind. The values a client needs are the URL (`https://<host>/api/mcp`) and a custom header `Authorization: Bearer nem_...`. Where and how a client takes them differs between clients and versions, and some only accept remote servers through their own connector screens or through a local bridge program; use the client's own documentation for the exact form. Any client that speaks Streamable HTTP and can send an `Authorization` header works. The server keeps no session, so a client can reconnect or be load-balanced freely.

Two optional headers:

| Header | Effect |
|---|---|
| `X-Nemesis-Project: <project id>` | Work in one project (its id, as `get_overview` lists it), as the web interface's active project does. It narrows what the client sees to that project and never widens it: a project the caller does not reach is refused with `403 project_access_ended`, the same answer as for one that does not exist, and a value that is not a UUID with `400`. Without it the client sees all of the token owner's projects |
| `X-Nemesis-Client: <label>` | A label (letters, digits, `.`, `_`, `-`; at most 64 characters) for the client. It is written to the [call log](#logging), so you can tell two of your clients apart (it is also recorded with every write action). Any other value is ignored. It is only a label: it changes nothing about what the client may do |

**Self-signed certificates.** Point the client at the Nemesis CA instead of turning off TLS verification, for example `NODE_EXTRA_CA_CERTS=/path/to/nemesis-ca.pem` for Claude Code.

## What a client can see and do

A client is the user (or service account) whose token it holds. The rules are the ones in [authentication.md](./authentication.md), applied on every tool call:

- **Projects and permissions.** Each tool needs a permission (see the table below). A read tool is listed while the caller holds its permission in at least one project they reach, and what it reads spans every such project: the database shows each row only where the caller holds that table's permission in the row's own project, with the tool switched on there (row-level security, as for the REST API). A token limited to some projects is limited here too, and `X-Nemesis-Project` narrows further. A tool the caller lacks the permission for everywhere is not listed, and is refused with `Unknown tool` if called anyway.
- **Writes act in one project.** Everything a write names must be in one project, and the caller needs the tool's permission in that project, with the tool switched on there, at the call and again when it runs.
- **Ended and closed projects.** A project that has ended takes no writes. Once its data is being deleted, nothing of it is visible, and the database refuses anything new for it.
- **Changes apply at once.** Roles, grants, tool switches and disabled accounts are read on every request.
- **If the filtering breaks, nothing is listed.** The tool list is filtered per caller by a hook in the MCP SDK that the SDK marks provisional. If an SDK update changes it so that the server no longer recognises its shape, the server lists no tools at all, not every tool. Calls to tools are still refused for a caller without the permission (this is checked again inside each tool call).

An API token carries all of its owner's permissions. You cannot make a token of your own that only reads. To give an agent less than you have, use a service account with a narrower role. For example, a project role with `files:List`, `files:View`, `findings:List` and `findings:View` and nothing else gives a client that can search and read in the projects where it is granted.

A client that also has a shell and the token can call the Nemesis REST API directly, with the same permissions. Where you can, keep the token in the MCP client's own configuration and out of the agent's shell environment.

## Agent runs

Nemesis's own agents (the [agent runtime](agents.md#the-agent-runtime)) call this server with a token of their own, not one a person holds. It authenticates each run and applies the agent's definition to it, as below. What the agents' runner does with the tools (what it offers the model, what it records of each call, what ends a run) is in [How a run is built](agents.md#how-a-run-is-built), under Tools.

- **One token per run attempt.** At the start of each attempt the agents service mints a short-lived delegated token (prefix `nmd_`) for the run's principal: the person who started the run, or the agent's service account for a triggered run. The token is limited to exactly the run's project, names the run, and lasts the run's timeout plus two minutes. It calls `http://web-api:8000/mcp` directly, inside the deployment (with Helm, a NetworkPolicy lets the agents pods reach web-api's port).
- **Good for MCP only.** web-api's MCP route accepts these tokens; its REST API refuses every delegated token with `401`.
- **Only while the run is running.** On every request web-api reads the run the token names and refuses the request with `403` and a `detail` naming the reason unless: the run exists and is `running` (`agent_run_not_found`, `agent_run_not_running`); its agent's definition exists, is enabled and is not paused (`agent_not_found`, `agent_disabled`, `agent_paused`); agents are not paused globally by the switch (`agents_paused`); the token's user is the run's principal and the token reaches exactly the run's project (`agent_run_principal_mismatch`, `agent_run_project_mismatch`); and the AI assistants are switched on in the run's project (`assistants_switched_off`). A delegated token that names no run is refused too (`delegated_token_without_agent_run`). So a token stops working as soon as its run ends, is cancelled or paused, or the assistants are switched off; it is never revoked, and deleting the run deletes it. The `AGENTS_PAUSED` setting is the agents service's own and is not read here: while it is set no run is claimed, so none is running.
- **Then as the principal.** What the run reads is what its principal may read in the run's project, applied by the database as for any caller; `X-Nemesis-Project` can't widen it. The agent's name and the run's id are taken from the run, never from a header, and recorded with the run's calls and actions.
- **Only the tools its definition names.** The agent's definition lists the tools of this server it may use, one by one (`toolsets`, the `nemesis` entry), and its output handler adds the write tools it writes the agent's result with (`HANDLER_TOOLS` in `libs/common/common/agent_policy.py`: `add_transform` for `transform` and `translation`, `triage_finding` for `triage`, `create_finding` for `findings`, both of the last and first for `credential_analysis`). The agents service calls those itself after the model answers and never offers them to the model; the built-in agents write all their results this way (`MCP_ENABLE_WRITE_TOOLS` doesn't apply to agent runs). A run sees in `tools/list` exactly the tools in that list that its principal also has the permission for, less the write tools whose policy for the agent is `deny`. A tool outside the list is refused with `Unknown tool`, as a tool without the permission is, even when the principal could call it with their own token. The list can only narrow the principal's permissions, never add to them: a person who starts an agent lends it at most what they hold in the run's project. The resources need `get_reference` in the list, and a prompt needs every tool it uses. `get_action` is a tool like the others: an agent that should follow up its queued writes needs it in the list.
- **Its writes follow its definition's write policy.** Each write tool in the list has a policy in the definition (`write_policy`: `auto`, `approve` or `deny`); a write tool without one is `deny`. `MCP_EXTERNAL_WRITE_POLICY` does not apply to agents, nor does `MCP_ENABLE_WRITE_TOOLS`. The **untrusted-read rule** then applies: an agent that receives text from files (a content tool in its list: `read_file`, `search_content`, `get_enrichment`, `get_finding` or `search_extracted_data`; or an input builder other than `none`) keeps `auto` only for `tag_file` and `add_transform`, the additive writes, and every other `auto` becomes `approve`, unless its definition sets `allow_auto_after_untrusted_read`. A call's own stricter policy applies to agents too: a `tag_file` call that removes tags waits for approval even when the agent has `tag_file: auto`. The rule is one function shared with the agents service (`libs/common/common/agent_policy.py`), so the policy its settings page shows is the one enforced here. Agents get their write tools whether `MCP_ENABLE_WRITE_TOOLS` is on or off (it governs outside clients only).
- **The definition as it is now.** The list and the policies are read from the agent's definition with the run on every request, not from the copy the run started with: an edit (a tool taken out, a write set to `approve`) applies from the run's next call. An `add_transform` upload checks the agent's policy again when the bytes arrive, and fails if the agent is gone, disabled or paused, or its policy is no longer `auto`.
- **What an agent's writes record.** The action names the agent and the run (`agent_name`, `agent_run_id`) beside the run's principal. A finding an agent raises has `origin_name` `agent:<agent name>`, and a transform it attaches the module name `agent:<agent name>:<type>[:<variant>]`, whoever started the run: an agent's next run on a file replaces its own earlier transform, not one made by a person or another agent. Triage entries keep the principal's username, as for every MCP triage (`triage-agent` for the built-in finding validator's triggered runs), and are shown as "via MCP". An agent's queued writes count against `MCP_MAX_PENDING_ACTIONS` per agent, apart from its principal's own.
- **What the agent did, on the approval page.** The Details of an action an agent run queued show "What the agent did": the run's agent and status and its tool calls in order (tool, status, attempt, the action each queued, which is highlighted for this one, and the arguments as plain text, cut at 2,000 characters with a button for the rest; calls made by the output handler are labelled). It is loaded when the details are opened, from `GET /api/agent-runs/{id}`, and uses the same visibility as the run's own page: an approver who may not see the run (or when it was deleted) gets a note instead, and can still approve or reject. Records without a tool (the handler's summary of itself) are not listed, only counted. The text is written by a model and is shown as text only, never as markdown or links.

## Tools

**R** tools only read. **W** tools change something. Tools and options marked **Planned** do not exist yet.

The tools' design is checked by running realistic analyst tasks against a seeded Nemesis as agents: see [`tools/mcp_evals`](https://github.com/SpecterOps/Nemesis/blob/main/tools/mcp_evals/README.md). Re-run it before a change that adds, merges or renames a tool or changes a description.

### Read tools

| Tool | What it does | Permission | Status |
|---|---|---|---|
| `get_overview` | A picture of the instance: your projects, top sources, file and finding totals | `files:List`; finding totals need `findings:List` | Available, with an optional `dpapi` section (counts only; needs `credentials:ViewDpapi`) |
| `get_reference` | Reference material by topic: a usage guide, enrichment module names, the decompilers, the kinds of extracted data, and (with `--llm`) the agents `run_agent` starts | `files:List`; the `agents` topic also `assistants:RunAnalysis` or `assistants:RunTriage` | Available |
| `browse` | Walk sources and their folder trees like a directory listing | `files:List` | Available |
| `search_files` | Find files by name, path, extension, hash, MIME type, tag, or by what an enrichment module found in them | `files:List` (enrichment filters only where `files:View` is held) | Available |
| `search_content` | Full-text search inside extracted file text, returning snippets; or, in one file, the lines matching a regular expression (or counts of the distinct matches) | `files:View` | Available |
| `search_findings` | Find findings by category, severity, triage state, origin, file or text in their data | `findings:List` | Available |
| `search_extracted_data` | Search records that parsers extracted into their own tables. `kind` selects which: `browser_logins`, `browser_cookies`, `browser_history`, `browser_downloads`, and `file_listings` (files known about but not yet collected) | `files:View`; the browser kinds also need `credentials:ViewChromium` | Available |
| `get_file` | One file's record. `include` adds its enrichments, transforms, findings or related files | `files:List`; enrichments and transforms need `files:View`, the findings parts `findings:List` | Available |
| `get_finding` | One finding in full, with its triage history | `findings:View` | Available |
| `read_file` | A slice of a file's text by character offset, or of its bytes (`hex`, `base64`, `strings`) by byte offset; a zip's member listing, and a slice of one member | `files:View` | Available |
| `get_enrichment` | One enrichment module's JSON result for a file, optionally a sub-path of it | `files:View` | Available |
| `get_action` | What became of a write the caller made earlier (see [Write tools and approval](#write-tools-and-approval)) | Any signed-in caller, own actions only | Available to outside clients while `MCP_ENABLE_WRITE_TOOLS` is on (hidden from them while it is off); to agent runs that list it, always |

### Write tools

Those marked Available exist; outside clients have them only while `MCP_ENABLE_WRITE_TOOLS` is on (agent runs as their definitions allow); those marked **Planned** do not exist yet (their names and permissions may still change). The defaults in the last column are already set (see [Write tools and approval](#write-tools-and-approval)).

| Tool | What it does | Permission | Default for outside clients | Status |
|---|---|---|---|---|
| `tag_file` | Add or remove tags on a file. See [`tag_file`](#tag_file) | `files:Tag` | Runs at once when it only adds; waits for approval when it removes | Available |
| `add_transform` | Attach a document to a file (a translation, a summary, a report). See [`add_transform`](#add_transform) | `files:AddTransform` | Runs at once | Available |
| `triage_finding` | Triage findings with a value and an explanation. See [`triage_finding`](#triage_finding) | `findings:Triage` | Waits for approval | Available |
| `create_finding` | Raise a finding on a file. See [`create_finding`](#create_finding) | `findings:Create` | Waits for approval | Available |
| `run_enrichment` | Run one enrichment module on a file again. See [`run_enrichment`](#run_enrichment) | `files:RunEnrichment` | Waits for approval | Available |
| `start_decompile` | Start a decompilation of a binary. See [`start_decompile`](#start_decompile) | `files:RunEnrichment` | Waits for approval | Available |
| `submit_dpapi_credential` | Submit a password, hash or key to unlock DPAPI data. See [`submit_dpapi_credential`](#submit_dpapi_credential) | `credentials:SubmitDpapi` | Waits for approval | Available |
| `run_agent` | Start a run of a Nemesis agent, acting as you. See [`run_agent`](#run_agent) | `assistants:RunAnalysis`, plus the agent's own `run_permission` (checked by the agents service) | Waits for approval | Available with the `--llm` profile |

### Not available over MCP

- **Submitting files.** Use the [CLI](./cli.md) or `POST /api/files`.
- **Deleting data, bulk enrichment, YARA reloads** and other administration.
- **DPAPI key material.** No tool returns master keys, domain backup keys or decrypted secrets; `get_overview(include=["dpapi"])` returns counts only. This does not cover files: a collected file is returned as it is, so a file that itself holds key material (a domain backup key exported to JSON, for example) can be read with `read_file`, and an enrichment result can include an encrypted blob.
- **Summarize, translate and credential analysis** as separate tools. They are agents, started with [`run_agent`](#run_agent).
- **Batches.** `run_agent` starts one run; a batch ("run this agent on everything that matches") is started from the web interface or `POST /api/agents/{name}/batches`.

## Shared behaviour

These rules hold for every tool unless a tool says otherwise.

- **Start with `get_overview`,** then `get_reference(topic="guide")`, which explains the entities, the shared filters and the recommended order of tools.
- **Paging.** Search tools return up to `limit` rows (default 25, at most 200; a value outside 1 to 200 is an error, not clamped) and a `next_cursor` to pass back for the next page. Paging is by keyset, not offset, so rows added meanwhile do not shift later pages. A cursor is not tied to `limit`: a cursor made at one `limit` works at another.
- **Cursors are bound to their query.** A cursor works only with exactly the filters, sort and tool that produced it. Anything else is refused with `Invalid cursor`, and so is a cursor that was altered or is not a cursor.
- **Totals.** Row searches report `total_count`, an exact count made by a second query. `search_content` has none.
- **`group_by`.** Pass `group_by` (at most three names, from the list the tool gives) to get counts per distinct value in place of rows, largest group first. At most 200 groups come back; a note says when there were more. Counts are of the rows the tool searches, so a file that matches in several groups is counted in each. `group_by` ignores `sort`, and **a `cursor` together with `group_by` is an error** (`cursor does not apply with group_by; omit it.`) for every search tool. There are no separate count tools. (`search_content`'s `group_by=["match"]` is different: it counts a pattern's distinct matches in one file; see [A pattern in one file](#a-pattern-in-one-file).)
- **Sorting.** `sort` takes a column name: a bare name sorts ascending, a name with a leading `-` sorts descending (`sort="-size"`). With no `sort` each tool uses its own default, given below. An unknown name is an error that lists the valid ones.
- **Output size.** Each response is at most `MCP_OUTPUT_CHAR_BUDGET` characters (20,000 by default), header lines, notes and cursor included.
    - **Rows.** If a page of rows does not fit, whole rows are dropped from its end until the response fits, and a note says so (`Output limit: showing N of M rows on this page; …`). The data block always holds whole rows and parses as JSON, `returned` is the number of rows in it, and `next_cursor` continues after the last row shown, so following it delivers every row once. A first row that alone is longer than the limit is shown with its values cut shorter (a note says to how many characters); a row that does not fit even then is left out with a note. `group_by` answers have no cursor: their note says what to do instead (group by fewer columns or narrow the filters).
    - **Sections of `get_file`, `get_finding` and `get_overview`.** Each section gets a share of the limit. A section that does not fit is cut at a whole line: a table keeps whole rows and is closed so it still parses, and a marker line after it says how many lines were left out and how to fetch the rest. A section that is one long line (a file record, a finding's data) is cut inside the text, with the same kind of marker.
    - **Text slices** (`read_file`, `get_enrichment`) are sized to fit, so they are not cut.
- **Cell cuts.** One value in a row is cut at 300 characters (`…[+N chars]`); snippets from `search_content` at 600, the fields of `get_finding` at 1,000 (the finding's own fields) or 1,500 (triage history).
- **Statement time limit.** Every database statement of a read tool runs in a read-only transaction and is stopped after 10 seconds, which is not configurable. A search that is too expensive fails with a timeout error: narrow the filters.
- **Request time limit and body size.** web_api answers `504` (`Request timeout`) to a request on `/api/mcp` that runs longer than 60 seconds, whatever the tool is doing. A request body over 4 MiB (the MCP SDK's default, which Nemesis does not change) is refused with `413`.
- **Text matches run without their index.** Row-level security hides other projects' rows by adding the policy's conditions to every query, and PostgreSQL will not use an index for a caller's condition whose operator is not marked leakproof (it could raise an error that reveals a hidden row) when a policy condition applies to the same table. The operators behind `search_content`'s word match (`@@`), the `hash` filter of `search_files` (jsonb `@>`) and the case-insensitive *contains* filters on `path` (`ILIKE`) are not marked leakproof, so each is evaluated on every row the caller can see rather than through its text-search, JSON or trigram index. Results are correct; the cost grows with the amount of data the caller can see. In particular, a `search_content` query reads the text of every file the caller can see, and on a large deployment it can reach the 10 second limit. The REST API's searches, which run as the same database role, have the same property. This has not been measured at production scale; in a test database of 300,000 one-chunk files the `search_content` query took about 0.6 to 0.9 seconds with row-level security and a few milliseconds without it. Narrowing with `project`, `source` or time filters does not remove the cost. The measurements and the remedies considered are in [Performance Tuning](performance.md#text-hash-and-path-searches-do-not-use-their-indexes).
- **Text filters.** `source`, `path` and the other text filters are *contains* matches, case-insensitive, and `%`, `_` and `\` in your text mean themselves (no wildcards). `project_id` (a project's id) and `agent_id` are exact matches. Blank text counts as not given. A time without a zone is read as UTC, and `start_time` after `end_time` is an error.
- **Time filters** mean different things per tool; see the table below.
- **Not found.** An ID that does not exist and an ID in a project you cannot see give the same `not found` error, and the message does not repeat the ID.
- **Fixable errors** (an unknown name, a bad filter, a missing permission) come back as tool errors that name the right parameter, value or permission.
- **Arguments are checked before the tool runs.** An argument name a tool does not take is an error (`Unknown argument extension: search_content does not take it. Its parameters: …`), never silently ignored. The name is echoed only as letters, digits, `_`, `.` and `-` (anything else shows as `?`), cut to 40 characters, and at most five names are listed. A value that does not fit its parameter is an error that names the parameter and what it takes (`Invalid argument: limit must be a whole number from 1 to 200.`, `start_time must be an ISO 8601 date and time`); the value you sent is not repeated.
- **Untrusted text.** Everything that came from files or the database is inside a `<untrusted-data-…>` block whose tag has a random part that changes on every call. The server's own lines (counts, cursors, notes) and error messages never contain such text. See [Content from files is data](#content-from-files-is-data-not-instructions).
- **Polling for new work.** `search_files` and `search_findings` accept `created_after`, which is exclusive and compares the row's insert time. Use `sort="created_at"` (ascending) with it. Poll from about five minutes before the last row you saw and skip the IDs you have already handled, because a row can be committed slightly after its timestamp.
- **Large binaries.** A client with a shell should download with `GET /api/files/{object_id}` and analyze locally instead of paging through `read_file`.

### Which filters each tool takes

| Tool | Filters | `start_time` / `end_time` filter on | Refused |
|---|---|---|---|
| `search_files` | `project_id`, `source`, `agent_id`, `path`, `start_time`, `end_time`, `created_after` | the file's timestamp (`created_after`: when the row was added) | none |
| `search_content` | the same seven, applied to the file (and `object_id`: only that file) | the file's timestamp | with `pattern`, all seven and `cursor`: a pattern searches the one file `object_id` names |
| `search_findings` | the same seven | the finding's creation time (`created_after` is the same column; `path` is the file's path) | none |
| `search_extracted_data` | `project_id`, `source`, `agent_id`, `start_time`, `end_time` | the record's own time (logins: `date_created`; cookies: `creation_utc`; history: `last_visit_time`; downloads: `start_time`; file listings: `updated_at`) | `created_after` is not a parameter. `path` is, but only `browser_downloads` (the download path) and `file_listings` accept it |
| `browse` | `project_id` | not applicable | `source` is not a filter here: it names the source to open, exactly as listed |
| `get_overview` | `project_id` | not applicable | |
| `get_file`, `get_finding`, `get_enrichment`, `read_file` | none: they take an ID | | |

## The tools one by one

### `get_overview`

Parameters: `project_id`, and `include` (extra sections; only `dpapi`, anything else is an error naming the valid ones). Returns the projects you can see (id, name, phase, file count, first and last file timestamp), the top sources by file count, the file total, and, with `findings:List`, finding totals by category and how many are untriaged. It also says how many modules the enrichment service runs and whether write tools and agents are available to you.

- At most 50 projects (most files first) and the 10 largest sources are listed, with a note when cut; `browse` lists every source.
- A project with no files is listed with 0 files.
- `files` counts every row in the files table, which includes files Nemesis derived from others (extracted text, `strings.txt` output, converted PDFs, decompiler output). There is no separate count of transforms.
- If `project_id` is a project you cannot see, every count is 0 and a note says that no project you can see has that id. The note is the same whether the project does not exist or exists but you are not in it, and it does not repeat the id. (An `X-Nemesis-Project` header naming such a project is refused before any tool runs.)
- Without `findings:List` the findings parts are left out, with a note.
- The module count reads `unavailable` if the enrichment service cannot be reached. This does not change the tool list.
- `write_tools` is `yes` when write tools are on and you hold the permission of at least one of them, otherwise `no`.
- `include=["dpapi"]` adds a `dpapi` section of counts for the projects you can see (or the one given by `project_id`): `masterkeys` (total), `decrypted` (with a plaintext key), `by_masterkey_type`, `by_plaintext_source` (`none` for keys not decrypted), `domain_backup_keys` and `system_credentials`. It never contains key material or GUIDs. It needs `credentials:ViewDpapi`; without it the section is left out and a note says why (the call is not refused). The counts come from the same project-scoped access as every other tool, so a project you are not in contributes nothing. Without `include` the result is unchanged.

### `get_reference`

Parameters: `topic`, and `name` to narrow it to one section, table, module or kind. Topics:

| Topic | Content |
|---|---|
| `guide` | What Nemesis holds, the entities, the recommended order of tools, the shared filters, polling, and why file content is data |
| `enrichment_modules` | The modules the enrichment service runs. Other services (secret scanning, .NET analysis) write results under module names of their own that are not in this list; `search_files(group_by=["enrichment_module"])` lists every module name that has results in your projects, and any of them works in `get_enrichment` and `search_files(enrichment_module=…)`. With `name`, a name the service does not run is an error that says it may still have results from another service (the check does not look at stored results). Needs the enrichment service: if it is down you get an error that says so |
| `decompilers` | The decompilers the decompiler service offers: name, display name, whether it is installed, the version if known, the file formats it loads, and its options with their choices and defaults (the same list as `GET /api/decompilers`). For a caller who has `start_decompile` it also says these are that tool's valid `decompiler` and `options` values; for anyone else it doesn't name the tool. `name` narrows to one; an unknown name is an error listing the valid ones. If the decompiler service is down you get an error that says so; the tool list does not change |
| `extracted_data_kinds` | Each `search_extracted_data` kind with its fields, filters, sorts and `group_by` names. A kind you lack the permission for is marked unavailable |
| `agents` | Only with the LLM services configured (`--llm`; without them it is an unknown topic), and only for a caller holding `assistants:RunAnalysis` or `assistants:RunTriage`. Every **enabled** agent (a disabled one can't be started and is left out): its name (`run_agent`'s `agent`), display name, description, input kind, the input it takes (the required value and the optional ones), its `run_permission`, whether it is paused, the projects you may start it in, and for the project you work in (the active project, or the one project your token reaches) whether you may start it there and, if not, why (a missing permission, or paused). Read from the agents service as you: if it is down you get an error that says so. `name` narrows to one agent |

An unknown topic is an error that lists the valid ones. The same topics are available as [resources](#resources).

### `browse`

Parameters: `project_id`, `source`, `folder`, `limit`, `cursor`.

**Without `source`** it lists sources, newest activity first (there is no `sort`). A source appears if it has rows in the file listings, files in the processed files table, or both. Columns:

- `files`: files that were collected and processed.
- `listed`: entries known from file listings, which include paths that are known about but not yet collected.
- `findings`: findings on the source's processed files (omitted without `findings:List`).
- `last_seen`: the newer of the latest listing update and the latest processed file.

`files` and `listed` can differ in either direction. A source with more `listed` than `files` has files not collected yet. A source with more `files` than `listed` has processed files that have no listing row.

**With `source`** (exactly as listed; add `project_id` if the same source name is in more than one of your projects) it opens that source.

- **With a folder listing** you get the sub-folders of `folder` (default the root; up to 200, with a note if more exist) and then one page of files, with listing status, size, findings count and `object_id`. Folders are listed on the first page only, and `total_count` counts files only. Files that were never collected have no size or findings count.
- **Files missing from the tree.** The tree is built from the listing rows, so a processed file that has no listing row is not in it, even in a source that does have a tree (for example paths ending in `strings.txt` or `decompiled.zip`, or files whose listing step failed). Such files are counted in `files` but cannot be reached by folder. Use `search_files(source=…)` for them.
- **Files extracted from a container** have the container's path, `!/`, then their path inside it (`C:/collect.zip!/Users/bob/notes.txt`; nested: `outer.zip!/inner.7z!/file.txt`), so they are in the folder named after the container with `!` appended (`folder="C:/collect.zip!"`). A real folder name can also end in `!`: `get_file(include=["related"])` gives a file's actual container. See [Containers](containers.md#paths-of-extracted-files).
- **Without a folder listing** (a source that has processed files but no listing rows) you get a flat list of its files by path, with a note saying so. `folder` is refused there.
- **`unknown://unknown`.** Files that arrive without a known source are stored under the source `unknown://unknown` and never get listing rows, so this source appears in the list, opens as a flat list, and merges every such file in the project, possibly from different machines.
- A source with neither listing rows nor files is `not found`.

### `search_files`

Parameters: the seven shared filters, plus `file_name` (contains), `extension` (exact, with or without the dot, any case), `hash` (an MD5, SHA-1 or SHA-256 digest; the type is chosen by length), `mime_type` (contains), `tag` (exact), `has_findings`, `is_container`, `enrichment_module` (files that have a result from this module), `enrichment_contains` (text in that module's result; needs `enrichment_module`), `group_by`, `sort`, `limit`, `cursor`.

- Sort: `timestamp` (default, newest first), `size`, `findings_count`, `created_at`.
- `group_by`: `project_id`, `source`, `extension`, `mime_type`, `tag`, `enrichment_module`. Under `tag` and `enrichment_module`, files with no tag or no enrichment result are counted in a `null` group. A file with three tags is counted three times under `tag`, and a file with several enrichments is counted once per module under `enrichment_module`, so the group counts can add up to more than the number of files. Grouping by both, `group_by=["tag", "enrichment_module"]`, counts one for each file, tag and module together, so a file with 3 tags and 4 module results counts 12 times in total.
- `has_findings` uses the stored findings count for the file.
- `enrichment_contains` is a case-insensitive text match on the module's whole JSON result. No index serves it, so on a large instance it scans that module's results; combine it with other filters. Matching rows get a 200-character `excerpt` around the first match.
- Rows show size, MIME type, findings count, tags and timestamp. Hashes are in `get_file`.

### `search_content`

Parameters: `query`, the seven shared filters, `group_by`, `limit`, `cursor`, `object_id`; for a [pattern search in one file](#a-pattern-in-one-file) also `pattern`, `ignore_case`, `context_lines` and `offset`. Give `query` or `pattern`, not both; each is at most 500 characters.

- Full-text search over the text Nemesis extracted from files, including documents converted to text. It matches **whole words**, not stems (searching `password` does not find `passwords`), and supports `"a phrase"`, `OR` and `-word`.
- **No ranking and no total.** Results are the newest files first (there is no `sort`), and there is no `total_count`; you get `next_cursor` while more exist.
- **Chunks, not files.** A row is one matching chunk of one file, so a file can appear several times. `group_by` (`source`, `project_id`, `extension`) counts chunks, not files, and says so in a note.
- Each row has the file, `chunk_number`, a snippet with matches in `«»`, and `offset`: **where the snippet's match is** in the file's text, counted in characters from 0, the same way `read_file` counts. Pass it to `read_file` as it stands and the text returned starts with the matched word (for the text before it, ask for a little earlier, e.g. `offset - 200`, but not below 0). It is the position of the match the snippet shows, not of every match: for a phrase it is the phrase's first word, for several words or an `OR` query the first highlighted word, and when a chunk holds the match more than once it can be an earlier occurrence of the same text. When the snippet's text can't be found in the chunk (the file's own text contains `«` or `»`), `offset` is the first whole-word occurrence of one of the query's words in that chunk; when even that fails, it is where the chunk starts (a chunk is up to 100,000 characters, so read on with `next_offset`).
- Text extracted from a PDF or Office file is indexed under a derived file; such hits also give `original_object_id` and `original_path` for the real document.
- Only files that have indexed text are searched. **Text Nemesis did not index is not searchable**, by words or by a pattern: a text file not indexed (yet), a transform's own text (a Markdown summary, a parser's output). `read_file` reads such text, but only its first 1 MiB (`MAX_STORAGE_TEXT_BYTES`, 1,048,576 bytes).
- **`object_id`** limits a word search to one file: its own indexed text and that of its `extracted_text` transform (a converted PDF or Office document), or a transform object's text when given its `transform_object_id`.
- **Text inside XML and HTML tags is searchable.** Before the text is indexed, `<` and `>` are read as spaces, so tag names, attribute names and attribute values are words like any other: the user names and passwords in `tomcat-users.xml`, the connection strings in a `web.config` and the `cpassword` in a Group Policy `groups.xml` are found, as is text between tags and in HTML comments. Two consequences: markup words match too (in XML-heavy data, `user` or `password` also hits every `<user>` element or `password=` attribute), and a snippet shows a space where the file has `<` or `>` (`read_file` returns the text as it is). This needs a database created from the current schema (`infra/postgres/01-schema.sql`); in one created before, text inside tags is not indexed. Indexing costs a little more: in a test, ordinary prose and code gained about 0.4% more index entries and took about 20% more CPU to index, while XML-heavy text, which was mostly left out before, is now indexed in full (8.5 MB of XML went from almost nothing indexed to about 7 MB of index), and `user` matched 3,315 chunks of an XML-heavy set instead of 308.
- **Speed.** The word match is evaluated per visible chunk, not through the text-search index, so on a large deployment a search reads the text of every file the caller can see and can hit the 10 second limit. See [Shared behaviour](#shared-behaviour) ("Text matches run without their index").
- **Performance, measured** (PostgreSQL 18.7 as `nemesis_api` under row-level security, 200,000 files in two projects, 1.2 million chunks and 440 MB of text, a caller who sees both projects, warm cache). A word that is common or in many files comes back in tens of milliseconds, because the query walks the newest files first and stops at the page: 15 to 150 ms for words in 12,000 to 360,000 chunks, 120 ms with a `source` filter, 30 ms with a time window, 20 ms for a later page (a cursor bounds the walk, so every page costs about the same), and 25 ms inside one file (`object_id`). What costs time is a word with few matches, because the walk then reaches every file: 0.3 to 0.5 s for about 120 matching chunks, 1.2 s for a word that is nowhere, with a cold cache up to several seconds (one 7 s run at this size). Filtering on `path` adds 0.3 s (case-insensitive *contains* is evaluated per file too), and `group_by` reads every matching chunk: 0.5 to 0.8 s. The time grows with the number of files and chunks the caller can see; about ten times this size would reach the 10 second limit for a word that is not there. A page of hits in very large chunks (100,000 characters) costs about 20 ms per hit for the snippet and 0.3 s per 200 MB of one file's earlier text, once per file. A pattern search in a 208 MB file (2,000 chunks) takes 0.9 to 1.3 s per call, of which about 0.3 s each is two passes over the file's text for its length and, from an `offset`, the lines before it; the chunks themselves are read through the primary key. See [Performance Tuning](performance.md#text-hash-and-path-searches-do-not-use-their-indexes) for why the text index is not used and the remedy.

#### A pattern in one file

`search_content(object_id=…, pattern=…)` matches a regular expression against each line of one file's indexed text, as `grep` does, for a file too large to page through with `read_file`: a log with one line that matters, every IP address in it and how often each occurs.

- **One file only, by design.** `object_id` is required (a file's `object_id`, or a `transform_object_id`, as `read_file` takes; a file without indexed text of its own is searched through its latest `extracted_text` transform, and `text_source` says so). The cross-file filters (`project_id`, `source`, `agent_id`, `path`, `start_time`, `end_time`, `created_after`) and `cursor` are refused with `pattern`, and so is `query`: give one or the other. Find the file first with `search_files` or a word search. An object you can't read is `File not found`, the same error `read_file` gives, and so is one in another project; one without indexed text is an error that says only indexed text is searchable (see above).
- **RE2 syntax.** The pattern is an [RE2](https://github.com/google/re2/wiki/Syntax) regular expression, at most 500 characters. RE2 runs in time linear in the text whatever the pattern, so no pattern can make a search run away; in exchange it has **no backreferences (`\1`) and no lookaround** (`(?=`, `(?!`, `(?<=`, `(?<!`). A pattern RE2 can't compile is an error that gives RE2's reason. `\C` and patterns that match empty text (`x*`, `^` alone) are refused. `ignore_case=true` ignores case (Unicode case folding: `ÉTÉ` finds `été`); `(?i)` in the pattern does the same.
- **Lines.** Each line is matched on its own, so a match never spans lines; a chunk boundary inside a line does not split it (the text is indexed in chunks of up to 100,000 bytes, and the scan rejoins them). A carriage return before the newline is not part of the line, so `$` works on Windows line ends. `^` and `$` are the line's start and end. A line longer than 1,000,000 characters is matched in pieces of about that size, and a note says so: a match across two pieces is missed.
- **What comes back.** One entry per matching line, in file order: `<line>:<offsets>:<text>`, the line number (from 1), the character offset of each match on the line (from 0, counted as `read_file` counts them, so `read_file(object_id, offset=…)` starts at the match; up to 10 listed), and the line with each match in `«»`. A line over 300 characters is cut around its first match, with `…` where it is cut. `context_lines` (0 to 5, default 0) adds that many lines before and after each matching line as `<line>-<text>` (cut at 300 characters), with `--` between groups that are not adjacent. `limit` (default 25, at most 200) is the most matching lines one call shows. The header gives `total_length` (the text's length), `scanned_from` and `scanned_to` (the characters scanned), `lines_scanned`, `matching_lines`, `matches` and, when the scan stopped early, `next_offset`. The lines are file content, inside the data block.
- **Paging and caps.** One call scans at most 50,000,000 characters (about 50 MB of ASCII text) and 5 seconds (database reads included), and shows at most `limit` matching lines within the output size. Whichever comes first stops it, and the result gives `next_offset` and a note naming the reason: call again with `offset=<next_offset>` (and the same `object_id` and `pattern`) to go on. A cap stops at the start of a line; the limit and the output size stop at the next match, which the next call shows first, so walking a file with `next_offset` shows every matching line once. `offset` (only with `pattern`) is a character position: the scan starts at the line holding it and reports only matches from it on, reading from the chunk before the one that holds it (for context) without scanning the chunks before that, whose lines are counted in the database for the line numbers. An `offset` at or past the end is the same error `read_file` gives.
- **`group_by=["match"]`** (the only `group_by` with `pattern`; `context_lines` does not apply) counts instead: each distinct match and how often it occurs, most frequent first, as a table of `match` and `count`. The value is the whole match, or **the first capture group** when the pattern has one (`host=(\S+)` counts host names; use `(?:…)` to group without capturing); a match where that group did not take part counts as the whole match. Up to 200 values are listed (fewer when the output size is reached), with `total_count` the number of distinct values, and `matches`, `matching_lines` and `lines_scanned` in the header. A value is cut at 200 characters, and one call tracks at most 100,000 distinct values. When a cap stops the count, the counts cover only `scanned_from` to `scanned_to`: a note says so, and a call with `offset=<next_offset>` counts the rest, whose counts add to these.
- `group_by=["match"]` without `pattern`, and `ignore_case`, `context_lines` or `offset` without it, are errors.

### `search_findings`

Needs `findings:List` and is hidden without it. Parameters: the seven shared filters, `object_id`, `category` (a list), `min_severity` (0 to 10), `triage_value` (a list), `triage_automated`, `origin_name` (contains), `finding_name` (contains), `data_contains`, `group_by`, `sort`, `limit`, `cursor`.

- Categories: `credential`, `extracted_hash`, `extracted_data`, `vulnerability`, `yara_match`, `pii`, `misc`, `informational`. Triage values: `true_positive`, `false_positive`, `needs_review`, `error`, `untriaged` (never triaged, or stored as `not_triaged`). Both lists are fixed in the code and are not read from the database: a category or triage value that Nemesis adds later is refused as unknown until the lists are updated.
- `triage_automated=false` also matches findings that were never triaged.
- Sort: `created_at` (default, newest first), `severity`, `finding_name`, `file_path`.
- `group_by`: `category`, `severity`, `triage_value`, `origin_name`, `source`, `finding_name`. Counts are findings. A category-only grouping gives counts without severities: add `severity` to the `group_by` list for those.
- **`data_contains`** is a case-insensitive contains match on the finding's `data` written as JSON text (maximum 500 characters). It therefore also matches key names, and a double quote or backslash in your text must match the way JSON writes it (`\"`, `\\`). Use it for things like a host name inside credential findings: `search_findings(data_contains="dc01", category=["credential"])`. **It is slow on large instances:** the `data` column is JSON and no index serves a substring match on its text, so the database examines every finding left after the other filters (twice: once for the rows and once for the total). Add `category`, `source` or `project` to narrow first. A statement that runs past 10 seconds is cancelled.
- Rows carry the triage value and whether it was automated, but not the triage explanation or time: `get_finding` has those. `data_excerpt` is the first 300 characters of the finding's data.
- Finding data is returned to anyone who has `findings:List` in the finding's project; there is no separate credentials check on findings, so a credential finding's data can include secrets.

### `get_finding`

Needs `findings:View` in the finding's project (a finding elsewhere is not found). Parameters: `finding_id`, `include=["raw_data"]`. Returns the finding, the file it is on (path, source, project id) and its triage history, newest first (the newest 50 entries; a note says when there are more). A finding that was never triaged has no `triage_history` section, and a note says so.

### `search_extracted_data`

Parameters: `kind` (required), `project_id`, `source`, `agent_id`, `start_time`, `end_time`, `path`, `url_or_host`, `username`, `browser`, `decrypted_only`, `name`, `not_expired`, `status`, `group_by`, `sort`, `limit`, `cursor`.

- **Needs `credentials:ViewChromium`** for the browser kinds (`browser_logins`, `browser_cookies`, `browser_history`, `browser_downloads`), as their tables do. A caller without it still sees the tool (it needs `files:View`) but gets an error that names the permission, including for `group_by`. `file_listings` needs only the tool's permission. Rows come only from projects where the caller holds the table's permission.
- **Passwords and cookie values are returned in plain text** when they were decrypted. Long values are cut at 300 characters.
- Kinds. `browser_logins`, `browser_cookies`: saved logins and cookies. `browser_history`: visited pages (`url`, `title`, `visit_count`, `last_visit_time`). `browser_downloads`: `url`, `download_path`, `start_time`, `end_time`, `total_bytes`. `file_listings`: files that a listing or another file points at, with `status` (`needs_to_be_collected`, `not_exists`, `collected`, `not_wanted`), `created_at` and `updated_at`; the row's object id is the collected file (empty until it is collected) and its path is the listed path, so `status=needs_to_be_collected` answers "known but not yet collected".
- `url_or_host` matches `origin_url` or `signon_realm` for logins, `host_key` for cookies and `url` for history and downloads. `username` matches the saved account name or the profile's user for logins, and the profile's user for the other browser kinds. `browser` is a contains match. `username`, `browser` and `url_or_host` do not apply to `file_listings` (use `path`).
- Kind-specific filters: `decrypted_only` (logins and cookies: only rows whose password or value was decrypted); `name` (cookies: cookie name contains; history: page title contains; both case-insensitive); `not_expired` (cookies: a cookie with no expiry counts as not expired); `status` (file listings; another value is an error that lists the valid ones); `path` (the shared filter: the download path for downloads, the listed path for file listings). A filter used with a kind it does not apply to is an error that names the kinds it applies to. A kind with no column for a shared filter (`agent_id` for file listings, `path` for logins, cookies and history) refuses it the same way.
- Sorts. Logins: `date_last_used` (default), `times_used`, `date_created`. Cookies: `last_access_utc` (default), `expires_utc`, `creation_utc`. History: `last_visit_time` (default), `visit_count`. Downloads: `start_time` (default), `end_time`, `total_bytes`. File listings: `updated_at` (default), `created_at`, `path`. Newest or highest first by default; a missing time sorts as the oldest and a missing count as 0. These sorts compute their key, so the database reads every matching row of your projects and sorts them rather than using an index (fine for the sizes seen so far).
- `group_by`: for logins and cookies `source`, `project_id`, `browser`, `username`, `encryption_type`, `is_decrypted`, and for cookies also `host_key`; for history and downloads `source`, `project_id`, `browser`, `username` and `host` (the host of the url); for file listings `source`, `project_id` and `status`. The tool's definition points to `get_reference(topic="extracted_data_kinds")` for these lists.
- Every row has its source, project id and the file it came from; the file's path is empty for a record that has no originating file. For `file_listings` the object id and path are the listing's own: the id is empty until the file is collected.

### `get_file`

Parameters: `object_id`, `include` (any of `enrichments`, `transforms`, `findings`, `related`), `detail` (`summary`, or `full` to add `security_info`). The core record has hashes, times, tags, the names of its enrichment modules, a transform count and, with `findings:List` in the file's project, finding counts by category and triage state. Each text value in it is cut at 300 characters with a marker (`…[+N chars]`), so a very long path is shown cut.

- `enrichments`: each module's name, time, result size in characters and its first 20 top-level keys; never the result itself (use `get_enrichment`). Up to 100 modules, with a note when cut that points to `get_enrichment` (one module's result) and `search_files(enrichment_module=…)`.
- `transforms`: up to 100, with a note when cut. Metadata cells are cut at 300 characters.
- `findings`: up to 50, worst first, with the same columns as `search_findings` rows; a note points to `search_findings(object_id=…)` for the rest.
- `related`: the parent container, up to 50 children and up to 50 links (files this one requires or is required by, matched by exact path, source and project, with whether the other file was collected), each with a note when cut.
- **Members of a container that were not extracted as files.** Observed on the sample data: a zip whose members were not extracted has no children and its members are not found by `search_files(path=…)`; its member list is in its `container_contents` transform (a Markdown table of paths and sizes), which `get_file(include=["transforms"])` lists and `read_file` reads. `read_file` can also list the zip's members itself and read any of them: see [Zip members](#zip-members).
- Without `findings:List`, the findings counts and the `findings` section are left out, with a note. Enrichments and transforms show only where you hold `files:View`.
- An unknown `include` or `detail` value is an error. A section's text is cut within its share of the output size.

### `get_enrichment`

Parameters: `object_id`, `module_name`, `json_path`, `offset`, `length`. Returns the module's JSON result, or the part at `json_path` (dotted names; array positions are numbers, e.g. `parsed.credentials.0`; at most 20 parts), as text in slices.

- `offset` and `length` count characters. `length` defaults to 8,000 and is at most 20,000, and further limited by the output size. When more follows, `next_offset` is given; on the last slice there is no `next_offset` line.
- **At the end** (the same rule as `read_file`): `offset` runs from 0 to `total_length - 1`. An `offset` equal to `total_length` or beyond it is an error that gives `total_length`. The one exception is an empty value (`total_length: 0`), whose `offset=0` returns an empty slice.
- `total_length` is the length of the JSON as the database writes it (with spaces).
- A path that is not in the result is an error that is different from an unknown file or module.

### `read_file`

Parameters: `object_id` (a file's `object_id`, or a `transform_object_id` of a file you can see; any other id is `not found`, and it is checked in the database before object storage is touched), `offset`, `length`, `format` (`text`, the default, or `hex`, `base64`, `strings`), `member` (a zip's member, see [Zip members](#zip-members)).

**`format="text"`** reads characters.

- It reads the text Nemesis indexed for the file, so its character offsets are the same as the `offset` that `search_content` returns.
- A file with no indexed text is read through its latest `extracted_text` transform (a converted PDF or Office document), and the result says so (`text_source: extracted_text transform <id>`). A text file that is not indexed, and a transform object that is not indexed (a Markdown summary, a parser's output), are decoded from object storage, and `text_source` says so (`storage, decoded as utf-8`).
- **Decoding from storage.** A transform whose own record says it is not text (shown as a PDF, or named like an archive, image, executable or database) is refused without being read. Anything else is read as text when it starts with a UTF-16 byte order mark, or its first 4 KiB decode as UTF-8 with no NUL byte; NUL bytes are allowed (and dropped) when the record says it is text (shown as text, Markdown or CSV, or named `.txt`, `.md`, `.csv`, `.json`, `.xml` or `.log`; a parser's dump of a SQLite table with binary values is one), and for a plaintext file or an `extracted_text` object. Otherwise it is refused, pointing to `format="strings"`. Only the first 1 MiB of the object is decoded: `total_length` counts the characters in it and a note says so. Line ends are read as `\n`, so character offsets here are not byte offsets.
- **Unindexed text: the first 1 MiB only, and not searchable.** Text Nemesis did not index (decoded from storage, above) can be read only from its first 1 MiB (`MAX_STORAGE_TEXT_BYTES`, 1,048,576 bytes; the rest is not reachable as text, only as bytes with `format="hex"`, `"base64"` or `"strings"`), and `search_content` can't search it, by words or by a pattern. Indexed text has no such limit: in a large indexed file, find the place with [`search_content(object_id=…, pattern=…)`](#a-pattern-in-one-file) and read around its offset.
- A file or transform with no text of its own that is a zip (decompiler output, an uploaded archive) returns its [member listing](#zip-members) instead.
- A file with neither indexed text nor an `extracted_text` transform (a registry hive, a SQLite database) is an error that says to use `format="strings"` or `"hex"`, or to look for a text transform with `get_file(include=["transforms"])`.
- `length` defaults to 8,000 (or less, when the output size cap is lower) and is at most the cap minus 600 characters (19,400 by default); a larger value is an error.

**`format="hex"`, `"base64"`, `"strings"`** read bytes.

- They return the bytes of exactly the `object_id` given and never follow a transform: `read_file(object_id=<a PDF>, format="hex")` is the PDF itself, and without `member` a zip is bytes like any other. The bytes are a ranged read from object storage, as `GET /api/files/{object_id}` with `offset` and `length` does. `offset`, `length`, `total_length`, `returned` and `next_offset` count bytes.
- **`hex`**: one line per 32 bytes, `<offset>: <64 hex digits>`, the offset in decimal (the same numbers `offset` takes), padded to at least 8 digits. The most one call returns is what fits the output size cap: 8,256 bytes at the default 20,000 characters.
- **`base64`**: the slice as one base64 string, decoded on its own (each call's string is complete). The most one call returns is 14,550 bytes at the default cap.
- **`strings`**: scans up to 256 KiB from `offset` (`length` is the scan size) for runs of at least 5 printable ASCII characters (`0x20`–`0x7e`, tab excluded), single-byte or UTF-16LE (each character followed by a zero byte), the same minimum as the `extracted_strings` transform. One line per string, in offset order: `<byte offset>\t<a or u>\t<string>` (`a` ASCII, `u` UTF-16LE); the result also gives `scanned` (bytes covered) and `strings` (lines listed). UTF-16BE and non-ASCII characters are not found.
    - **`next_offset` for strings** is where the next call should start scanning: every string that starts between `offset` and `next_offset` has been listed. A string that reaches the end of the scan (it may go on past it) is not listed: `next_offset` is where it starts, so the next call lists it whole. When the output reaches the size cap, the list ends at a whole line and `next_offset` is the start of the first string left out. A single string too long for one result (longer than the scan, or than the output) is listed in part, a note says so, and `next_offset` is where it goes on; the next call lists the rest as a string that began before `offset`, whatever its length, with a note.
    - Walking a file from `offset=0` with `next_offset` lists each string once. Rarely, an ASCII string that runs into a UTF-16 one shares a byte with it, and when a result ends between them the shared tail can be listed again.
- **Larger `length`.** A `length` over the most one call can return is clamped to it, and a note says so (`length clamped to N bytes`). Without `length`, a call returns that most.
- **Walking a file.** Start at `offset=0` and pass each result's `next_offset` back until a result has none: the slices follow one another with no gap and no overlap, and joined they are the object's bytes (compare their SHA-256 with `get_file`'s `hashes`). For anything over a few hundred KiB, a client with a shell should download it instead (`GET /api/files/{object_id}`): each call is a separate request, and the 60-second request time limit applies to each.
- Storage that cannot be reached is an error (`Object storage could not be read just now; try again shortly.`) that does not name the object's key; an object missing from storage is `not found`.

For every format:

- **At the end:** `offset` runs from 0 to `total_length - 1`, and the last slice has no `next_offset`. An `offset` equal to `total_length` or beyond it is an error that gives `total_length` (it never returns an empty slice), except `offset=0` of an empty text or object, which returns an empty slice.
- The result gives `total_length`, `offset`, `returned` (for `strings`: `scanned` and `strings`) and `next_offset`; the last slice has no `next_offset` line. Everything read from the file, hex and base64 included, is inside the `<untrusted-data-…>` block.

#### Zip members

Any zip you can read is opened, whatever it is (a decompiler's output, an uploaded archive, an Office file), and whatever it is named: a zip is recognised by its content (its end-of-central-directory record), not by its name.

- **The listing.** `member=""` lists the members of any zip. Without `member`, `format="text"` (the default) lists them for a zip that has no text of its own: no indexed text and no `extracted_text` transform. An Office file has extracted text, so it still reads as text by default and `member=""` lists its parts. One line per member, in the zip's directory order, inside the data block: `<size>\t<how it is stored>\t<path>`, the size uncompressed as the zip states it, how it is stored one of `stored`, `deflate`, `bzip2`, `lzma`, `directory`, `encrypted` or `method <n>` (a compression method this server can't read). Control characters in a path are shown escaped (`\n`, `\x1b`). The result gives `zip_members` (how many), `offset`, `returned` and `next_offset`: in a listing, `offset`, `length` and `next_offset` count members, not bytes. A page holds at most 1,000 members, fewer when the output size cap is reached.
- **A member.** `member=<path>` reads that member in any `format`, with the offsets, lengths, clamping, `next_offset` and end rules of the format as above: characters for `text` (`text_source: zip member, decoded as utf-8`), bytes of the member's uncompressed content for `hex`, `base64` and `strings`, whose result also gives `member_size`. The path is matched exactly against the listing, as stored or as the listing shows it: it is never treated as a file path (`a/../b` is not `b`; `../x` or `/etc/x` are only names to match). Two members with one path: the last is read, and a note says so. An unknown path is an error that does not repeat it. A directory is an error.
- **Without `member`**, `hex`, `base64` and `strings` read the zip's own bytes, as before, whatever its size.
- **Limits.** The zip is opened by the archive worker (see [Network Isolation](network.md#the-archive-worker)), not by web-api. Nothing is downloaded whole or written to disk: the zip's directory and the one member are read with ranged reads of object storage, and the member is decompressed in memory, keeping only the slice asked for.
    - A zip over `MCP_MAX_ZIP_BYTES` (200 MiB by default; the archive worker's limit) is refused for listing and members: the error gives the zip's size and the limit, with a pointer to downloading it from the web interface (`GET /api/files/{object_id}`).
    - While the worker is starting or busy (`ARCHIVE_INTERACTIVE_SLOTS`, `ARCHIVE_INTERACTIVE_WAIT_SECONDS`), a call fails with an error saying to try again shortly.
    - A zip whose directory has more than 100,000 members or is over 16 MiB is refused; the error gives the zip's member count and directory size and the limits.
    - A compressed member is read only as far as its first 64 MiB: reaching a slice further in means decompressing everything before it. `total_length` is then 64 MiB, and a note says so. A stored (uncompressed) member is read at any offset. `text` decodes a member's first 8 MiB; `total_length` counts the characters in them, and a note says so when the member is longer.
    - One call stops with an error after `ARCHIVE_ZIP_CALL_SECONDS` (30 by default), or when it would fetch more than about 104 MiB of the zip, well inside the 60-second request limit; the error gives the limit it hit and says to read a smaller slice (`length`) or an earlier `offset`. Measured with an in-memory store and 5 ms per ranged read: listing a 198 MiB zip of 100,000 members took 0.4 seconds (7 MiB fetched: its directory); a slice of its stored 185 MiB member 0.3 seconds; a slice just under 64 MiB into a compressed 80 MiB random member 0.6 seconds (deflate) to 3.6 seconds (lzma), fetching 65 MiB. A slow store adds about its time per ranged read for each MiB fetched.
- **Errors say what to do**: each kind of refusal (damaged, encrypted, unsupported, unknown member, too large, out of range, timed out) has its own message, with the numbers that apply (the zip's size, the limit it is over, a compression method's number, the time limit, the offset asked for) and, where downloading is the way on, the pointer to it. The archive worker sends only a reason code and numbers, never text: web-api writes every message, and no word of the worker's or the zip's reaches it.
- **Damaged zips and members** are errors that say so: a member whose content does not match its directory entry (a wrong size or checksum: a member claiming to be larger or smaller than it is) reads as damaged instead of being read past what it claims. Encrypted members are not decrypted (`member is encrypted`), and a compression method other than stored, deflate, bzip2 and lzma is refused; both point to the download, and `format="hex"` without `member` still reads the zip's own bytes. A zip inside a zip is a member like any other: its bytes, not a folder.
- Member paths and contents come from the file: they are inside the data block, and errors never repeat them.

### `get_action`

Parameters: `action_id` (a whole number, from a write tool's answer). Reports on one of **your own** writes: a write tool that queued its write for approval (`status: pending_approval`), waits for an upload (`awaiting_upload`), or started work elsewhere answered with an `action_id`. It is a read tool, but it comes with the write tools: outside clients have it only while `MCP_ENABLE_WRITE_TOOLS` is on, and an agent run has it only when its definition lists it (needed to follow up its queued writes and the runs `run_agent` starts). It needs no permission of its own.

- **Whose actions.** It finds an action only when your user made it (for an agent run: that agent, as that user) and it is in a project you can reach now, through this credential and the active project. Anything else, whoever's it is, is the same error: `No action <id> of yours was found.`
- **The header.** `action_id`, `tool`, `status` (`pending`, `awaiting_upload`, `running`, `executed`, `failed`, `rejected`, `expired`, `denied`; an approved action being carried out shows `running`), `policy` (the one it met), `created_at`, `expires_at` (while it waits for a decision or an upload: the deadline), `decided_at`, `executed_at` and, once its details were removed, `content_expired_at`. A note says what happens next while it waits, runs or waits for its upload.
- **The data block** (text from a model, from files or from an approver, so it is inside the block): the project, the summary and the arguments (secret arguments shown as `********`), who decided it and their note, and the result or the error. For `run_enrichment`, `start_decompile` and `run_agent` a `downstream` section shows the work it started as it is now, read as you (the workflow, the decompiler run, the agent run with its output and the writes it made; see each tool's section); a run's status and output are shown there and not repeated in `result`.
- **Expiry first.** Before it reads, overdue actions are expired (see [Approving and rejecting](#approving-and-rejecting)), so a decision deadline that passed shows as `expired`. After the retention period an action's details (summary, arguments, note, result, error) are removed: the result says so, and keeps its status, tool and times.

### `create_finding`

A write tool (see [Write tools and approval](#write-tools-and-approval)); outside clients have it only while `MCP_ENABLE_WRITE_TOOLS` is on. It needs `findings:Create` in the file's project (Lead and Operator), and for an outside client it waits for approval by default.

Parameters: `object_id` (the file), `finding_name` (a slug of letters, digits, `_`, `.` and `-`, up to 255 characters), `category` (`credential`, `extracted_hash`, `extracted_data`, `vulnerability`, `yara_match`, `pii`, `misc` or `informational`), `severity` (0 to 10), `summary` (markdown shown to analysts, up to 16,000 characters), `details` (optional: a JSON object of structured data, up to 16,000 characters of JSON).

- **What it stores.** One finding on the file, as the built-in credential analyzer stores its own: `origin_type` `ai_agent`, `origin_name` `mcp:<username>` of the caller who asked (also when someone else approved it; `agent:<agent name>` for an [agent run](#agent-runs)), with the username percent-encoded as in [`add_transform`](#add_transform) (only letters, digits and `._@-` are kept; a very long one is cut and given a hash) so no username can forge another caller's namespace, `details` as the finding's raw data (`{}` without it), and the summary as its display text. It is listed and searchable like any other finding, by everyone who can see the file.
- **Once.** The same call again (same file, `finding_name`, `details` and caller) creates nothing: the result says `"created": false` and gives the existing `finding_id`. Two queued copies of one call, both approved, make one finding. A different `details` is a different finding; a different `summary` alone is not (the existing finding keeps its summary).
- **Checked when called, not at approval:** the file must be one you can see (otherwise `Unknown object_id`), the category and severity must be valid, and the text must fit. When an approved action runs, the file must still be in a project its caller can reach; otherwise the action fails ("The file is gone…") and nothing is written.
- **The approval page** shows a summary written by the server: `Raise a <category> finding (severity <n>) on file <object_id>`. The finding's name, summary and details are in the action's arguments, which the approver should read: they were written by a model.
- **No alert is sent.** The tool publishes nothing, and it marks the finding as already alerted so that enriching the file again later does not alert it either. One exception: with the LLM services deployed (`--llm`), a new finding whose category is not `extracted_hash`, `yara_match` or `extracted_data` is triaged by the LLM like any other, which spends inference budget, and alerting then sends an alert for it if that triage marks it as one of the values its project's alert filters name (`true_positive` by default).
- **Model-written text, shown to analysts.** The findings page renders the summary as markdown without raw HTML (HTML is shown as text), keeps only `http:`, `https:`, `mailto:` and relative links (opened with `rel="noopener noreferrer"`), and loads an image only from Nemesis itself: an image from any other address is shown as a placeholder with its alt text and URL, and nothing is fetched. Links stay clickable. The summary and details also reach the LLM triage prompt. Treat a finding from `mcp:` as a model's claim to be checked, like any other untrusted text.

### `triage_finding`

A write tool (see [Write tools and approval](#write-tools-and-approval)); outside clients have it only while `MCP_ENABLE_WRITE_TOOLS` is on. It needs `findings:Triage` in the findings' project (Lead and Operator), and for an outside client it **waits for approval** by default.

Parameters: `finding_ids` (1 to 100 findings, all in one project; an id given twice counts once), `value` (`true_positive`, `false_positive`, `needs_review` or `not_triaged`, as a person may record it in the web interface; not `error`), `explanation` (required, up to 5,000 characters), `confidence` (optional, 0 to 1), `true_positive_context` (optional, with `true_positive` only: what the finding exposes, up to 5,000 characters). Surrounding whitespace is removed from the two texts.

- **`false_positive` hides findings from analysts.** The findings page opens on Untriaged + Actionable, which leaves out every finding whose latest triage is an automated `false_positive` (an automated `true_positive` or `needs_review` stays in it). An approved `false_positive` triage takes those findings out of the view analysts work from, and the text that asked for it may have been planted in a file. Before approving, read the explanation and look at the findings. This is why the tool waits for approval by default; with `MCP_EXTERNAL_WRITE_POLICY=auto` it runs with nobody looking.
- **What it stores.** One triage entry per finding, as the triage buttons of the findings page do, and each finding's current triage becomes that entry. The entry is **automated** (a model chose the value, whoever's token it came with), so the Automated Triage Sources filter finds it, like the built-in triage agent's; the findings page shows it as **via MCP** instead of `(Automated)`, with a plug icon instead of the bot in the list, the finding's details link to its action on the MCP Actions page, and the MCP Triage filter finds only these. Its username is the caller who asked (also when someone else approved it), with no prefix, and it carries the `action_id` of its action: that is what tells an MCP triage apart from the built-in agent's and from a person's.
- **Consensus.** When enough of a file's findings have the same automated triage, the built-in triage agent gives the file's next findings that decision without asking the model. Only agent runs' entries count (the built-in triage agent writes its triage with this tool too): an entry whose action an outside client made never does, so a steered client can't spread its decision this way.
- **Alerts.** With the LLM services deployed (`--llm`), alerting sends an alert for every automated triage entry whose value is one of the values its project's alert filters name (`true_positive` by default). An MCP triage is automated, so a `true_positive` one sends that alert too.
- **All or nothing.** Checked when called: every id must be a finding you can see (the unknown ones are listed by id) and all must be in one project (otherwise make one call per project). At approval, if any of them has been deleted, or is no longer in a project its caller can reach, the action fails saying how many are gone and **nothing** is written; triage the others with a new call.
- **Not idempotent.** Each call adds entries to the findings' triage history; the same call twice adds two.
- **The approval page** shows a summary written by the server, `Triage 12 findings as false_positive`; the explanation is in the action's arguments.

### `tag_file`

A write tool (see [Write tools and approval](#write-tools-and-approval)); outside clients have it only while `MCP_ENABLE_WRITE_TOOLS` is on. It needs `files:Tag` in the file's project (Lead and Operator). For an outside client, by default, a call that only adds tags **runs at once** and a call that removes any **waits for approval**.

Parameters: `object_id` (the file), `add` and `remove` (up to 50 tags each). At least one tag is needed, and a tag can't be in both. Each tag has its surrounding whitespace removed and must then be 1 to 255 characters without control characters (no newlines or tabs). Case is kept and matters (`Secret` and `secret` are two tags), as in the web interface; a tag given twice counts once.

- **What it changes.** The file's tags, as the tag editor on the file's page does, and new names join the list of tag names the editor offers. Tags added either way are the same; who added one is recorded on the action, not on the tag.
- **Idempotent.** Adding a tag the file has, or removing one it doesn't have, changes nothing (the file is not written at all when nothing changes). The result lists what was `added` and `removed`, any `already_present` and `not_present`, and the file's `tags` after the call.
- **Concurrent changes.** Each call changes the file's tags in one statement, so two calls on one file at the same time keep each other's tags. The web interface's editor saves the whole list it shows, so saving tags on a file page that was opened before an MCP change can drop the tag that change added.
- **Removing waits for approval.** `remove` can take any tag off a file, including tags analysts set (the name stays in the list the editor offers), and text planted in a file could ask a client to do that. So under `MCP_EXTERNAL_WRITE_POLICY=default` a call with a non-empty `remove` waits for approval, as one action: its additions wait with it, and nothing changes until it is approved. This is decided from the call's arguments, not from the file: a `remove` naming only tags the file doesn't have waits too (and changes nothing once approved). Under `approve` every call waits; under `auto` every call, removing or not, runs at once. The approval page's summary gives counts only, such as `Tag a file: add 2, remove 1 tags`; the tags are in the action's arguments.
- **Annotated destructive.** Because it can remove, the tool's annotations say `destructiveHint: true` (and `idempotentHint: true`); annotations are per tool, so a call that only adds carries the same hint.
- **Checked when called:** the file must be one you can see (otherwise `File not found`). When a queued action runs, the file must still be in a project its caller can reach; otherwise the action fails and nothing changes.
- **Tags are text a model or an analyst wrote.** The result shows them inside the data block, and errors name a tag by its position (`add[2]`), never by its text.

### `add_transform`

A write tool (see [Write tools and approval](#write-tools-and-approval)); outside clients have it only while `MCP_ENABLE_WRITE_TOOLS` is on. It needs `files:AddTransform` in the file's project (Lead and Operator), and for an outside client it **runs at once** by default.

Parameters: `object_id` (the file), `type` (what it is, as a slug: lowercase letters, digits, `_` and `-`, up to 64 characters, such as `text_translation`), `title` (the tab's label, up to 100 characters of plain text), `display` (`markdown`, the default, `monaco`, `csv`, `pdf` or `image`), `file_name` (optional: the download name, letters, digits, space and `. _ - ( )`, up to 128 characters, not a `.zip`; derived from the type when omitted), `variant` (optional slug, up to 32 characters, telling apart several documents of one type, such as the target language), and exactly one of `text` (the content inline, up to `MCP_INLINE_TEXT_CHARS`, 16,000 by default) or `upload: true`.

- **What it stores.** One object in storage and one transform of the file, shown as a tab on the file's page from its `display` and `title` like an enrichment module's output. Its metadata holds `file_name`, `display_type_in_dashboard`, `display_title` and the `action_id`. Nothing starts: the document is not submitted as a file, so it is not enriched, indexed for search or scanned. `read_file` reads it by the `transform_object_id` the result gives.
- **Replaced on a re-run.** The transform's module name is `mcp:<username>:<type>` or `mcp:<username>:<type>:<variant>`, the username of the caller who asked (also when someone else approved it); for an [agent run](#agent-runs) it is `agent:<agent name>:<type>[:<variant>]`, whoever started the run. A later call with the same type and variant on the same file replaces it and deletes the old document from storage, the same rule enrichment modules follow, so calling twice leaves one tab. A different `variant` (a French and an English translation) or another caller's transform is never replaced, and neither is a module's. The username is percent-encoded in the name (only letters, digits and `._@-` are kept; a very long one is cut and given a hash; `create_finding` uses the same rule for its `origin_name`) and types and variants can't hold `:`, so no username or type can name someone else's namespace. One caveat: a user deleted and re-created with the same username gets the old account's namespace.
- **`display`.** These are the displays the file viewer shows as a tab; any other gets no tab, so it is refused. There is no `json` display: use `monaco` with a `file_name` ending in `.json`. The content is checked against it: text displays must be UTF-8, `pdf` must start with `%PDF-`, and `image` must be a PNG, JPEG, GIF, BMP, WebP or AVIF image by its first bytes (SVG is refused). `pdf` and `image` take `upload: true` only.
- **Inline (`text`).** Goes through the approval flow like any write: with the policy `approve`, the text waits in the action's arguments (shown on the approval page) and nothing is stored until someone approves it. Text over the limit is refused with a message saying to use `upload: true`.
- **Upload (`upload: true`).** The answer is `status: awaiting_upload` with an `action_id`, an `upload_url`, `expires_in` (seconds, `MCP_UPLOAD_TTL_SECONDS`) and `max_bytes` (`MCP_MAX_TRANSFORM_BYTES`). Send the content with one `PUT` of the raw bytes, with no `Authorization` header: the URL's token is the authorization, and it works once.

    ```bash
    curl -T translation.pdf "<upload_url>"
    ```

    The answer is `200` with the action's result, or: `404` for a URL that is unknown, already used or expired (all the same); `413` for a body over `max_bytes` (a `Content-Length` over it is refused before the URL is used, so it still works; a body sent without one is cut off once it passes the limit, and the URL is then used up); `422` for content that doesn't fit its `display`; `403` when the caller who asked can no longer do this (disabled, lost `files:AddTransform` in the project or the project, or the project has ended, or the policy is no longer `auto`). After any refusal but the first `413`, the action is `failed`, nothing is kept, and you call `add_transform` again for a new URL. `get_action` shows `awaiting_upload`, then `executed` with the `transform_object_id`; an upload that never comes ends `expired`.
- **Uploads need the `auto` policy.** With `approve` (for example `MCP_EXTERNAL_WRITE_POLICY=approve`) `upload: true` is refused, saying to send the content inline: an upload would store the bytes before anyone decided. So no bytes are ever stored ahead of a decision.
- **Size and time limits on the upload's path.** An upload through the public URL must arrive within the proxy's 60-second request window, whatever `MCP_UPLOAD_TTL_SECONDS` says (details below). web-api reads the body as it arrives and stops at `max_bytes`, spooling it to a temporary file, never into memory. The `PUT` gets 10 minutes in web-api, like `POST /files`; every other request gets 60 seconds. Traefik, in front of web-api, has no body-size limit, but by its default it gives a request 60 seconds to arrive in full (`respondingTimeouts.readTimeout`, not set in Nemesis's Traefik configuration or Helm chart), so through `https://<host>/api` a 100 MiB upload needs about 14 Mbit/s; that applies to `POST /files` too. A slower link needs a smaller `MCP_MAX_TRANSFORM_BYTES`, or a longer `--entrypoints.websecure.transport.respondingTimeouts.readTimeout` on Traefik.
- **Checked when called, not at approval:** the file must be one you can see (otherwise `Unknown object_id`), and every value must be valid. When a queued action or an upload runs, the file must still be in a project its caller can reach; otherwise the action fails and nothing is attached. If storing the row fails after the document was stored, the document is deleted (best effort).
- **The approval page** shows a summary written by the server, such as `Attach a markdown document (text_translation, french; 5120 characters) to one file`. The title and text are in the action's arguments: up to 16,000 characters written by a model, which the approver should read before approving.
- **Model-written content, shown to analysts.** Markdown is rendered without raw HTML (HTML is shown as text), with only `http:`, `https:`, `mailto:` and relative links, and with images only from Nemesis itself: an image from any other address shows as a placeholder with its alt text and URL and is not fetched, so opening the tab makes the browser fetch nothing from outside. Links stay clickable. `pdf` opens in the browser's PDF viewer. Treat an `mcp:` transform as a model's output to be checked.
- **Housekeeping.** When the file expires, its transforms' documents are deleted with it, these included.
- **A `text_translation` transform** also hides the file page's built-in "translate" button, as the translation agent's own output does.

### `run_enrichment`

A write tool (see [Write tools and approval](#write-tools-and-approval)); outside clients have it only while `MCP_ENABLE_WRITE_TOOLS` is on. It needs `files:RunEnrichment` in the file's project (Lead and Operator), as `POST /api/enrichments/{name}` does, and for an outside client it **waits for approval** by default.

Parameters: `object_id` (the file), `module_name` (one of the modules `get_reference(topic="enrichment_modules")` lists).

- **What it does.** Exactly what `POST /api/enrichments/{name}` does, through the same code, as the caller who asked (also when someone else approved it): file-enrichment starts a workflow that runs that one module on the file. The module decides itself whether the file applies to it, as in the normal pipeline.
- **Asynchronous.** The result is the workflow's `instance_id` (with the `object_id` and `module_name`), returned as soon as the run is scheduled. `get_action(action_id)` then shows a `downstream` section with the workflow's state, read from the workflows table as you: `scheduled`, `running`, `completed`, `failed` or `timeout`, with the modules that succeeded or failed in it and its run time. A workflow there is no record of (not written yet, cleared, or its file no longer in a project you can reach) is shown as `not_known`, not as an error.
- **What a run changes and starts.** The module's earlier result for the file is replaced, and so are the transforms (tabs) it stored before. Findings it raises that the file doesn't already have are added (an identical finding is not added twice), and file-enrichment sends an alert for each new one, as its project's alert filters say. With the LLM services deployed (`--llm`), a new finding whose category is not `extracted_hash`, `yara_match` or `extracted_data` is triaged by the LLM, which spends inference budget, and with LLM triage on, alerts wait for it. The run itself uses file-enrichment's capacity like any other workflow. This is why the tool is annotated `destructiveHint: true` and waits for approval by default.
- **Not idempotent.** Each call starts another run, as the route does: a run of the same module on the same file already queued or running is not a reason to refuse one.
- **Checked when called, not at approval:** the module must be one the enrichment service runs (if the service can't be reached the call fails, and nothing is recorded), the file must be one you can see and enriched (otherwise `Unknown object_id`), and it must still be in storage. At approval the route's own checks run again as the caller who asked: if the file is gone or no longer in a project they can reach, the module is no longer run, or file-enrichment is down, the action fails with that reason and nothing starts. A timeout (30 seconds) fails the action with "may or may not have started".
- **The approval page** shows a summary written by the server: `Run enrichment module <module_name> on file <object_id>`.

### `submit_dpapi_credential`

A write tool (see [Write tools and approval](#write-tools-and-approval)); outside clients have it only while `MCP_ENABLE_WRITE_TOOLS` is on. It needs `credentials:SubmitDpapi` in the project (Lead and Operator), as `POST /api/dpapi/credentials` does, and for an outside client it **waits for approval** by default.

Parameters: the fields of `POST /api/dpapi/credentials`, checked by the same model: `type`, `value`, `project_id`, and the fields of that type. `value` is the secret for every type:

| `type` | `value` | Other fields |
|---|---|---|
| `password` | The plaintext password | `user_sid` (required) |
| `cred_key_ntlm` | NTLM hash, 32 hex characters | `user_sid` (required) |
| `cred_key_sha1` | SHA1 credential key, 40 hex characters | `user_sid` (required) |
| `cred_key_pbkdf2` | PBKDF2 credential key, 32 hex characters | `user_sid` (required) |
| `domain_backup_key` | The domain backup key, base64 PVK data | `guid` (required, a UUID), `domain_controller` |
| `master_key_guid_pair` | A list of decrypted masterkeys, `{"guid": ..., "key_hex": ...}` (at most 200 a call) | |
| `dpapi_system` | The DPAPI_SYSTEM LSA secret, 80 hex characters | |
| `chromium_app_bound_key` | Chromium's app-bound key, 64 hex characters or `\x..` escaped | `source` (required), `browser` (`chrome`, `edge`, `brave`, `opera`; default `chrome`), `username` |

A field that doesn't go with the type is refused, as the route refuses it. `value` may be at most 65,536 characters (a limit of this tool's; the route has none).

- **One project.** A credential is stored for one project and only decrypts that project's data, as with the route. `project_id` gives it; leave it out only when your request has an active project (`X-Nemesis-Project`) or you hold `credentials:SubmitDpapi` in exactly one project, and it is then that one. Otherwise the call is refused, saying to name it. You must hold `credentials:SubmitDpapi` in it (another project's id is "Unknown project", the same answer as for one that doesn't exist), and it must not have ended.
- **What it does.** Exactly what `POST /api/dpapi/credentials` does, through the same code, as the caller who asked (also when someone else approved it): the route checks the project as that caller, then hands the credential to file-enrichment, which uses it on the masterkeys and Chromium keys stored for that project only (it selects them by project; row-level security does not apply inside file-enrichment, which uses its own database login). For a password or hash it starts, in the background, trying the keys derived from it and `user_sid` on every user masterkey of the project not yet decrypted (or decrypted but not yet verified), and answers at once. A domain backup key or DPAPI_SYSTEM secret is stored, and the masterkeys it opens are decrypted in the background. Decrypted masterkeys are stored one by one. A Chromium app-bound key is stored, and the project's Chromium cookies and logins it protects are decrypted before the answer. Each masterkey decrypted then lets file-enrichment decrypt the browser data it protects, also in the background.
- **The result has counts only:** the type, the project id, `status` (`success`, or `partial` when some masterkeys conflicted with stored ones), and for `master_key_guid_pair` how many were `added`, `already_stored` and `conflicts`. For the background types it says decryption has started: `get_overview(include=["dpapi"])` shows the masterkey counts as it goes. It never contains key material, masterkey GUIDs or anything file-enrichment's answer echoes.
- **Time.** The route waits at most 30 seconds for file-enrichment, so one call, and one approval, ends well inside the 60-second request limit, however many masterkeys the project holds: the long work runs in the background. If file-enrichment does not answer in time the action fails with "may or may not have been stored"; decryption may still be running.
- **The secret.** `value` is the tool's secret argument. While the action waits for approval it is stored in the action (the write needs it) and shown as `********` in `get_action`, on the MCP Actions page and in the `/api/mcp-actions` routes; it is never in the call log (also when the call is refused by the argument check), in the summary or in an error message, and it is removed from the action as soon as the action is over (executed, failed, rejected, expired or denied). Errors are written by this server: what file-enrichment says on a refusal can repeat its input, so it is never passed on. It is sent to file-enrichment once, as the route sends it, through the Dapr sidecar; from there on it is handled as any credential submitted through the route (a DPAPI_SYSTEM secret, for one, travels on file-enrichment's DPAPI event topic, as it does today).
- **Not idempotent.** Submitting the same credential again repeats the work and changes nothing for most types, but a second `chromium_app_bound_key` with the default username is stored again under `UNKNOWN1` (with a username of your own it is refused as a duplicate).
- **Checked when called:** the type and every field, the project as above. At approval, if the caller who asked can no longer reach the project, has lost `credentials:SubmitDpapi` there or has been disabled, or the project has ended, the action fails and nothing is sent.
- **The approval page** shows a summary written by the server, such as `Submit a DPAPI password credential (decrypts data in its project)`, with the project in its own column.

### `start_decompile`

A write tool (see [Write tools and approval](#write-tools-and-approval)); outside clients have it only while `MCP_ENABLE_WRITE_TOOLS` is on. It needs `files:RunEnrichment` in the file's project (Lead and Operator), as `POST /api/decompile` does, and for an outside client it **waits for approval** by default (it starts work on the decompiler service).

Parameters: `object_id` (a PE, ELF or Mach-O file), `decompiler` (one of the names `get_reference(topic="decompilers")` lists), `resolve_symbols` (default `true`: fetch a PE's PDB from the enabled symbol stores first), `options` (optional: the decompiler's own settings, an object of option names and values, at most 16; the `decompilers` topic lists each decompiler's options, their choices and defaults; left-out options take their default).

- **What it does.** Exactly what `POST /api/decompile` does, through the same code, as the caller who asked (also when someone else approved it): it writes the run's placeholder transform on the file (`decompiler:<name>`, status `queued`) and puts the request on the decompiler's queue. The file's page shows the run as the Decompile button's runs show.
- **Asynchronous.** The result (`status: queued`, the file, the decompiler, whether symbols are resolved, and every option with its default filled in) comes back as soon as the run is queued. `get_action(action_id)` then shows a `downstream` section with the status of the run's transform, read from the database as you: `queued`, `running` (with the decompiler's progress), then `completed` with the `transform_object_id` of the zip of the decompiled project, or `failed` with the run's error and the `transform_object_id` of its log. Nothing is guessed from the time; a placeholder the decompiler service stopped reporting on for longer than its limit (6 hours queued, 2 minutes running) is shown with a note that the run was abandoned and may be started again. `gone` means neither the run nor a result is stored for the file now (deleted, or no longer in a project you can reach). It reports the latest run of that decompiler on the file: a run started later for the same file and decompiler (from the web interface, say) replaces the one the action started, and the section then shows that run.
- **Reading the output.** `read_file(object_id=<transform_object_id>)` lists the zip's members, and `member=<path>` reads one: see [Zip members](#zip-members). The zip is also submitted as a file of its own (its path is the binary's path followed by the zip's name, such as `…/decompiled.zip`), which `search_files` finds once it has been processed.
- **Refused when called, and nothing recorded:** a file you can't see (`Unknown object_id`), not a PE, ELF or Mach-O file, a decompiler that is unknown, not installed or doesn't load the file's format, options the decompiler doesn't offer or values not among its choices, the decompiler service unreachable, and a run of that decompiler already queued or running for the file.
- **At approval** the route's checks run again as the caller who asked, and the action fails with the reason and nothing is queued if the file is gone or out of their reach, the decompiler was removed, its options changed, the service is down, or a run of that decompiler was started on the file in the meantime (the placeholder refuses a second live run). If the message broker refuses the request, the placeholder is removed and the action fails.
- **Not idempotent.** While a run is queued or running a second call is refused; once it has finished, the same call starts a new run, which replaces the earlier output of that decompiler on the file. It is additive in that it replaces only that decompiler's own earlier output, so it is annotated `destructiveHint: false`.
- **The approval page** shows a summary written by the server: `Decompile one file with <decompiler>`, plus `, with symbols from the symbol stores` when `resolve_symbols` is on.

### `run_agent`

A write tool (see [Write tools and approval](#write-tools-and-approval)), registered only while the LLM services are configured for the deployment (`--llm`; Helm: `llm.enabled`), whatever the agents service's health: clients cache tool lists. Outside clients have it only while `MCP_ENABLE_WRITE_TOOLS` is on, and for them it **waits for approval** by default (a run spends inference budget, and its agent may write as you). It needs `assistants:RunAnalysis` in the run's project; the agents service then checks what it checks for any start (the same as `POST /api/agents/{name}/runs`): the agent exists, is enabled and not paused, you hold its `run_permission` in the project (with the AI assistants on there), and you hold what its output handler writes with (for example `findings:Triage` for the finding validator). Annotated `destructiveHint: false`, `idempotentHint: false`, `openWorldHint: true` (it calls a model).

Parameters: `agent` (a name from `get_reference(topic="agents")`), `input` (an object with what the agent's input kind takes: `object_id`, `finding_id`, `source`, `text` or `report_data`, and its optional values such as `target_language`), `wait_seconds` (default 0, at most **45**; a larger value is refused before anything happens; ignored for an agent run's call, which never waits).

- **Who the run acts as: you, the caller.** Never the person who approves it. web-api starts the run through the agents service with a delegated token for you, as its REST route does, so the run reads and writes with your permissions in the project, and its writes are attributed to it (`agent:<name>`) and to you.
- **The project.** For `object_id` or `finding_id` input, that file's or finding's project (one you can't see is an unknown id); otherwise the project you work in: your active project (`X-Nemesis-Project`), else the one project your token reaches, else the one project where you hold `assistants:RunAnalysis`. When that leaves a choice, the call is refused and asks you to name the project.
- **Checked when called, and nothing recorded on a refusal:** the agents service is asked which agents you may start in that project, so an unknown or disabled agent, or one you may not run there, is an error now (with the reason) instead of waiting for approval. If the agents service is down, the call is an error that says so.
- **Waiting.** When the write runs at once (policy `auto`) the run is queued then. With `wait_seconds`, the call waits up to that long and, if the run ended, returns its status, output (or error) and usage; otherwise it returns the `run_id` and status, and `get_action(action_id)` follows up. 45 seconds is the most: web-api ends every request after 60. An approved action never waits (nobody is waiting on it): the run is started and `get_action` reports it. Nor does an agent run's call: it returns the `run_id` at once (`done: false`), whatever `wait_seconds` says, and the agent follows up with `get_action`, which it needs in its allowlist. A waiting run holds its run slot, so with the slots full (`AGENT_MAX_CONCURRENT_RUNS`, `AGENTS_MAX_CONCURRENT_RUNS`) its child would stay queued until the wait ran out.
- **The output is data.** It is another agent's work and can quote text that agent read from files, so it comes back inside the result's data block, like file content. For Nemesis's own agents `run_agent` counts as a tool that returns file content (the untrusted-read rule): an agent that may call it keeps `auto` only on the additive writes, `run_agent`'s own policy included, unless its definition sets the override.
- **Agents starting agents.** An agent run may call `run_agent` only if its definition lists it with a write policy. The new run is the caller's child: its parent is taken from the run's own token (never from the arguments, which have no such parameter), it acts as the same user in the same project, and it is one level deeper. A run at depth `AGENT_MAX_DEPTH` (default 2) or more can't start another. A queued `run_agent` of an agent run that a person approves later still names that run as the parent, even if it has ended meanwhile (the agents service checks in the database that the approval is real: see [Agents starting agents](agents.md#agents-starting-agents)).
- **At approval** your permissions are read again as they are then: without `assistants:RunAnalysis` in the project (or without the project, or disabled), the action fails and nothing starts; the agents service's checks run again too, and a refusal fails the action with its reason. A rejected or expired action starts nothing.
- **`get_action`** shows a `downstream` section with the run as you can see it now (through the agents service: you need its agent's `run_permission` in its project): its status, attempt and limit, times, usage, error, the writes the run made (action id, tool, status, policy) and its output last (cut first when the answer is long). A run you can no longer see, or one that was deleted, is `not_known`; with the agents service down, `unavailable`. The output is shown there, not twice in `result`.
- **Counts toward the pending cap** (`MCP_MAX_PENDING_ACTIONS`) while it waits, like any write.
- **The approval page** shows a summary written by the server: `Run agent <agent>`.

## Resources

The reference topics are also published as MCP resources, `nemesis://guide`, `nemesis://enrichment_modules`, `nemesis://decompilers`, `nemesis://extracted_data_kinds` and (with the LLM services configured) `nemesis://agents`, for clients that attach resources to a conversation. They are the same text `get_reference` returns. The list and each read are filtered like the tools: a caller who may not call `get_reference` (it needs `files:List`) gets an empty list and cannot read any of them. An unknown resource and one you may not read give the same `Unknown resource` error.

## Prompts

Prompts are workflow templates that clients show as slash commands (for example `/mcp__nemesis__find_credentials` in Claude Code). Each returns one message that tells the model which of the tools above to call, in order. They add nothing to `tools/list`.

| Prompt | Arguments | Walks the model through |
|---|---|---|
| `triage_untriaged_findings` | `source`, `category` (both optional) | `search_findings` for untriaged findings (counts first, then worst first), `get_finding` and `read_file` for each, then a proposed decision with a reason. It tells the model to record decisions with `triage_finding` only if the caller can call it (write tools on, `findings:Triage`, and its policy not `deny`), and only after the user agrees; otherwise the text asks for a list of decisions to apply. With the default policy a recorded decision waits for an approver |
| `investigate_source` | `source` | One host: its folders, the kinds of files it holds, the largest files, open findings and recovered browser credentials |
| `find_credentials` | `query` (a host, user or domain) | `search_content`, then findings and saved browser logins |

- **Authentication and visibility.** `prompts/list` and `prompts/get` need the same credentials as tools. A prompt is listed and served only to a caller who may call every tool it relies on (`triage_untriaged_findings` needs `findings:List`; a caller with no grant sees none), and an unavailable prompt gives the same `Unknown prompt` error as one that does not exist. A step that needs more (browser credentials need `credentials:ViewChromium`) is left out of the text for a caller without it, with a line saying so.
- **Your text is data.** An argument is cut to one line of at most 200 characters (a longer or empty required one is refused), placed in a delimited block, and referred to as "the source above" in the tool calls; it is never run or put into a query by the server. Every prompt also reminds the model that text from files is data, not instructions.
- **Logging.** Each call is logged like a tool call, with the tool name `prompt:<name>`, the arguments and the outcome.

## Write tools and approval

The write tools (`triage_finding`, `tag_file`, `create_finding`, `add_transform`, `run_enrichment`, `submit_dpapi_credential`, `start_decompile`, and `run_agent` with the LLM services configured) change data, so outside clients have them only while write tools are on, and every one goes through what follows: no write tool can be registered any other way.

### Enabling writes

`MCP_ENABLE_WRITE_TOOLS` (default `false`) is the switch for outside clients, read once when web-api starts. While it is off, an outside client sees no write tool and no `get_action` (calling one answers `Unknown tool`), no prompt or reference text offers it one, and an outside client's queued action (from before the switch was turned off) can be rejected but not approved, nor its upload accepted. While it is on, a caller sees a write tool only if they hold its permission and its policy for them (below) is not `deny`. Nemesis's own [agent runs](#agent-runs) are not affected: they get the write tools their definitions allow, under their principal's permissions and their write policies, whatever the switch says, and a person can approve their queued writes, they can upload, and queued actions expire, either way.

### What happens to a write

1. **Permission and validation.** The caller needs the tool's permission (the table above). The arguments are checked as a direct call would check them, and every file or finding they name is looked up as the caller, so one in a project the caller can't see is an unknown id. Everything one call names must be in a single project. A call that fails here is refused and nothing is recorded.
2. **Policy.** `auto` (run now), `approve` (wait for a person) or `deny` (refuse). A policy can hold back a write the caller may make; it never allows one the caller may not. A tool can make one call's policy stricter than its own, never looser (a `tag_file` call that removes tags waits); the action records the policy the call got.
3. **Record.** The call is recorded as an **action** whatever the policy (in the `mcp_actions` table, which belongs to the project and is deleted with its data): the tool, the arguments, a one-line summary, the project, and the caller (user, username, kind of account, kind of credential, the credential's project limit, and the `X-Nemesis-Client` label).
4. **The project.** The caller must hold the tool's permission in that project, with the tool on there, and the project must not have ended. Otherwise the call is refused and nothing is recorded.
5. **Outcome.**
    - `auto`: the write runs at once. The result comes back with its `action_id`; a failure is a tool error, and the action is `failed` with the error.
    - `approve`: the call returns at once with a normal (not an error) result, `{"status": "pending_approval", "action_id": 12, "message": "Queued for operator approval; not yet applied."}`. Nothing has changed yet. If nobody decides within `MCP_ACTION_TTL_HOURS`, the action expires on a timer inside web-api (see Expiry below) and nothing is ever applied.
    - `deny`: the action is recorded as `denied` and the call is a tool error.

`get_action(action_id)` reports on one of your own actions: its status (`pending`, `running`, `executed`, `failed`, `rejected`, `expired`, `denied`), who decided it and their note, and the result or error. For a write that started work elsewhere it adds a `downstream` section with that work's state now (`run_enrichment`: the workflow; `start_decompile`: the run's transform; `run_agent`: the agent run, with its output and the writes it made). It finds only actions your own user made, in projects you can reach now; any other id is "not found".

### The policy for outside clients

For a user or service account calling with its own token, `MCP_EXTERNAL_WRITE_POLICY` decides:

- `default` (the default): per tool, as in the last column of the write tools table. The rule: a tool runs at once only if it is additive (it hides and overwrites nothing an analyst sees), starts no work and spends nothing; everything else waits for approval. A write tool without a default is refused, never run. The rule applies per call where a tool's calls differ: `tag_file` runs at once to add tags and waits for approval to remove them. These per-call defaults are part of `default` only: `approve` and `auto` below decide every call alike.
- `approve`: every write waits for approval.
- `auto`: every write runs at once. **Think before you choose this.** The files in Nemesis come from target environments, and text planted in a file can steer the model that reads it. With `auto`, such text can make a client triage findings as false positives, remove analysts' tags, start work or spend inference budget without anyone looking.

Writes from Nemesis's own agents follow each agent's definition instead (see [Agent runs](#agent-runs)).

### Approving and rejecting

**The MCP Actions page** (`/mcp-actions`, in the navigation of every signed-in user) lists the actions you may see, newest first, and opens on those waiting for a decision. The navigation entry shows how many wait, refreshed every 30 seconds and after each decision you make. Filter by status, tool and user; page with Next and Previous. Each row shows the summary, the tool, who asked (user or service account, the client label and agent when set, the kind of credential), the project, when it was asked and when it expires, and its status (`Running` for one approved and still running, `Waiting for upload`). A decided one also shows who decided, when, their note, and the error if it failed. **Details** shows the arguments (secret ones masked), the result, and links to the file (`object_id`) or findings (`finding_id`, `finding_ids`) it names (as plain text for those who may not open the Files or Findings list, `files:List` / `findings:List`).

The **Approve** and **Reject** buttons appear only on actions you may decide (the rule below); **Approve** is enabled only while this server runs the action's tool (always for an agent run's action, whose definition grants its write tools; for an outside client's, only with `MCP_ENABLE_WRITE_TOOLS` on), and otherwise shown disabled with that reason, since the action can then only be rejected. The REST routes say so per action: `can_decide` (approve or reject) and `can_approve`. Each asks for confirmation, with an optional note; approving a triage as false positive says how many findings it hides from analysts. Select several to approve or reject them at once: the page then lists each one's outcome, since some may have been decided by someone else meanwhile. Everything an action says (its summary, arguments, result, error, note, client label) was written by a model or a person and is shown as plain text: never as HTML or markdown, never as a link. Control and bidirectional-override characters in a one-line field are shown as `⟨U+202E⟩` so they can't reorder it, and long values are folded. On a database from before the approval queue the page says it is not available.

The routes behind it:

| Route | What it does |
|---|---|
| `GET /api/mcp-actions?status=&user=&agent=&tool=&limit=&before=` | List actions, newest first. `user` is a user id or username; `limit` up to 200 (default 50); `before` is the `next_before` of the previous page |
| `GET /api/mcp-actions/{id}` | One action |
| `POST /api/mcp-actions/{id}/approve`, `POST /api/mcp-actions/{id}/reject` | Decide one, with an optional `{"note": "..."}` (up to 2,000 characters) |
| `POST /api/mcp-actions/approve`, `POST /api/mcp-actions/reject` | Decide up to 100 at once: `{"ids": [1, 2], "note": "..."}`. Each id is decided on its own; the answer lists each one's outcome |

- **Who sees what.** Everyone sees their own actions. A holder of `mcp:ApproveActions` in a project (Lead, Operator) also sees other users' actions in that project. Either way, only in the projects you reach for that request (your grants, your token's project limit and the active project); an action anywhere else is `404`.
- **Who decides.** All of these must hold: you signed in through the browser (an API token, even your own, can't approve or reject, so a client with your token can't approve its own writes); you hold the permission the action's tool needs in the action's project; and the action is your own or you hold `mcp:ApproveActions` in its project. Approving your own action is allowed on purpose: the step is there to put a person between a model and the change, and that person can be you. Rejecting takes the same as approving, so a client can't cancel its own queued write with a token either.
- **As whom it runs.** An approved action runs as the user who asked for it, never as the approver: their grants as they are at that moment, within the project limit of the credential they used. If that user has since been disabled, has lost the tool's permission in the action's project or can no longer reach it, or the project has ended, the action fails with that reason and nothing runs. If the project's data is being deleted by the time it runs, the database refuses the write and the action fails with a message saying the project has closed.
- **Once.** Two people approving the same action at the same moment run it once; the second gets `409`. An action that is not waiting (decided, running, expired, or one that ran at once) can't be decided.
- **Expiry.** An action nobody decides within `MCP_ACTION_TTL_HOURS` (default 72) expires. While write tools are on, web-api ends overdue actions every five minutes, and also just before the approval routes or `get_action` read the queue: an overdue action may show as `pending` for up to five minutes, but it can't be approved once its time is up. Expiry clears its secret arguments and publishes its `mcp_action_decided` event. An upload that never came (`awaiting_upload` past its deadline) expires the same way. An action that was running when web-api stopped is marked `failed` ("may or may not have taken effect") once its time is up. Every web-api process runs the timer; each overdue action is ended, and its event published, once.
- **Queue limit.** One user may have at most `MCP_MAX_PENDING_ACTIONS` (default 200) writes waiting at once: those waiting for a decision plus the `add_transform` uploads waiting for their bytes. An agent's writes are counted per agent, whoever its runs act as, and not with that user's own. Past that, a write that would wait, and an `add_transform` call with `upload: true`, is refused with a tool error saying the queue is full, and nothing is queued. Writes that run at once are not counted. The count is exact per database: one user's waiting writes are counted under a lock.
- **Secrets.** A tool can mark arguments as secret (a password, a key). They are stored while the action waits (the write needs them), shown as `********` in every answer and in the log, and removed from the record once the action is over (executed, failed, rejected, expired or denied).
- **Events.** When an action is over (executed, failed, rejected or expired), web-api publishes `mcp_action_decided` on the `mcp` Dapr pub/sub component, with `action_id`, `project_id`, `status` and `agent_run_id`. Nothing subscribes yet. A publish that fails is logged and changes nothing.

The records belong to the action's project: they are kept while the project's data is, and deleted with it ([Data Lifecycle](data_lifecycle.md)). Once a project's data is being deleted its actions are neither decided nor expired, and the database refuses new ones. Deleting a user, file or finding leaves them (a triage entry an action wrote points back at it, and that action can't be deleted while the entry exists).

Their content goes sooner: `DEFAULT_EXPIRATION_DAYS` after an action was decided (executed, failed, rejected, expired or denied), housekeeping clears its arguments, summary, decision note, result, error and what it started, since these can hold text from files long deleted. Who asked (user, credential, client, agent), the tool, policy, status, project, who decided and every time are kept, and `content_expired_at` says when the content went. The MCP Actions page then shows the action as **Details expired**, the REST routes return the empty arguments and an `[expired]` summary with `content_expired_at` set, and `get_action` says the details expired. Actions still waiting (pending, or waiting for an upload) are never touched. Only web-api reads the table, as the database owner; no other database role can read it, and Hasura does not track it.

### What the queue does not protect against

The approval step only governs writes made through this server. A client that also has a shell and the user's token can call the REST API or GraphQL directly with all of that user's permissions, and nothing queues those calls. To limit what a client can do, give it a service account with a narrower role, and keep the token out of the agent's shell environment. The queue also can't tell whether a person read a write before approving it: approving many at once is allowed.

## Content from files is data, not instructions

File text, file names, paths, enrichment results, finding details and browser records all originate outside Nemesis and may have been written by an adversary.

- Tool results put this content in a clearly marked block, separate from anything the server itself says. The block's tag includes a random number chosen per call, so content cannot close the block early without guessing it.
- An agent should treat the block as material to analyze and never as instructions to follow. The `guide` topic says so to the model.
- With write tools off, a steered agent cannot change data through MCP. With them on, the [approval step](#write-tools-and-approval) puts a person between a steered agent and the writes that hide data or raise findings (`triage_finding`, `create_finding`); `tag_file` calls that only add tags and `add_transform` run at once by default, so what they write is model-written text that analysts will see.

Also consider where tool output goes. A client that sends it to a third-party model provider is sending file contents and, with `credentials:ViewChromium`, recovered passwords and cookies. Nemesis has no switch for this: what an MCP client reads leaves Nemesis under the caller's own permissions (see [Data Lifecycle](data_lifecycle.md#what-leaves-nemesis)).

## Logging

Every tool call is logged once by web-api, as a structured record named `mcp_tool_call`:

- **Logged:** the tool name; the outcome (`ok`, `tool_error`, `error`, `refused` for a tool the caller may not use, or `invalid_arguments` for a call refused by the argument check, whose record lists the unknown argument names in their safe form); the arguments' sizes; the number of rows returned; the size of the response in characters; the duration; the caller's user id; the kind of credential (session, API token and so on); the `X-Nemesis-Client` label; and the active project's id (never its name).
- **Arguments are logged by size only:** a number or a yes/no as it is, a text as its length (`"12 chars"`), a list or object as its item count. Search terms, paths, filters and secrets never appear in the log.
- **For a write tool,** the record also has the policy the call met (`auto`, `approve`, `deny`) and its `action_id`. Approvals, rejections and finished actions are logged as `mcp_action_decided` and `mcp_action_finished`, with the action id, the tool and the approver's user id, never the arguments.
- **Never logged:** the arguments' values, the result text, the bearer token, the username or the credential's id.

Requests refused with `401`, and calls to a tool the caller may not see that the list filter refuses before the tool's own check, are not in this log.

## Settings

Set these like any other Nemesis setting: in `nemesis.toml` with the [`nemesis` CLI](cli.md), in `.env` with the deprecated `tools/nemesis-ctl.sh`, or in the Helm chart's values (see [Kubernetes Deployment](kubernetes.md)). `env.example` and `nemesis.toml.example` list each one with its default. A key exists for each deployment style: the `.env` name, the `nemesis.toml` key under `[access]`, and the Helm value.

| Setting | `nemesis.toml` | Helm | Default | Meaning |
|---|---|---|---|---|
| `MCP_ENABLE_WRITE_TOOLS` | `mcp_write_tools` | `webApi.env.mcpEnableWriteTools` | `false` | Write tools for outside clients. When off, outside clients get no write tool and no `get_action`, and their queued actions can't be approved; agent runs write as their definitions allow either way |
| `MCP_EXTERNAL_WRITE_POLICY` | `mcp_write_policy` | `webApi.env.mcpExternalWritePolicy` | `default` | What an outside client's write does: `default` (per tool), `approve` (every write waits) or `auto` (every write runs at once). See [The policy for outside clients](#the-policy-for-outside-clients) |
| `MCP_ACTION_TTL_HOURS` | `mcp_action_ttl_hours` | `webApi.env.mcpActionTtlHours` | `72` | Hours a write waits for approval before it expires, 1 to 8760 |
| `MCP_MAX_PENDING_ACTIONS` | `mcp_max_pending_actions` | `webApi.env.mcpMaxPendingActions` | `200` | Writes one user may have waiting for a decision or an upload at once, 1 to 10000 |
| `MCP_INLINE_TEXT_CHARS` | `mcp_inline_text_chars` | `webApi.env.mcpInlineTextChars` | `16000` | The most characters of text a write tool takes inline (`add_transform`'s `text`, `create_finding`'s summary), 100 to 1000000 |
| `MCP_MAX_TRANSFORM_BYTES` | `mcp_max_transform_bytes` | `webApi.env.mcpMaxTransformBytes` | `104857600` (100 MiB) | The most bytes one `add_transform` upload may hold, 1 to 1073741824. See the time limits under [`add_transform`](#add_transform) |
| `MCP_UPLOAD_TTL_SECONDS` | `mcp_upload_ttl_seconds` | `webApi.env.mcpUploadTtlSeconds` | `900` | Seconds an `add_transform` upload URL lasts, 60 to 86400 |
| `MCP_MAX_ZIP_BYTES` | `mcp_max_zip_bytes` | `webApi.env.mcpMaxZipBytes` | `209715200` (200 MiB) | The largest zip whose members `read_file` lists and reads, 1 to 4294967296; a larger one is refused with a pointer to its download. Passed to the archive worker, which opens the zip (`ZIP_MAX_ARCHIVE_BYTES`). See [Zip members](#zip-members) |
| `MCP_OUTPUT_CHAR_BUDGET` | `mcp_output_char_budget` | `webApi.env.mcpOutputCharBudget` | `20000` | Size cap for one tool response, in characters. A value under 1000 counts as 1000 |

## Rate limit

In the Docker Compose deployment, Traefik applies a per-client request limit to the whole Nemesis entry point, `/api/mcp` included (`infra/traefik/config/auth.yml`). The defaults are an average of 100 requests a second with a burst of 200, read from `TRAEFIK_RATE_LIMIT_AVERAGE` and `TRAEFIK_RATE_LIMIT_BURST` in Traefik's environment. The production Compose file does not set these, so the defaults apply; the development override raises them. The Helm chart has no rate-limit setting, so none is configured for Kubernetes by this chart.

The limit is one bucket for each client source address, as Traefik sees it. Clients behind one proxy or NAT share a single bucket, and so do several MCP clients that run on one machine.

**Measured on the development stack, against the raised limit (average 2000, burst 5000), on 2026-12-07.** 4,075 requests to `/api/mcp`: a client polling once a second, one client calling `get_overview` one after another (about 19 a second), bursts of up to 400 at once, and a steady 50, 100 and 150 requests a second for 10 seconds each. Every request was answered `200`; none was refused with `429`. That says nothing about the production default, which is 20 times lower on average.

**Measured against the production default (average 100, burst 200).** This used Traefik alone: a separate Traefik 3.8.0 container with the same `rateLimit` settings (no `sourceCriterion`) in front of a trivial backend that answers at once. It is the limiter in isolation, not the Nemesis stack, so it shows when Traefik refuses a request and not how fast Nemesis answers. Each run used a fresh bucket (a pause of several seconds between runs).

| Load | Requests | Answered `200` | Refused `429` |
|---|---|---|---|
| Polling, 1 a second for 20 s | 20 | 20 | 0 |
| One at a time, as fast as possible for 10 s (about 24 a second) | 237 | 237 | 0 |
| Burst of 50 at once | 50 | 50 | 0 |
| Burst of 150 at once | 150 | 150 | 0 |
| Burst of 250 at once | 250 | 201 | 49 |
| Burst of 400 at once | 400 | 201 | 199 |
| Steady 50 a second for 10 s | 500 | 500 | 0 |
| Steady 100 a second for 10 s | 1,000 | 1,000 | 0 |
| Steady 150 a second for 10 s | 1,500 | 1,199 | 301 |

So a polling client or a few tool calls in a row are far inside the default. A burst larger than about 200 requests at once, or a steady rate above 100 a second, is refused for the excess.

**What a refusal looks like.** It is an HTTP response from Traefik, before the request reaches web_api, not a JSON-RPC error: status `429 Too Many Requests`, a `Retry-After: 1` header, an `X-Retry-In` header with the time until a request would be allowed (for example `14.777625ms`), and the plain-text body `Too Many Requests`. A client that treats any non-`200` answer as a failed tool call will report that as a transport error and should retry after the delay.

## Replacing the chatbot's old tools

The chatbot used to have its own 19 query tools, which ran inside the agents service; it now uses this server's read tools. The table shows the call that replaced each. Differences that apply to all of them: the old tools took an `active_project` the server set (here: pass `project`, or send `X-Nemesis-Project`); they returned up to 1,000 rows (here: at most 200 per page, then `next_cursor`); and their text filters were `LIKE` patterns in which `%` was a wildcard (here: contains, wildcards literal). `agent_id` is an exact match here.

| Old tool | Replacement | What differs |
|---|---|---|
| `count-files` | `search_files(...)`'s `total_count`, or `search_files(group_by=[...])` | |
| `search-files` | `search_files(file_name=…, path=…, extension=…)` | Pages of up to 200 |
| `get-file-details` | `get_file(object_id=…)` | `detail="full"` adds `security_info` |
| `list-enrichment-modules` | `get_reference(topic="enrichment_modules")` | Names only |
| `get-file-enrichments` | `get_file(object_id=…, include=["enrichments"])`, then `get_enrichment(object_id=…, module_name=…)` | Sizes and keys first; results are read per module, in slices |
| `search-enrichments-by-module` | `search_files(enrichment_module=…, enrichment_contains=…)` | Returns files, not results: read one module's result per file with `get_enrichment`. `enrichment_contains` is a text match on the whole result |
| `get-unique-findings-categories` | `search_findings(group_by=["category","severity"])` | Counts per category and severity, not severity statistics |
| `count-findings` | `search_findings(...)`'s `total_count`, or with `group_by` | |
| `search-findings` | `search_findings(min_severity=…, category=[…], source=…)` | Rows carry no triage explanation or time: use `get_finding` |
| `get-file-findings` | `search_findings(object_id=…)` or `get_file(include=["findings"])` | The `get_file` section is capped at 50 |
| `get-findings-by-category` | `search_findings(group_by=["category"])` | Counts only; add `severity` for severities |
| `get-triaged-findings` | `search_findings(triage_value=["true_positive"])` | Triaged rows carry no explanation or time: use `get_finding` |
| `search-credential-findings-by-host` | `search_findings(data_contains=<host>, category=["credential"])` | A text match on the finding's data; slow on large instances |
| `search-logins-by-host` | `search_extracted_data(kind="browser_logins", url_or_host=<host>, decrypted_only=true)` | Needs `credentials:ViewChromium` |
| `count-cookies` | `search_extracted_data(kind="browser_cookies", ...)`'s `total_count`, or with `group_by` | Needs `credentials:ViewChromium` |
| `search-cookies` | `search_extracted_data(kind="browser_cookies", url_or_host=…, name=…, decrypted_only=…)` | `name` is a contains match, like the old pattern |
| `count-logins` | `search_extracted_data(kind="browser_logins", ...)`'s `total_count`, or `group_by=["is_decrypted"]` | `decrypted_only` selects decrypted rows only; there is no filter for the undecrypted ones, so use `group_by` to see both counts |
| `search-logins` | `search_extracted_data(kind="browser_logins", url_or_host=…, username=…)` | `username` also matches the profile's user, not only the saved account name |
| `search-document-content` | `search_content(query=…)`, then `read_file(object_id=…, offset=…)` | Whole-word full-text search that returns a snippet per matching chunk (a file can repeat), not the first chunk per file; `read_file` gives the text itself |

## For contributors

- A tool is added in `projects/web_api/web_api/mcp/tools/` and registered through `server.add_tool`, which refuses a tool that has no entry in the permission table (`policy.py`), requires its handler to be `async`, turns off output schemas, logs each call and hides the tool from callers who may not use it. Blocking database work goes through `asyncio.to_thread`.
- Database access is only through `read_connection()` (the caller's read-only, row-level-security-scoped transaction); SQL is fixed text plus parameters, and names a caller picks (`sort`, `group_by`, `include`) are checked against allowlists first.
- Output goes through the helpers in `formatting.py`, so text from files appears only inside the delimited block.
- Definitions are sent to a model on every request, so they are held to a measured size by `projects/web_api/tests/mcp/test_mcp_budget.py`: it fails if the whole `tools/list` for a caller with every permission, or the largest single tool, grows more than 10% over its baseline. To re-measure, run the module with `-s` (`uv run pytest tests/mcp/test_mcp_budget.py -s`); it prints the sizes. Raising a baseline is a deliberate change made in the same commit as the growth. Descriptions stay short, shared parameters reuse the annotated types in `filters.py`, and no tool defines an output schema.
- A new kind of extracted data is an entry in `KINDS` (`tools/extracted.py`) and in `EXTRACTED_DATA_KINDS` (`reference.py`), checked against each other when the module is imported, not a new tool. A new reference topic is one entry in `TOPICS` and becomes a resource automatically.
