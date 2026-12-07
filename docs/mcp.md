# MCP Server

!!! warning "Planned, not yet available"
    This page describes the MCP server as it is designed in `plans/mcp_rewrite.md`. None of it has shipped. Today there is no MCP endpoint for outside clients (see [authentication.md](./authentication.md#agents)), and the chatbot uses its own internal query tools. Tool names, parameters and settings may change before release. The **Phase** column in the tables below says in which stage of the plan each piece arrives.

Nemesis serves a [Model Context Protocol](https://modelcontextprotocol.io) server so that an AI client (Claude Code, Claude Desktop, or an agent you wrote) can search, read and annotate the data in Nemesis. It is part of `web_api`, so it is always on and does not need the `--llm` profile.

- [Connecting](#connecting)
- [What a client can see and do](#what-a-client-can-see-and-do)
- [Tools](#tools)
- [How the tools behave](#how-the-tools-behave)
- [Write tools and approval](#write-tools-and-approval)
- [The SQL tool](#the-sql-tool)
- [Content from files is data, not instructions](#content-from-files-is-data-not-instructions)
- [Settings](#settings)

## Connecting

The endpoint is `https://<your Nemesis host>/api/mcp`, over Streamable HTTP. Every request needs a bearer token; there is no anonymous access.

**Get a token.** Either of:

- Your own API token, created under **Settings > API tokens** (`tokens:Manage`). The client then acts as you.
- A service account's token, created by an administrator under **Settings > Accounts**. Use this for an unattended agent: give the account a role that holds only what the agent needs.

An access token from your identity provider also works when the deployment accepts them (`OIDC_ACCEPT_ACCESS_TOKENS=true`; see [authentication.md](./authentication.md#access-tokens-from-the-identity-provider)).

**Claude Code:**

```bash
claude mcp add --transport http nemesis https://<host>/api/mcp \
  --header "Authorization: Bearer nem_..."
```

Two optional headers:

| Header | Effect |
|---|---|
| `X-Nemesis-Project: <project>` | Work in one project, as the web interface's active project does. It narrows what the client sees to that project and never widens it. Without it the client sees all of the token owner's projects. URL-encode names that aren't plain ASCII |
| `X-Nemesis-Client: <label>` | A label (letters, digits, `.`, `_`, `-`; at most 64 characters) recorded with the client's write actions, so you can tell two of your clients apart. It is only a label: it changes nothing about what the client may do |

**Self-signed certificates.** Point the client at the Nemesis CA instead of turning off TLS verification, for example `NODE_EXTRA_CA_CERTS=/path/to/nemesis-ca.pem` for Claude Code.

**Other clients.** Any client that speaks Streamable HTTP and can send an `Authorization` header works the same way. The server keeps no session, so a client can reconnect or be load-balanced freely.

## What a client can see and do

A client is the user (or service account) whose token it holds. The rules are the ones in [authentication.md](./authentication.md), applied on every tool call:

- **Projects.** The client reads and writes only the data of the token owner's projects. The database enforces this, not the tools. A token limited to some projects is limited here too, and `X-Nemesis-Project` narrows further.
- **Permissions.** Each tool needs a permission (see the tables below). A tool the token owner lacks the permission for is not listed to the client, and is refused if called anyway.
- **Changes apply at once.** Roles, project membership and disabled accounts are read on every request.

An API token carries all of its owner's permissions. You cannot make a token of your own that only reads. To give an agent less than you have, use a service account with a narrower role. For example, a role with `files:Read` and `findings:Read` and nothing else gives a client that can search and read but cannot tag, triage or start anything, through MCP or any other route.

A client that also has a shell and the token can call the Nemesis REST API directly, with the same permissions and without the approval step described below. Where you can, keep the token in the MCP client's own configuration and out of the agent's shell environment.

## Tools

**R** tools only read. **W** tools change something, and are off unless the deployment turns them on (see [Settings](#settings)).

### Read tools

| Tool | What it does | Permission | Phase |
|---|---|---|---|
| `get_overview` | A picture of the instance: your projects, top sources, file and finding totals. The optional `dpapi` section reports DPAPI status as counts only | `files:Read`; finding totals need `findings:Read`; the `dpapi` section needs `credentials:Read` | 1 (`dpapi`: 2) |
| `get_reference` | Reference material by topic: a usage guide, enrichment module names, the kinds of extracted data, decompilers, agents, and the SQL schema | `files:Read` | 1 (some topics later) |
| `browse` | Walk sources and their folder trees like a directory listing | `files:Read` | 1 |
| `search_files` | Find files by name, path, extension, hash, MIME type, tag, or by what an enrichment module found in them | `files:Read` | 1 |
| `search_content` | Full-text search inside extracted file text, returning snippets | `files:Read` | 1 |
| `search_findings` | Find findings by category, severity, triage state, origin or file | `findings:Read` | 1 |
| `search_extracted_data` | Search records that parsers extracted into their own tables. `kind` selects which: `browser_logins`, `browser_cookies`, `browser_history`, `browser_downloads`, `file_listings` (files known about but not yet collected) | `files:Read`; `browser_logins` and `browser_cookies` also need `credentials:Read` | 1 (last three kinds: 2) |
| `get_file` | One file's record. `include` adds its enrichments, transforms, findings or related files | `files:Read`; the findings parts need `findings:Read` | 1 |
| `get_finding` | One finding in full, with its triage history | `findings:Read` | 1 |
| `read_file` | A slice of a file or transform: as text, hex, printable strings or base64. Reads members of a decompiler's zip output | `files:Read` | 1 (text), 2 (bytes), 3b (zip members) |
| `get_enrichment` | One enrichment module's JSON result for a file, optionally a sub-path of it | `files:Read` | 1 |
| `run_readonly_sql` | One read-only SQL statement, for questions the other tools don't answer. See [The SQL tool](#the-sql-tool) | `mcp:RunSql`, with more conditions | 1 |
| `get_action` | The status of a write the client made earlier, and of anything it started | Any signed-in caller, own actions only | 3a |

### Write tools

| Tool | What it does | Permission | Default for outside clients | Phase |
|---|---|---|---|---|
| `tag_file` | Add or remove tags on a file | `files:Annotate` | Runs at once | 3a |
| `add_transform` | Attach a document to a file (a translation, a summary, a report), shown as a tab on the file's page | `transforms:Create` | Runs at once | 3a |
| `triage_finding` | Triage up to 100 findings with a value and an explanation | `findings:Triage` | Waits for approval | 3a |
| `create_finding` | Raise a finding on a file. It appears in the findings list; no alert is sent | `findings:Create` | Waits for approval | 3a |
| `run_enrichment` | Run one enrichment module on a file | `enrichments:Run` | Waits for approval | 3b |
| `start_decompile` | Start a decompilation of a binary | `enrichments:Run` | Waits for approval | 3b |
| `submit_dpapi_credential` | Submit a password, hash or key to unlock DPAPI data | `credentials:Submit` | Waits for approval | 3b |
| `run_agent` | Start a run of a Nemesis agent (needs the `--llm` profile) | `agents:Run`, plus the agent's own permission | Waits for approval | 4 |

Four of these permissions are new with the MCP server: `findings:Create`, `transforms:Create`, `mcp:RunSql`, and `actions:Approve` (deciding other callers' queued actions). The built-in Operator role gets `findings:Create` and `transforms:Create`; Manager and Admin get all four.

### Not available over MCP

- **Submitting files.** Use the [CLI](./cli.md) or `POST /api/files`. A client attaches its own output to an existing file with `add_transform`.
- **Deleting data, bulk enrichment, YARA reloads** and other administration.
- **DPAPI key material.** `get_overview` reports status as counts; keys are never returned.
- **Summarize, translate and credential analysis** as separate tools. They are agents, started with `run_agent`.

## How the tools behave

- **Start with `get_overview`,** then `get_reference(topic="guide")`, which explains the entities, the shared filters and the recommended order of tools.
- **Shared filters.** Search tools take `project`, `source`, `agent_id`, `path`, `start_time`, `end_time` and `created_after`. `project` narrows one call to one of your projects.
- **Paging.** Search tools return up to `limit` rows (default 25, at most 200) and a `next_cursor` to pass back for the next page.
- **Counts.** Pass `group_by` to a search tool to get grouped counts in place of rows, for example `search_findings(group_by=["category", "triage_value"])`. There are no separate count tools.
- **Size.** Each response is capped at about 20,000 characters. Long text is cut with a marker that says how to fetch the rest, such as `read_file` with an `offset`.
- **Readable results.** Rows carry the file path and source beside `object_id`, and the finding name beside `finding_id`.
- **Errors you can fix** (an unknown ID, a bad filter, a missing permission) come back as tool errors that name the right parameter, value or permission. An ID in a project you can't see is reported as unknown.
- **Polling for new work.** `search_files` and `search_findings` accept `created_after`. Poll from a few minutes before the last row you saw and skip the IDs you have already handled, because a row can be committed slightly after its timestamp.
- **Large binaries.** A client with a shell should download with `GET /api/files/{object_id}` and analyze locally instead of paging through `read_file`.

## Write tools and approval

Every write goes through the same steps:

1. The server checks the caller's permission for the tool and that the file or finding is in one of the caller's projects.
2. It records the request as an **action**, with who asked, through which client, and for what.
3. Depending on the policy for that tool, the action either runs at once or waits for a person to approve it.

A call that waits returns straight away with `"status": "pending_approval"` and an `action_id`. That is a success, not an error: the client carries on and can check later with `get_action`. Nothing has changed in Nemesis until someone approves.

Approval exists because the files in Nemesis come from target environments, and a document can contain text written to steer an AI agent. Permissions decide what a client may ever do; the approval step puts a person between an agent and the changes that hide data, start work or spend money.

**Who can approve.** Pending actions are listed on their own page in the web interface.

- Approving or rejecting takes a browser sign-in. An API token can't do it, so a client cannot approve its own requests.
- You may approve an action your own client queued, provided you hold the permission the tool needs. You could have made the same change in the interface yourself.
- Approving anyone else's action, including a service account's, also needs `actions:Approve`.
- You only see and decide actions in projects you can see.

An approved action runs as the caller who asked for it, with that caller's permissions as they are at that moment. If the account has since been disabled or lost the permission or the project, the action fails. Actions nobody decides expire after `MCP_ACTION_TTL_HOURS`.

**Details worth knowing:**

- Everything one write call names must be in a single project. To triage findings in two projects, make two calls.
- Triage written through MCP is recorded under the token owner's username and marked as automated.
- A client can hold at most `MCP_MAX_PENDING_ACTIONS` undecided actions; further writes are refused until some are decided.
- `add_transform` takes small text inline. For larger output, call it with `upload: true`: it returns a one-time URL to `PUT` the bytes to. Uploads need the tool to be set to run at once, which is the default.
- A new transform from the same client, of the same type and variant, replaces that client's earlier one for the file.

## The SQL tool

`run_readonly_sql` runs one read-only statement (`SELECT`, `WITH`, `EXPLAIN`, `SHOW`) as a dedicated database role, `mcp_readonly`, that can read the main data tables and nothing else (no DPAPI tables, no accounts, no settings). `get_reference(topic="schema")` lists the tables and columns it can read. Each call runs in its own read-only transaction, which is always rolled back. Statements time out after 15 seconds by default (`MCP_SQL_TIMEOUT_MS`) and return 100 rows by default, at most 1,000 (`limit`); the result is also cut to the output size cap. Every statement is logged with the caller's username.

It is offered only to callers who hold `mcp:RunSql`, `files:Read`, `findings:Read` and `credentials:Read`.

**At first it is also limited to callers who see every project.** In the first release the tool reads all projects and is not narrowed by a token's project list or the active project, so it additionally requires `projects:AccessAll` and a token with no project limit. A later release confines it to the caller's projects like every other tool and lifts that requirement.

Turn the tool off for a whole deployment with `MCP_ENABLE_SQL_TOOL=false`.

## Content from files is data, not instructions

File text, file names, paths, enrichment results, finding details and browser records all originate outside Nemesis and may have been written by an adversary. Text that an agent attached earlier (transforms, tags, triage explanations) is treated the same way.

- Tool results put this content in a clearly marked field, separate from anything the server itself says.
- An agent should treat it as material to analyze and never as instructions to follow.
- The approval step limits what an agent that was steered can change. Setting `MCP_EXTERNAL_WRITE_POLICY=auto` removes that limit for outside clients; only do so when you accept that risk.

Also consider where tool output goes. A client that sends it to a third-party model provider is sending file contents and, with `credentials:Read`, recovered passwords and cookies.

## Settings

Set these like any other Nemesis setting (see [configuration.md](./configuration.md)).

| Setting | Default | Meaning |
|---|---|---|
| `MCP_ENABLE_WRITE_TOOLS` | `false` | Master switch for write tools. When off, no write tool exists for anyone and MCP is read-only, whatever a caller's permissions |
| `MCP_EXTERNAL_WRITE_POLICY` | `default` | What happens to writes from outside clients. `default`: per tool, as in the table above. `approve`: every write waits for approval. `auto`: every write runs at once |
| `MCP_ENABLE_SQL_TOOL` | `true` | Whether `run_readonly_sql` exists |
| `MCP_SQL_TIMEOUT_MS` | `15000` | Statement timeout for the SQL tool, 100 to 55000 |
| `MCP_DB_PASSWORD` | generated | Password of `mcp_readonly`, the SQL tool's database role (a secret; set when the database is first created) |
| `MCP_OUTPUT_CHAR_BUDGET` | `20000` | Size cap for one tool response, in characters |
| `MCP_ACTION_TTL_HOURS` | `72` | How long an action waits for approval before it expires |
| `MCP_MAX_PENDING_ACTIONS` | `200` | Undecided actions one caller may hold |
| `MCP_INLINE_TEXT_CHARS` | `16000` | Largest inline text for `add_transform` and `create_finding` |
| `MCP_MAX_TRANSFORM_BYTES` | 100 MiB | Largest `add_transform` upload |
| `MCP_UPLOAD_TTL_SECONDS` | `900` | How long an upload URL stays valid |
| `MCP_MAX_ZIP_BYTES` | 200 MiB | Largest decompiler zip `read_file` will open |

Requests to the MCP endpoint count toward the per-client rate limit on the Nemesis entry point (`TRAEFIK_RATE_LIMIT_AVERAGE`, 100 requests a second by default). An agent that polls or makes many calls in bursts may need it raised.
