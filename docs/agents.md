# Nemesis Agents

Nemesis integrates a number of LLM agents. They run in the `agents` container on the agent runtime described below: each agent is a definition (data, not code), every run is queued and recorded in Postgres (`agent_runs`) and bounded by limits and budgets, and [Pydantic AI](https://ai.pydantic.dev/) makes the model calls through LiteLLM. LLM powered agents are not enabled by default (see Setup and Configuration below for details).

## Overview

Nemesis currently has the following agents:

| Agent (definition)                          | Runs automatically | Acts as                    | Purpose                                                                    |
| ------------------------------------------- | ------------------ | -------------------------- | -------------------------------------------------------------------------- |
| Finding Validator (`finding-validator`)     | yes, per finding   | `triage-agent`             | Triages findings as true positives, false positives, or needing review     |
| Credential Analyzer (`credential-analyzer`) | no                 | the person who starts it   | Extracts credentials and passwords from a file's text                      |
| Text Summarizer (`text-summarizer`)         | no                 | the person who starts it   | Summarizes a file's text                                                   |
| Text Translator (`translator`)              | no                 | the person who starts it   | Translates a file's text to a target language                              |
| Report Generator (`report-synthesizer`)     | no                 | the person who asks for it | Writes the AI risk assessment of a source's or the whole system's report   |
| Chatbot                                     | no                 | the person chatting        | Chat over Nemesis data via the "Chatbot" icon, one run per message       |

The five built-in definitions are seeded from `projects/agents/agents/builtin/*.yaml` at every start of the agents service: a built-in definition nobody has edited takes the file's version, an edited one is kept. Every run works in one project, and only while the AI assistants tool is switched on for the deployment and in that project ([Authentication](authentication.md#tool-switches)). A run started from the web interface acts as the person who started it, with the permissions they hold in the run's project (within their API token's project limit); it is refused, without a model call, if they may not open the file there. Triage acts as the `triage-agent` service account, and only in the projects where that account holds what triage needs (see [Triggers](#triggers)).

## Setup

In order to enable any LLM-powered agents, you first need to configure one or more models in `./infra/litellm/config.yaml` . You can use any model provider that LiteLLM supports (more details [here](https://docs.litellm.ai/docs/proxy/configs)) - **ensure that at a minimum you have a model called "default"**. In the `agents` section of `./compose.yaml` you can adjust the MAX_BUDGET (default $100) and BUDGET_DURATION (default 30d) enrivonment variables as wanted. To use a LiteLLM gateway that someone else runs as the model provider, see [Using Another LiteLLM as the Model Provider](llm_upstream.md). Then launch the "llm" profile for Nemesis by supplying `--llm` to the `./tools/nemesis-ctl.sh` script.

Without `--llm` (Helm: `llm.enabled: false`) none of this is deployed, and Nemesis acts as if it didn't exist: the web interface hides the chatbot, the file viewer's summarize, translate and analysis actions, the reports' AI risk assessment, the LLM triage options of the projects' alert filters, the automated triage filter of the findings, and the Agents, Connectors and Connections settings; web-api answers 404 to their routes, and findings alert at once instead of waiting for LLM triage. Nothing calls or waits on the agents service. (`nemesis-ctl` and the chart tell the services with `NEMESIS_LLM=enabled` or `disabled`.)

***Note:*** service keys/tokens/etc. should be configured in `nemesis.toml`'s `[secrets]` table (with the `nemesis` CLI, e.g. `aws_access_key_id` and `aws_secret_access_key` for Bedrock) or your `.env` file (with `tools/nemesis-ctl.sh`), and can be used in `./infra/litellm/config.yaml` as demonstrated in the current config file.

***Note:*** LiteLLM reaches its model providers only through the [egress proxy](network.md#the-egress-proxy), which allows no destination for it by default: add each provider's API host to `nemesis.toml`'s `[egress] llm` list (or `EGRESS_PROXY_LLM_ALLOW` in `.env` with `tools/nemesis-ctl.sh`) (for the default Bedrock model, `bedrock-runtime.us-east-1.amazonaws.com`; for OpenAI, `api.openai.com`). Until then LiteLLM (and the agents, which wait for it) stays unhealthy.

## Agent Settings

The agents have three screens in the web interface. All of them need the LLM services (`--llm`); the first two need `assistants:RunAnalysis` or `assistants:RunTriage` in a project (Settings, Agents also opens with `settings:Manage`), and what changes anything needs `settings:Manage` (the server checks each, the page only hides what you couldn't use).

**Settings, Agents.** A table with one row per agent (built-in and UI-defined), from `GET /api/agents/definitions`: its name and display name, whether it is built in, its status (enabled, disabled, paused with the reason the circuit breaker or a spent budget gave, or broken when the stored definition no longer passes), what its triggers start it on, its queued and running runs, how many of the runs that ended in the last 24 hours failed, and its spend against its budget. A click on a row opens the agent's page, `/settings/agents/<name>`, which uses the whole width of the content. With `settings:Manage` **New agent** opens `/settings/agents/new`, where **Start from** copies an existing agent's definition under a new name (switched off; the hooks only built-in agents may use are reset to none).

The agent's page has a header (**← Agents**, the name, badges, and with `settings:Manage` the actions) and tabs; the draft is shared by the tabs, so switching tabs never loses an edit, and the tab is part of the address (`?tab=prompt`). **Save** stays in view while the page scrolls and is off while nothing is changed or the draft has a problem. A tab shows a red dot while it holds a problem: one the form found, or a field the service's 422 named; the problems that name no field are listed under the header. Leaving the page, switching agents, or closing the tab with unsaved edits asks first. Without `settings:Manage` the page shows the Overview only.

- **Overview** (read-only, as saved): the description, status, why its triggers start nothing when they don't (the global pause, a service account that is missing or disabled, a full allowance), queued and running runs, failures, spend (or why it could not be read), the write policy in effect (after the untrusted-read rule), the permissions its writes need, and the agent's latest runs with a link to the runs page filtered by the agent.
- **Basics**: name (new agents only), display name, description, model (empty: the deployment's default), enabled, input kind, input builder, output handler, transform type and title, and the output schema as JSON (checked as you type). A UI-defined agent may pick only the generic hooks.
- **Prompt**: the system prompt and the prompt template in large editors. Beside them are the placeholders the chosen input kind fills (click one to put it at the cursor of the template); the page warns about any other placeholder.
- **Tools & writes**: the tools of each MCP server, each marked R (reads) or W (writes), and the ones that return text taken from files marked "file content". Each write tool, and each tool the chosen output handler writes with, has a write policy (`auto`, `approve` or `deny`), and the page shows the effective policy next to it, e.g. `auto → approve (reads file content)`: an agent that receives file content keeps `auto` only for `tag_file` and `add_transform`. "Allow auto writes after reading file content" turns that rule off and asks you to confirm: it lets the agent write without approval after reading file content, so prompt injection in a file could make it write. The page computes the effective policy of unsaved edits with the same rule web-api applies; for an unchanged definition it shows the service's own answer.
- **Triggers**: add or remove a manual, finding or file trigger, each with its fields, and the service account triggered runs act as. A finding or file trigger needs a service account. A file trigger also needs at least one of mime types, extensions or tags and the input kind `object_id`, and shows "Would have matched N files in the last 7 days (M in the last 24 h), in this project" (nothing when the preview can't be had); each list holds at most 100 entries of 1 to 255 characters. The `action_decided` trigger is not built and not offered.
- **Limits & budget**: the numbers, empty for the deployment's defaults.
- **Test run**: enter a file object id (or the finding id, source or text the input kind takes) and the run starts once, as you, from the draft as it is on the page, saved or not. Every write it makes waits for approval (`auto` becomes `approve`; a denied tool stays denied), and the tab lists what is held and what is denied. The run is read again every few seconds until it ends, and its status, output, tool calls and error are shown on the tab as plain text, so you can edit the prompt on its tab and try again without leaving the page.
- **JSON**: every field of the definition as text, for the ones the other tabs don't show (`temperature`, `max_output_tokens`, `chunking`, `run_permission`).

Saving lists every problem the service found (a 422), under the field it names, with a marker on its tab, or under the header, and keeps what you entered. Naming or changing the `service_account` that triggered runs act as also needs `users:Manage`; the page shows the service's refusal. **Resume** clears a pause, **Enable** and **Disable** switch the agent at once (saving its stored definition; edits not yet saved stay in the draft), **Reset to default** returns a built-in agent to its seed (which it follows again at every start), and **Delete** removes a UI-defined one (built-in agents can't be deleted: disable them).

The global pause switch is on this page too. While every agent is paused a banner says which source paused them: the `AGENTS_PAUSED` setting, the switch (with who turned it on, when and why), or both. Only `settings:Manage` can turn the switch on or off, and turning it off doesn't lift the setting: while `AGENTS_PAUSED` is set the agents stay paused, and the banner says so.

The page also has the LLM usage statistics for all LLM usage across Nemesis (with `system:Read`). Every agent's prompt, the chatbot's included, is part of its definition and is edited on the Prompt tab of the agent's page (`system_prompt`, `prompt_template`).

![Nemesis Agents Configuration](./images/nemesis_agents_configuration.png)

**Agent Runs** (in the left navigation, and linked from Settings, Agents). Every run the caller may see, newest first, with filters for the agent and the status and paging. A run opens to its status, agent, who started it and how (manual, a trigger, a batch), its project, file and finding, its timings and attempts, its error kind and message, its tokens and cost, its output (pretty-printed) and its tool calls. **Cancel run** stops a queued or running run and **Run again** starts it again as a new run acting as you; each is shown only when you may do it (the run's `can_cancel`, and for a re-run the agent's `run_permission` and the permissions its writes need in the run's project), and shows the service's refusal when it has one. While the agent is disabled or paused, **Run again** is shown disabled, with the reason (`can_rerun` false, `rerun_waits`). The run's file and finding are links only for those who may open the Files and Findings lists (`files:List`, `findings:List`). Text in a run's input, output and error can come from files or from a model that read them, so the page shows it as plain text, never as formatting or links. Who sees which runs is described under [Controlling the agents](#controlling-the-agents) ("Who sees which runs").

**The file page.** The summarize, extract credentials and translate buttons (shown when you hold what the agent needs in the file's project: `assistants:RunAnalysis`, the permissions its writes need, `files:View`; disabled, with the reason, while the agent is disabled or paused) start a run of `text-summarizer`, `credential-analyzer` or `translator` for the file. The page reads the file's runs (`GET /api/agent-runs?object_id=`) every few seconds while one is queued or running, shows a started run with a link to it, and shows a failed run with its error kind and message and the button again to retry. A refused start shows the service's reason (for example the permission you lack) and the button comes back. A button is hidden once the file has the result as a transform.

## The Agent Runtime

Every agent run is a row in the `agent_runs` table, which is also the queue: a worker in the agents service claims
queued runs, holds each through a lease it renews every 30 seconds, and runs it. A run whose worker goes away (a
crash, a restart) is taken up again once its lease lapses. The safeguards that keep a failing agent from draining
the inference budget:

- **Attempts.** A run gets `AGENT_MAX_ATTEMPTS` tries (default 2: the first and one retry), counted before any model
  call, including after a crash. Only transient errors (the model provider unreachable, a timeout, a 5xx or rate
  limit) are retried, after a backoff of 30 seconds doubling up to 10 minutes. Bad model output, a limit reached, a
  tool failure or a configuration error ends the run at once.
- **Per-run limits.** An agent without tools gets `AGENT_SINGLE_SHOT_MAX_REQUESTS` model requests (3) and
  `AGENT_SINGLE_SHOT_TIMEOUT_SECONDS` (60); an agent with tools `AGENT_TOOL_LOOP_MAX_REQUESTS` (30),
  `AGENT_TOOL_LOOP_MAX_TOOL_CALLS` (50) and `AGENT_TOOL_LOOP_TIMEOUT_SECONDS` (600). Every run is held to
  `AGENT_MAX_TOTAL_TOKENS` (300,000 input and output tokens per attempt). Raise or lower it for every agent in
  `nemesis.toml` (`[llm] agent_max_total_tokens`; `AGENT_MAX_TOTAL_TOKENS` in `.env`; `llm.agents.env.agentMaxTotalTokens`
  in the Helm values), or for one agent with `limits.max_total_tokens` in its definition.
- **Concurrency.** At most `AGENTS_MAX_CONCURRENT_RUNS` runs (4) are in flight across every agent and replica, and at
  most `AGENT_MAX_CONCURRENT_RUNS` (2) of one agent. Runs a person is waiting on go first, then triggered runs, then
  batch runs. An agent's triggers start at most `AGENT_MAX_RUNS_PER_HOUR` runs (500) an hour; batches are exempt.
  `AGENT_MAX_DEPTH` (2) bounds agents launching agents ([Agents starting agents](#agents-starting-agents)), and
  `AGENT_MAX_BATCH_SIZE` (1000) one batch.
- **A full approval queue holds the agent.** web-api refuses a write from an agent that already has
  `MCP_MAX_PENDING_ACTIONS` (200) writes waiting for a decision or an upload, and the run that meets it ends as `limit`.
  The agents service reads the same setting (compose and Helm pass it the value web-api has) and starts no new run of
  that agent while its queue is at the cap: its queued runs, triggered or from a batch, stay queued (not failed, not
  skipped, and no retry is spent) while other agents' runs go on, and are claimed once the queue is below the cap again.
  Clear it by deciding the waiting writes on the MCP Actions page (an approved write leaves the queue when it is
  claimed) or by letting them expire (`MCP_ACTION_TTL_HOURS`). The agent's status (`GET /agents/definitions`,
  `status.held_reason` `approval_queue_full`, with `status.held_waiting`) and the metric `nemesis_agent_paused_info` with
  reason `approval_queue` show it. Chat turns write nothing and are not held; a test run is not held either (like the
  other per-agent limits), and one that writes meets the refusal and ends as `limit`.
- **The breaker.** After `AGENT_BREAKER_THRESHOLD` failed runs in a row (5), the agent is paused with the reason. It
  stays paused until someone resumes it; its count starts again from there.
- **The global pause.** With `AGENTS_PAUSED` set to `true`, or the pause switch on (`PUT /api/agents/pause`, see
  [Controlling the agents](#controlling-the-agents)), no agent run starts. Queued runs wait.
- **Budgets.** Each agent has a budget, `AGENT_MAX_BUDGET` US dollars per `AGENT_BUDGET_DURATION` ($10 per `30d`)
  unless its definition sets its own, within `LLM_MAX_BUDGET` for all agents together. A spent agent is paused with
  the reason. How the budget is kept depends on the LiteLLM key mode below.
- **Leases and shutdown.** A worker holds a run for `AGENT_LEASE_SECONDS` (120) without renewing it before another
  may take it up. On stop, running runs get `AGENT_SHUTDOWN_GRACE_SECONDS` (8, within Docker Compose's 10 second stop
  timeout) to end; the rest are run again at the next start.
- **Retention.** Runs and batches are project data: they are deleted with their project, and a run about a file or
  finding is deleted with it. Until then, a finished run about no file or finding, and an empty or old batch, is deleted
  `DEFAULT_EXPIRATION_DAYS` after it ended ([Housekeeping](housekeeping.md)). The spend record each run leaves names no
  project and is kept for the longest budget period, so deleting data never resets a budget.

### Controlling the agents

The agents, their runs and the global pause are managed through web-api (`/api/...`, [API docs](api.md#agents)),
which checks the caller's permission, then forwards the request to the agents service with a two-minute token acting
as the caller and the caller's active project (`X-Nemesis-Project`, the project's ID); the agents service checks again
and its answer (status code and error) comes back as it is.

Permissions are held per project, and the AI assistants' permissions count in a project only while the AI assistants
tool is switched on there. In the table, "runs agents" is `assistants:RunAnalysis` or `assistants:RunTriage`: in the active project, or, when the request names none
(an API token), in any project the caller reaches. What a run itself needs is checked in the run's project.

| Route | Needs | Does |
| --- | --- | --- |
| `GET /agents/definitions`, `GET /agents/definitions/{name}` | runs agents, or `settings:Manage` | Each definition with what is in effect (limits and budget with the defaults filled in, the write policy after the untrusted-read rule, the permissions its writes need), its status (enabled, why it is paused, the global pause, why its triggers start nothing), its spend over its budget period (from LiteLLM per key, or from the spend recorded per run with one key) and its runs (queued, running, and how many of those that ended in the last 24 hours failed) |
| `POST /agents/definitions`, `PUT /agents/definitions/{name}` | `settings:Manage` | Save a definition. Every problem is listed (422, `problems`). A new one is UI-defined: it may name only the generic hooks (`none`, `file_text`, `finding_summary`; `none`, `transform`, `findings`). An edited built-in keeps the edit instead of its default. Naming or changing the `service_account` triggered runs act as also needs `users:Manage`, since those runs act with that account's grants |
| `DELETE /agents/definitions/{name}` | `settings:Manage` | Delete a UI-defined agent (its runs stay). A built-in one can't be deleted (409): disable it, or reset it |
| `POST /agents/definitions/{name}/reset` | `settings:Manage` | A built-in agent back to its default, which it follows again at every start |
| `POST /agents/definitions/{name}/resume` | `settings:Manage` | Clear the agent's pause (after `AGENT_BREAKER_THRESHOLD` failed runs in a row, or a spent budget); its count of failed runs starts again from here |
| `GET /agents/pause` / `PUT /agents/pause` (`{"paused": true, "reason": "..."}`) | runs agents, or `settings:Manage` / `settings:Manage` | The global pause switch, shared by every replica of the agents service |
| `POST /agents/{name}/runs` | runs agents; in the run's project, the agent's `run_permission` and the permissions its writes need | Start a run as the caller (below) |
| `POST /agents/test-runs` | `settings:Manage`; in the run's project, what a start of the draft needs | Run an editor's draft once, unsaved, with no write running without approval ([Test runs](#test-runs)) |
| `POST /agents/file-trigger-preview` | `settings:Manage` | How many files a file trigger would have matched in the last 24 hours and 7 days ([Triggers](#triggers)) |
| `GET /agent-runs` (filters `agent`, `status`, `object_id`, `finding_id`, `batch_id`; `limit`, `offset`), `GET /agent-runs/{id}` | runs agents | The runs the caller may see (below); the list leaves out each run's snapshot, input, output and tool calls, which its detail has. The detail also says what the caller may do with the run now: `can_cancel` (queued or running, and the agent's `run_permission` in the run's project) and `can_rerun` (a re-run would start: not a test run or chat turn, the start check below, and the agent not disabled or paused), and `rerun_waits`: why the agent's state (disabled, paused) stops a re-run the caller may otherwise start, else null |
| `POST /agent-runs/{id}/cancel`, `POST /agent-runs/{id}/rerun` | runs agents, sight of the run, and the agent's `run_permission` in the run's project (a re-run also the permissions its writes need) | Cancel a queued or running run (409 once it ended), or start it again as a new run with the same input, file, finding and project, acting as the person re-running it |
| `POST /agents/{name}/batches` (`dry_run` for the preview) | runs agents; in the batch's project, the agent's `run_permission`, the permissions its writes need, and `files:View` or `findings:View` | Run the agent on every file or finding of the project that a selection matches ([Batches](#batches)) |
| `GET /agent-batches` (filters `agent`, `status`; `limit`, `offset`), `GET /agent-batches/{id}` | runs agents | The batches the caller may see (below), with their status, their runs counted by status and, in the detail, the first failed runs and `can_cancel` (running or stopped, and the agent's `run_permission` in the batch's project) |
| `POST /agent-batches/{id}/cancel` | runs agents, sight of the batch, and the agent's `run_permission` in its project | Cancel the batch's queued runs; running ones finish |

**The global pause.** Either source pauses every agent: the `AGENTS_PAUSED` setting or the switch. Switching the
switch off doesn't lift the setting. While paused, no run is claimed and no trigger queues one; a run started by hand
is still queued, and waits.

**Starting a run.** The body is `{"input": {...}, "wait_seconds": ...}`, where the input is what the agent's
`input_kind` takes:

| `input_kind` | Input | The run works in |
| --- | --- | --- |
| `object_id` | `object_id` (and `target_language`) | the file's project; 404 unless the caller holds `files:View` there |
| `finding_id` | `finding_id` | the finding's project; 404 unless the caller holds `findings:View` there |
| `source` | `source` | the caller's working project |
| `text` | `text` (at most `AGENT_MAX_TEXT_BYTES`; and `target_language`) | the caller's working project |
| `report_data` | `report_data` (and `report_type`, `source_name`, `max_tokens`) | the caller's working project |

Every run has a project (`project_id` in the API's answers); there are no runs without one. The **working project** is
the caller's active project, or, when the request names none (an API token without `X-Nemesis-Project`), the one
project where the caller holds the agent's `run_permission`. When that leaves a choice, or no project, the start is
refused (422): name the project to work in.

With `wait_seconds` (at most 60) the answer waits for the run to end and carries its output (or error) and usage;
otherwise, or if it is still going, it carries the `run_id` to follow. A disabled or paused agent takes no run (409).

**The up-front refusal.** A run acts as the person who starts it, so its results are written as them. A start, a
re-run or a batch is refused before any run is created (403, naming the missing permission) when the caller lacks, in
the run's project, the agent's `run_permission` or a permission its writes need, instead of letting the run spend
tokens and fail when it writes:

| Output handler | Its writes need |
| --- | --- |
| `none` | nothing |
| `transform`, `translation` (summaries, translations) | `files:AddTransform` |
| `credential_analysis` | `files:AddTransform` and `findings:Create` |
| `triage` (finding triage) | `findings:Triage` |
| `findings` | `findings:Create` |

An agent's `run_permission` is part of its definition and must be a tool's permission: `assistants:RunAnalysis` unless
the definition says otherwise. Of the built-in agents, `text-summarizer`, `translator` and `credential-analyzer` need
`assistants:RunAnalysis`, `finding-validator` `assistants:RunTriage` and `report-synthesizer` `reports:Generate`. Since
an AI assistants permission counts only where the tool is switched on, an agent that needs one starts in no project
where the AI assistants are off.

The old routes that start the file agents (`/agents/text_summarizer`, `/agents/llm_credential_analysis`,
`/agents/translate`; `assistants:RunAnalysis`) are refused the same way.

**Who sees which runs.** Viewing a file run requires `files:View` and viewing a finding run requires `findings:View`
in the run's project. In both cases, as for a text run, the caller also needs the agent's `run_permission`
(as the run recorded it) in the run's project, within their API token's project limit, and only the active project's
runs when the request names one (the web interface always does). A run the caller can't see is answered 404, as one
that doesn't exist. A run's `token_project_ids` is the project limit of the API token it was started with (`null`:
none).

**Resuming a paused agent.** An agent the breaker or a spent budget paused stays paused, with the reason shown, until
someone with `settings:Manage` resumes it. Resuming a spent agent before its budget period has turned over pauses it
again at its next run.

#### Test runs

`POST /agents/test-runs` runs a draft definition once, as the person editing it, without saving it. The body is
`{"definition": {...}, "input": {...}, "project": "<project id>", "wait_seconds": ...}`: the definition as the editor
would save it, the input its `input_kind` takes (as for a start), and optionally the project to work in (for a file or
finding input it must be that item's project, else 422; without it, the working project as for a start).

- **Checked as a save, refused as a start.** The draft must pass every check saving it would (422 with every
  `problem`; a draft named like a built-in agent is checked as that built-in). The caller needs `settings:Manage`,
  and in the run's project what a start of the draft needs: its `run_permission`, the permissions its output
  handler's writes need (403), `files:View` or `findings:View` for the item (404), and the AI assistants switched on
  (403). The global pause refuses it (409).
- **As the agent would run, but no write runs without a person.** Each write tool in the draft's allowlist and each
  tool its output handler writes with keeps the draft's policy, except that `auto` becomes `approve`: `approve` stays,
  and `deny` (or no policy) stays `deny`, so the tool is not offered and a call to it is refused, as for the saved
  agent. Its writes appear in the approval queue as the agent's, under the draft's name and the test run's id. Tools outside the draft's allowlist are refused
  as for any run. web-api takes a test run's tools and policy from the draft stored on the run, never from a saved
  definition of the same name.
- **Uploads fail.** An upload (`add_transform` with `upload`) needs `auto`, so a test run can't make one: a
  transform output longer than the MCP server's inline limit (16,000 characters) fails the run as `tool`; its output
  stays on the run.
- **An ordinary run otherwise.** It is an `agent_runs` row with `trigger_type` `test`, `started_by` the caller, the
  draft (with those policies) as its snapshot, one attempt, the draft's limits, at a person's priority, and appears in
  the runs list like any other run. It runs under the draft's name, saved or not: the saved definition of that name
  being disabled, paused or at its `max_concurrent_runs` does not hold it; the global pause, `AGENTS_MAX_CONCURRENT_RUNS`
  and, with one LiteLLM key, the draft's budget against the spend recorded under that name do.
- **It counts toward nothing of the saved agent but its spend.** A test run doesn't keep a trigger from starting a
  run on the same file or finding, takes none of `max_runs_per_hour`, never trips the breaker, is not counted in the
  agents page's failure rate, is not "already done" for a batch, and its failure or cancel runs no handler (a failed
  test run of the finding validator writes no `not_triaged` row, a cancelled one hands back no alert). Its spend is
  recorded under the draft's name and counts toward the saved agent's budget; with per-agent LiteLLM keys it uses that
  agent's key, and sets the key's budget to the draft's while it runs (the saved agent's next run sets it back; an
  unsaved draft gets a key of its own name), and a budget refusal pauses the saved agent of that name as any run's
  would. It can be cancelled, by its snapshot's `run_permission`, but not re-run (409: start a new test run).

### Agents starting agents

MCP clients and agent runs start runs with the MCP tool [`run_agent`](mcp.md#run_agent) (with the `--llm` profile),
which goes through the same start as `POST /agents/{name}/runs` and its checks; `get_reference(topic="agents")` lists
the agents the caller may start (`GET /agents/available` on the agents service, as the caller: every enabled agent,
the input it takes, its `run_permission`, whether it is paused, and where the caller may start it). The run acts as
the tool's caller, never as the person who approves a queued call: for an outside client that user or service
account, for an agent run the run's own principal, in the run's project (its token reaches no other).

When the caller is an agent run, the new run is its **child**: `parent_run_id` is the calling run and `depth` is one
more than its depth (a run a person or trigger starts has depth 0). The parent comes from the delegated token web-api
mints for the call, which names the calling run as its own run token does, never from the request, and the agents
service checks it: the parent must exist, act as the same user, work in the same project (and the token reach only
that project), and be running. A run at depth `AGENT_MAX_DEPTH` or more can't start another (409, naming the setting;
default 2, so a person's run can start a child, and that child a grandchild, and no further). `0` stops agents from
starting agents at all.

- An agent may call `run_agent` only when its definition lists it in `toolsets` with a write policy, like any write
  tool. Since `run_agent` returns another agent's output, which can quote file content, it counts as a content tool
  for the untrusted-read rule: an agent that may call it gets `approve` for every write but `tag_file` and
  `add_transform`, `run_agent` included, unless its definition sets `allow_auto_after_untrusted_read`.
- A queued `run_agent` of an agent run that a person approves later starts as that run's principal, with permissions
  as they are at approval, and still names the run as the parent even if it has ended by then. web-api names the
  approved action in the start (`X-Nemesis-Approved-Action`), and the agents service believes it only when the
  database shows that action approved and being run now: a `run_agent` action of that run, asked for by the same user
  in the same project, for the same agent (`agents.approved_run_agent_action`, which answers only yes or no: the
  service can't read the actions' arguments). Otherwise the header is ignored and the parent must be running. Nothing
  else is relaxed. Nothing yet starts a follow-up run of the parent when its write is
  decided; that comes with the `action_decided` trigger.
- A run never waits for its child: `run_agent` ignores `wait_seconds` for an agent run's call and returns the
  child's `run_id` at once. A waiting run would hold its run slot, and with the slots full (`AGENT_MAX_CONCURRENT_RUNS`,
  `AGENTS_MAX_CONCURRENT_RUNS`) its child would stay queued until the wait ran out. The agent follows up with
  `get_action`, which reports the child's status, usage, output or error and the writes it made; list `get_action` in
  its `toolsets` with `run_agent`. (Outside MCP clients may still wait up to 45 seconds.)

### Batches

A batch runs one agent on many files or findings at once ("everything from this host that matches"): one request
creates one ordinary run per item, and every limit, retry and budget above applies to each of them. Only agents that
take a file (`input_kind` `object_id`) or a finding (`finding_id`) can be batched; any other agent is refused (422).
The body of `POST /api/agents/{name}/batches` is `{"selection": {...}, "input": {...}, "rerun": false, "dry_run":
false}`:

| The agent takes | `selection` (every field given must match; a list matches any of its values) |
| --- | --- |
| a file | `source`, `path_prefix`, `extensions` (with or without the dot, any case), `mime_types` (any case), `tags` (any of them), `has_findings` (true or false); or an explicit `object_ids` list |
| a finding | `source`, `categories`, `min_severity`, `untriaged_only` (never triaged), `triage_values` (the latest triage: `true_positive`, `false_positive`, `needs_review`, `not_triaged`, `error`); or an explicit `finding_ids` list |

The words are the `file` and `finding` triggers' (plus `source`, `path_prefix` and `triage_values`). An explicit list
takes no filter beside it, and an empty selection matches everything in the project. `input` is what every run shares
besides its item: `target_language` for a file agent (the translator).

- **It runs as you, in one project.** The batch's project is your working project (above: the active project, or the
  one project where you hold the agent's `run_permission`; 422 otherwise). Starting a batch is refused up front, like a
  run, when you lack there the agent's `run_permission`, a permission its writes need, or the permission that opens
  its items (`files:View` or `findings:View`) (403), and while the agent is disabled or paused (409). The selection
  only matches items in that project, and every run acts as you within your token's limit, so it can do no more than
  you could. Explicit ids in another project or that don't exist are left out and only counted (`not_visible`), never
  named.
- **Preview first.** With `"dry_run": true` nothing is created, and the answer (200) says how many items match
  (`matched`), how many are skipped (`skipped_done`), how many explicit ids were left out (`not_visible`), how many runs
  it would create (`would_create`), whether that is over the cap (`over_limit`, `max_batch_size`), and the worst-case
  spend: `worst_case.tokens` is the runs times the agent's token limit per run (`max_total_tokens`, per attempt; a
  retry after a transient error could add to it), and `worst_case.price` prices that at the model's dearest token
  (input or output) from LiteLLM's `/model/info`. Reading prices needs LiteLLM's admin key: in `single` key mode with
  only `LITELLM_API_KEY` (a LiteLLM you don't run), or when LiteLLM can't be read or has no price for the model,
  `price` is `null` and `price_unavailable` says why; the preview still answers. The preview counts with the same query
  as the create, so it creates what the preview said (unless files or findings arrived in between).
- **The size cap.** A batch that would create more than `AGENT_MAX_BATCH_SIZE` runs (1000; `nemesis.toml` `[llm]`, or
  the Helm values) is refused (422, with the preview's counts) and nothing is created: narrow the selection. A
  selection with nothing to run is refused the same way.
- **Done items.** Items this agent already has a `succeeded` run for (from any batch or start) are skipped, unless the
  request sets `"rerun": true`. Re-running an agent that writes a transform replaces its earlier transform. Creating
  the same request twice makes two batches; within one batch an item gets one run.
- **Pacing.** A batch's runs are queued at batch priority: runs a person waits on and triggered runs (the finding
  validator's triage) are claimed first, so a large batch never holds up triage. They run within the agent's
  `max_concurrent_runs` and `AGENTS_MAX_CONCURRENT_RUNS`, and are exempt from `max_runs_per_hour`, which is there to
  stop trigger storms; the size cap and the agent's budget bound a batch instead.
- **Status.** `running` while runs are queued or running; `completed` once none is; `cancelled` once cancelled; and
  `stopped`, with `stopped_reason`, while runs are queued but the agent can't run them: it is paused (the breaker, a
  spent budget), disabled or deleted, or every agent is paused. Its queued runs wait, and the batch is `running` again
  once the agent is resumed (or cancel it). The counts per run status (`runs`) come from the batch's runs; the detail
  (`GET /api/agent-batches/{id}`) also lists the first 20 failed runs with their error kind and error, and the runs
  themselves are listed by `GET /api/agent-runs?batch_id=`.
- **Cancel.** `POST /api/agent-batches/{id}/cancel` cancels the batch's queued runs and lets running ones finish; it
  needs the agent's `run_permission` in the batch's project and sight of the batch, and is refused (409) once the batch
  was cancelled or has completed. A cancelled triage run writes no triage row and hands the finding's alert back to
  alerting, as a single cancelled run does ([Finding Validator](#finding-validator)).
- **Who sees which batch.** A caller sees the batches of the projects where they hold `assistants:RunAnalysis` or
  `assistants:RunTriage` (within their API token's project limit, and only the active project's when the request
  names one); another is answered 404. A batch has its project's `project_id` and its token limit
  (`token_project_ids`), like a run.

**In the web interface.** With the LLM services and at least one agent for that input you may start in the active project (its `run_permission`, the permissions its writes need, and `files:View` for a file agent or `findings:View` for a finding agent), **Run agent on...** is offered in three
places: in triage mode on the Files list and on the Findings list once rows are picked (the batch is those rows, by id;
"all results" selected is not offered, because the list's filters are not the batch's), and twice on a source's report
(**Run agent on files...** and **Run agent on findings...**, the whole source as a `source` filter). The dialog lists the
agents that take that input and that you may start (those you lack a permission for are left out); one that is paused
or disabled is shown disabled with the reason. A filter selection can be narrowed (files: path prefix, extensions, MIME types, tags,
findings or not; findings: categories, minimum severity, untriaged only, latest triage), the translator asks for its
target language, and "Run again" is `rerun`. **Preview** shows what the dry run answers: how many matched, were skipped
(already succeeded), were not visible and would run, the worst-case tokens and price (or that the price is unavailable,
with the reason), and a warning when the count is over `AGENT_MAX_BATCH_SIZE`; **Start the batch** is enabled only for a
preview of the current form that would create runs within the limit, and opens the batch's page. A refusal (403, 409,
422) is shown as text and nothing is created.

The **Batches** link on the Agent Runs page lists the batches you may see (filters for the agent and status, paging). A
batch's page shows its status (for a `stopped` batch the reason, and that resuming the agent continues it), a progress
bar of its runs by status, who started it, the project and the selection as text, the first failed runs (each links to
its run, with its error, and to its file or finding for those who may open the Files or Findings list), a link to the
batch's runs (Agent Runs filtered by `batch_id`) and, when the batch's `can_cancel` says you may, **Cancel batch**, which
reports how many queued runs were cancelled and how many are still running, or the refusal. The page is read again
every few seconds until the batch is completed or cancelled.

Not in this version: starting a batch through MCP (`run_agent` starts one run), and combining a batch's results into
one report (run a second agent over the source afterwards).

### How a run is built

A run acts as a principal: the person who started it, within the project limit of the API token they used, or, for
a triggered run, the agent's service account. It works in one project. Everything below happens in the agents service,
for one attempt:

1. **Access check.** The runtime reads files and findings with its own database login, which row-level security does
   not filter, so before any input builder reads anything it checks that the run's principal may do, now, what the
   run does in the run's project: the account must exist and be enabled; the AI assistants must be switched on for
   the deployment and in the project, and the project must still hold its data; the principal must hold there (within
   the token's project limit) the agent's `run_permission`, the permissions its writes need, and `files:View` or
   `findings:View` for what the run is about; and the file or finding must exist and be in the run's project. A run
   that fails the check ends as `internal` with the reason, makes no model call and is not retried; so does a run
   whose user was disabled, lost a permission or the project, or whose project had the AI assistants switched off,
   while it waited.
2. **Input.** The definition's input builder (`file_text`: the file's text, read from the file when it is plain text,
   else from its extracted text, at most `AGENT_MAX_TEXT_BYTES`; `finding_summary`: the finding's name, category,
   severity, file path and match, read from Postgres; or `none`; the built-in agents also have their own:
   `finding_triage`, `translation_text` and `report_data`)
   gives the values of the `prompt_template`'s `{placeholders}`. Values are put in literally and never formatted
   again, so braces in a file stay as they are. A placeholder with no value ends the run as `internal` before the
   model is called; a file with no text, or a finding with no match, ends the run as `skipped`, also with no call.
   Storage or the database failing while the text is read is not "no text": the run ends as `transient` and is
   retried.
3. **Untrusted content.** Text from files is data, not instructions. Every agent's system prompt starts with a fixed
   notice saying so, and what a builder returns (file text, names, paths, a finding's match) is placed in a delimited
   field, `<untrusted-data-<random id>> ... </untrusted-data-<random id>>`, the same one the
   [MCP server](mcp.md) uses for file-derived text; the random id is new for every field, so file text cannot close
   it.
4. **Model call.** One request to LiteLLM (`LITELLM_API_URL`) with the agent's key. The output is the definition's
   `output_schema` (checked against the schema; output that does not match is sent back to the model for a
   correction, and a run that cannot produce valid output ends as `model`), or free text when there is none.
5. **Large input** (`chunking`). With `map` the text is split at paragraph boundaries into pieces of `chunk_chars`
   (a longer paragraph is cut), the model is called once per piece, and the outputs are joined in order (for a
   structured output, text fields are joined, lists concatenated, anything else comes from the last piece). With
   `map_reduce` a last call combines the per-piece results, which are themselves placed in untrusted-data fields.
   If the pieces (plus the combining call) need more requests than the agent's `max_requests`, the run ends as
   `limit` before any call. Usage is summed over every call.
6. **Between steps** the runtime checks that the run was not cancelled and that its worker still holds it, and stops
   if not; a step already under way finishes first and nothing is written.
7. **After the model.** The output handler writes what the output means: `transform` attaches the output to the file
   as a markdown tab (the definition's `transform_type` and `transform_title`, else its name and display name; a
   `target_language` in the run's input is added to the title and is the transform's `variant`), and replaces the
   agent's earlier transform of the same type (and language) on that file; `none` does nothing (the output stays on
   the run). The built-in agents have their own: `triage`, `translation` and `credential_analysis` (below). A handler
   failure ends the run as `tool` and is not retried, so the model calls are not paid for twice. (The `findings`
   handler is not implemented yet.)

   **Handlers write through the MCP server.** A handler writes with web-api's MCP write tools, as the run's principal,
   with the attempt's run token (below), exactly as an agent with tools would: never to the database or storage
   directly. Each handler has fixed tools (`libs/common/common/agent_policy.py`, `HANDLER_TOOLS`):

   | Output handler | Writes with |
   | --- | --- |
   | `none` | nothing |
   | `transform`, `translation` | `add_transform` |
   | `triage` | `triage_finding` |
   | `findings` | `create_finding` |
   | `credential_analysis` | `add_transform`, then `create_finding` |

   These tools are allowed for the run's token (web-api adds them to the `toolsets` allowlist) but never offered to
   the model, and the definition's `write_policy` must name each (saving one without is refused); the
   untrusted-read rule applies to them as to any write. The built-in definitions set them all `auto`. So:

   - **Whatever `MCP_ENABLE_WRITE_TOOLS` says.** That setting governs outside MCP clients only: an agent run gets
     the write tools its definition allows either way. The principal must hold the tool's permission in the run's
     project, and its policy must not be `deny`: before the model call the runtime asks the server which tools it
     offers the run, and when one of the handler's is missing, the run ends as `tool`, naming it, with nothing spent
     (the finding validator then records `not_triaged`, so alerts are not held).
   - **Each write is an MCP action** (`mcp_actions`, under the agent and the run, the principal as its user), shown
     on the MCP Actions page; the finding validator's triage is therefore shown as "via MCP" on the findings page,
     and the MCP Triage filter includes it. A write that answers `pending_approval` (a policy edited to `approve`) is
     a success for the run; the agent's approval queue full (`MCP_MAX_PENDING_ACTIONS`) ends the run as `limit`;
     web-api refusing the token ends it as `tool`.
   - **Where it lands.** A transform's `module_name` is `agent:<agent>:<type>[:<variant>]`, and the file page opens
     on it (`default_display`, set for every agent run's transform, never an outside client's); a finding's `origin_type` is `ai_agent`
     and its `origin_name` `agent:<agent>` (the credential analyzer's was `credential_analyzer`). A text longer than
     `MCP_INLINE_TEXT_CHARS` (16,000) is sent by an `add_transform` upload: the runtime PUTs it to web-api's internal
     upload route (`NEMESIS_MCP_URL` without `/mcp`, then `/transform-uploads/<token>`; the single-use token in the URL
     is the authorization, no bearer token is sent), which needs `add_transform` `auto`. A credential finding's
     summary and details are cut to `MCP_INLINE_TEXT_CHARS` (the transform keeps the whole report).
   - **What the run records.** Each handler call is in the run's `tool_calls` like a model's (below), marked
     `"by": "handler"`, then the handler's own record (the transform's or triage's status and `action_id`).
8. **Tools.** A definition with MCP `toolsets` is a tool loop: the model may call the
   [MCP server](mcp.md#agent-runs)'s tools in its list, as many times as its limits allow, before it answers. A
   definition without them is single-shot and gets no tools and no token.
   - **The token.** At the start of each attempt the runtime mints a delegated token for the run's principal (the
     person who started the run, or the agent's service account for a triggered run), limited to the run's project,
     naming the run, and living the run's timeout plus two minutes. The runtime calls web-api's MCP server with it
     (`NEMESIS_MCP_URL`, `http://web-api:8000/mcp`) directly, with no proxy. A retry mints a new token; a run whose
     principal is gone or disabled gets none and ends as `internal`.
   - **What the run may call.** `toolsets` is the agent's allowlist
     (`[{"server": "nemesis", "tools": ["search_files", "read_file", ...]}]`, tools named one by one). The server
     offers the run only the tools in that list that its principal holds the permission for in the run's project,
     less the write tools whose policy is `deny`; the runtime offers the model nothing outside the list either. An
     allowlisted tool the server does not offer (a permission the principal lacks, a `deny` policy; not
     `MCP_ENABLE_WRITE_TOOLS`, which governs outside clients only) is named in the run's usage (`unavailable_tools`, and a note on the run's
     page), and the run goes on without it.
   - **Writes.** `write_policy` gives each write tool in the list `auto` (runs at once), `approve` (waits on the MCP
     Actions page) or `deny` (not listed, refused); saving a definition with a write tool that has no policy is
     refused. The **untrusted-read rule** applies on top: an agent that receives text from files, through a content
     tool in its list (`read_file`, `search_content`, `get_enrichment`, `get_finding`, `search_extracted_data`) or an
     input builder other than `none`, keeps `auto` only for `tag_file` and `add_transform`; any other `auto` becomes
     `approve` unless `allow_auto_after_untrusted_read` is set. The policy in effect that the settings page (and
     `effective.write_policy` of the definitions API) shows is computed by the same code web-api enforces
     (`libs/common/common/agent_policy.py`), and web-api reads the definition at every call, so an edit applies to
     running runs from their next call. A write that answers `pending_approval` is a success for the run: the model
     is told it is queued, and the run goes on. An agent's findings and transforms are written under
     `agent:<name>`, and its queued writes name the agent and the run.
   - **What the run records.** Every call, in order, in the run's `tool_calls` (shown on the run's page): the server
     and tool; its arguments, masked (below); the object, finding and action ids its arguments name (`object_ids`,
     `finding_ids`, `action_ids`); the size of the result in characters (`result_size`, not the result); for a write,
     its `status` (`pending_approval`, `executed`, `awaiting_upload`) and `action_id`; and for a call that failed,
     `error` (the server's message, cut to 300 characters); and the `attempt` that made it. Every attempt's calls are
     kept, in order: a retried run shows the failed attempt's calls before the retry's. Masking: the secret arguments of a tool (`submit_dpapi_credential`'s `value`), any argument whose name
     says it is a secret (password, passphrase, secret, credential, masterkey, private key, API key, token, PVK) and
     any value that looks like a credential (a Nemesis API token, an `sk-` key, a JWT, a PEM private key) are
     replaced by `***` at any depth; a transform's `text` is recorded as its size; other text is cut to 200
     characters, lists to 20 items, objects to 50 keys, and nothing is kept more than three levels down. The output
     handler's calls (`"by": "handler"`, step 7) and its own record (a built-in agent's triage, say) follow the
     model's calls.
   - **Errors and limits.** A tool error (a bad argument, an unknown id, a write the policy denies) goes back to the
     model, which may try again, and counts as a call. `max_tool_calls` (default
     `AGENT_TOOL_LOOP_MAX_TOOL_CALLS`) counts every call made, failed ones too, and the run ends as `limit` when the
     model asks for more; so it does when the agent already has `MCP_MAX_PENDING_ACTIONS` writes waiting. The
     request, token and time limits apply as for any run.
   - **What stops a run mid-way.** web-api refusing the token: `401` (it expired, or its run was deleted) or `403`
     with a reason (the run is no longer running, its agent was disabled or paused, agents were paused, the AI
     assistants were switched off in the run's project, ...; [the list](mcp.md#agent-runs)). The run then ends as
     `tool`, with the reason, and is not retried. When the reason is that the run was cancelled or another worker took
     it over, the runtime stops and writes nothing, as between steps. The MCP server unreachable (connection refused,
     no connection within 10 seconds, a `5xx`) ends the attempt as `transient`, and it is retried like any transient
     failure, but only while the attempt has made no write. A retry starts the conversation again, so it would ask
     for the same writes again; an attempt that made one (executed, queued for approval, waiting for its upload, or
     sent with no answer because the connection dropped) is not retried after a transient failure, of the MCP server
     or of the model: the run ends as `tool`, saying a write had already been made. A write the server refused
     (denied, or failed) doesn't count. So a retry never repeats a write.

A request LiteLLM refuses because a budget is spent is **never retried**, whatever its status (LiteLLM answers 429 or
400): the run ends as `budget_exceeded` and the agent is paused. Ordinary rate limits and server errors are retried
(honouring `Retry-After`), and a run whose model stays unavailable is queued again after a backoff, as above.

### Triggers

**An agent's service account takes no API tokens.** The triggered runs act as the definition's `service_account`,
so a token for that account would act with its grants wherever they reach, outside any agent. web-api refuses to
create an API token for an account an agent definition names, or for `triage-agent` (409: create a separate service
account for the tool instead), a definition can't be saved naming an account that has active tokens (409: revoke them
under Settings > Accounts first), and every start of the agents service revokes the active tokens such service
accounts still have, logging each by its token id ([Authentication](authentication.md#the-agents-service-account)).

An enabled, unpaused agent with a `finding` trigger gets a run for each finding that matches the trigger's
`categories`, `min_severity` and `untriaged_only` (never triaged), unless it has had a run for that finding before
(of any kind, a manual, rerun or batch run too, but not a [test run](#test-runs), and whatever became of it: a failed or cancelled run stays so until a
person re-runs it) or created the finding itself. Each run
is queued at trigger priority, acts as the definition's service account, and works in the finding's project.

**Where triggers start runs.** Only findings in projects where a triggered run would pass the access check start
runs: the projects where the AI assistants are switched on (for the deployment and in the project) and the service
account holds, together, the agent's `run_permission`, the permissions its writes need and `findings:View`. For the
finding validator that is `assistants:RunTriage`, `findings:Triage` and `findings:View`, all of which the seeded
project role **Agent** holds (with `files:List`, `files:View`, `files:Tag`, `files:AddTransform`, `findings:List` and
`findings:Create`). The first start gives `triage-agent` that role in every project, as a global access grant, once;
Nemesis never changes the account's grants afterwards. To confine the agents to some projects, an administrator
revokes that grant (**Settings > Global access**) and grants `triage-agent` the Agent role (or a narrower custom
project role) in the projects they may work in; switching the AI assistants off in a project stops them there
([Authentication](authentication.md#the-agents-service-account)). A new project starts with the AI assistants off, so
nothing in it is triaged until someone switches them on.

A pass creates at most as many runs as the agent has free slots under its `max_concurrent_runs` (queued and running
runs count) and its `max_runs_per_hour` allowance, oldest findings first; the next ones follow as runs end. An agent
whose service account does not exist, is disabled, is not a service account, or holds what its runs need in no
project where the AI assistants are on starts nothing, and the agents page says why (as it does for a disabled or
paused agent and the global pause).

An enabled, unpaused agent with a `file` trigger gets a run for each file that matches the trigger, as its service
account, in the file's project, at trigger priority, with `{"object_id": ...}` as input (`trigger_key`
`file:<object_id>`):

- **Filters:** `mime_types` (any case), `extensions` (with or without the dot, any case) and `tags` (any of them):
  every list given must match. `has_findings` (`true` or `false`; unset: either) asks whether the file has findings,
  not counting the agent's own.
- **Guardrails, on save (422):** at least one of `mime_types`, `extensions` and `tags` (`has_findings` alone would
  match nearly every file), a `service_account`, and `input_kind` `object_id`.
- **After the enrichment.** A file is considered once its enrichment has finished: a workflow of it completed, none
  is scheduled or running, and the last ended at least 30 seconds ago (document conversion records its own workflow
  shortly after enrichment). A file whose enrichment failed or timed out gets no run.
- **No backlog.** Only files that arrived after the trigger was added, its filters last changed or the agent was last
  enabled again (the definition's `file_trigger_since`, kept by the database) get runs; files from before, or from
  while the agent was disabled, are not caught up. Run a [batch](#batches) for those. A paused agent (breaker,
  budget, the global pause) catches up when resumed.
- **Once per file**, as for findings: no run if the agent has had any run on the file before (a manual, rerun or
  batch run too; test runs don't count). An agent's own outputs don't start it: its transforms and findings are not
  files, and `has_findings` ignores its own findings. A tag it adds can't be told from a person's, so an agent that
  tags files should not filter on that tag.
- **Where:** as for findings, only projects where the AI assistants are on and the service account holds the agent's
  `run_permission`, the permissions its writes need and `files:View`. The `max_concurrent_runs` and
  `max_runs_per_hour` limits apply, oldest files first.

`POST /agents/file-trigger-preview` (`{"trigger": {"extensions": ["docx"], ...}, "agent": "<name>"}`;
`settings:Manage`) answers how many files the trigger would have matched (`last_24h`, `last_7d`, `projects`): files
that arrived in that window and finished their enrichment, in the projects the request reaches where the caller holds
`files:View` (from the web interface, the active project). The runs act as the service account, which may reach other
projects. `agent`, when given, leaves out that agent's findings for `has_findings`.

**Projects that end.** A project that is closed takes no new run or batch. When a project's data is deleted, its
queued and running runs and its running batches are cancelled first (no alert is handed back for a cancelled triage),
and its runs and batches are deleted with the rest of its data ([Housekeeping](housekeeping.md)).

Postgres is the source of truth: new findings, runs that ended, and Dapr events (`finding_alert`,
`workflow_completed`, `mcp_action_decided`) only make the dispatcher look sooner, and it looks at least every 30
seconds regardless, so a lost event delays a run and never loses it, and findings that arrived while the agents service
was down are picked up when it returns.

### Not built yet

Two pieces of the agents design are left for later. Notes for whoever builds them:

A definition listing the `action_decided` trigger can't be saved (422: "not built yet"), nor test-run.

- **Follow-up runs after a decision (`action_decided` trigger).** A write an agent queues for approval runs when a
  person approves it, but the agent never learns the outcome, so an agent can't do multi-step work with an approval
  in the middle ("confirm the finding, then tag the file and summarise"). The design: an agent whose definition lists
  the trigger gets a new run when one of its queued actions is decided (approved or rejected), acting as the original
  run's principal in the same project, with the original run's output plus the action's status, result or rejection
  note as input (read with `get_action`), `parent_run_id` set and `depth` one more, so `AGENT_MAX_DEPTH` bounds the
  chain. The event already exists (`mcp_action_decided`); the dispatcher doesn't act on it. No built-in agent needs
  it: their writes run at once.
- **Long investigations.** A run's whole history goes to the model on every request, so a long tool-calling run
  eventually overflows the model's context (large documents are not affected: they are chunked). The design: a
  history processor that replaces old tool results with a one-line stub ("result of read_file(...) trimmed; call it
  again if needed") and keeps the last few; and a source-level investigation agent as the reference example, shipped
  disabled, that picks up from a previous run on the same source by reading that run's output as untrusted input
  (Nemesis has no notes attached to a source; adding them to MCP is the alternative).

### LiteLLM keys

`AGENT_LITELLM_KEY_MODE` chooses how the agents authenticate to LiteLLM:

- **`per_agent`:** each agent gets its own LiteLLM key carrying its budget, created with LiteLLM's admin key
  (`LITELLM_ADMIN_KEY`, which Nemesis sets from `LITELLM_ADMIN_PASSWORD` for the bundled LiteLLM). LiteLLM refuses an
  agent that spent its budget; the run ends as `budget_exceeded` and the agent is paused. The keys (alias
  `nemesis-agent-<name>`) are kept in the agents' own table (`agent_litellm_keys`, readable only by the agents
  service's role and the database owner), and each agent's spend is read from LiteLLM.
- **`single`:** every agent uses one key: `LITELLM_API_KEY` if set (for a LiteLLM you don't run, where Nemesis has no
  admin key), else the key Nemesis provisions as today. LiteLLM can't tell the agents apart, so Nemesis keeps each
  agent to its budget from the spend it records for each run, and pauses an agent whose spend over its budget period
  reached its budget.
- **`auto`** (the default): `per_agent` when the admin key is set (always, with the bundled LiteLLM), else `single`.

In `single` mode without `LITELLM_API_KEY`, a key LiteLLM couldn't provision at startup (LiteLLM not ready yet) is
provisioned at the first run; until then runs end as `transient` and are retried.

### A LiteLLM you don't run

The agents can use a LiteLLM gateway outside Nemesis (one your organisation already runs, or one on the host):

- `LITELLM_API_URL` (`nemesis.toml`: `[llm] litellm_url`; default `http://litellm:4000`, the bundled one): its
  address, without `/v1`.
- `LITELLM_API_KEY` (`nemesis.toml`: `[secrets] litellm_api_key`, or `.env`): a virtual key it issued. With it set
  and no admin key, the agents run in `single` mode: every agent uses this key, and Nemesis keeps each agent to its
  budget from the spend it records per run. The key needs no admin rights.
- The gateway must serve a model named `default` (the agents' and the chatbot's) to that key, and answer
  `/v1/chat/completions` and `/v1/models`. Phoenix's pricing sync reads `/model/info` and needs the admin key;
  without it, pricing is not synced.
- **Reaching it.** The agents container is on Nemesis's internal network, which has no route out. With Docker Compose
  a gateway outside that network can't be reached yet (the [egress proxy](network.md#the-egress-proxy) has no role
  for the agents), so run the gateway as a container on that network. With Helm, the NetworkPolicies do not restrict
  the agents' egress.

### Chaining to another LiteLLM

The bundled LiteLLM can serve its `default` model from another LiteLLM gateway (any OpenAI-compatible endpoint), with the gateway's address and key kept out of git. This differs from [a LiteLLM you don't run](#a-litellm-you-dont-run): the agents still talk to the bundled LiteLLM, which forwards the model calls to the upstream, so they need no route out and their per-agent keys and budgets keep working. It is the recommended way to use a gateway you don't run.

In short: copy `infra/litellm/config.upstream.example.yml` to `infra/litellm/config.local.yml` (git ignores it), set `[llm] litellm_config`, `[llm] upstream_litellm_api_base` (with `/v1`) and `[secrets] upstream_litellm_api_key`, allow the host in `[egress] llm` (and its port in `[egress] ports`), put the model's prices in `model_info`, and start with `--llm`. The full guide, with how to verify it, a troubleshooting table, how to keep the URL and key out of git and what Kubernetes needs, is [Using Another LiteLLM as the Model Provider](llm_upstream.md).

### Database access

The agents service logs in to the database as its own role, `nemesis_agents`, never as the database owner. Its
password, `NEMESIS_AGENTS_DB_PASSWORD`, is generated like the other secrets (`.env`, or `[secrets]
nemesis_agents_db_password` in `nemesis.toml`; Helm `credentials.agentsDbPassword`), and Postgres sets it when its data
volume is first created. The service reads it through its Dapr sidecar.

What the role may do (`infra/postgres/01-schema.sql`, "THE AGENTS SERVICE"):

- **The agents' own tables** (`agent_definitions`, `agent_runs`, `agent_batches`, `agent_spend`,
  `agent_global_pause`, and `agent_litellm_keys`, the LiteLLM keys it made): everything.
- **Read** what the dispatcher, the input builders, the access check before them and the triage consensus read:
  projects, files (`files_enriched`), their `transforms`, findings and their triage history, of the MCP actions
  only whether an action was an agent's, and of the enrichment `workflows` only a file's id, status, start and run
  time (when its enrichment finished, for the file trigger). It reads these in every project: a run's principal is checked before
  anything is read for it (enabled, the AI assistants on in the run's project, holding what the agent needs there),
  and the dispatcher queues runs only where that check would pass. Row-level security still applies to it: it has
  read policies on these tables only, not `BYPASSRLS`.
- **The `auth` schema:** what checking its callers' delegated tokens takes (it accepts no other kind of token), a run
  principal's project access and the tool switches, the agents' service accounts, and minting each run's delegated
  token for the MCP server. Not passwords or token hashes.
- **Nothing else.** Every other change an agent makes to Nemesis data (triage, transforms, findings, tags) goes
  through web-api's MCP tools, as the run's principal and under the agent's write policy. Two writes can't, and each
  goes through a database function that does only that one thing:
  - `agents.record_triage_failure`: the finding validator's `not_triaged` row when a triage run fails for good (the
    run has ended, so web-api no longer takes its token). It writes the row only for a failed (or budget-refused)
    triage run that has a finding, once per run, and not when the run's own `triage_finding` call already triaged
    the finding; under the username the run's other rows take.
  - `agents.revoke_agent_account_tokens`: at start, the agents' service accounts' API tokens (see
    [Triggers](#triggers)).
  - `agents.approved_run_agent_action`: whether a `run_agent` action a person approved is the one web-api says
    started a run (a yes or no; it reads nothing else of the MCP actions).
- **Phoenix's and LiteLLM's databases** (on the same server, holding no Nemesis data): it may connect and call one
  function in each, and read or write none of their tables. `nemesis.set_model_pricing` in Phoenix's sets the price
  per token of the `default` model alias, so that Phoenix shows what each traced call cost (the pricing sync, at the
  service's start); it only ever writes its own `litellm` model entry, never a built-in one. `nemesis.spend_totals` in
  LiteLLM's returns the sums the settings page shows (`GET /api/agents/spend-data`): spend, tokens and requests, no
  log, key or setting. Phoenix and LiteLLM create their tables at their first start; the functions are created with
  their databases (as `nemesis_phoenix` and `nemesis_litellm`, which own them) and find the tables when called. No other limited role may connect to these two databases.

Minting a run's token means the service can act as any user, so it stays as trusted as web-api. What the role takes
away is every way to change Nemesis data other than the MCP tools: a built-in agent's writes are bound by its
definition's write policy and the approval queue.

The service never holds the database owner's login, nor another role's: its `POSTGRES_USER` and `POSTGRES_PASSWORD`
are `nemesis_agents` and `NEMESIS_AGENTS_DB_PASSWORD` (or an IAM token for `nemesis_agents` on RDS), and its Dapr secret
scope allows only that login and where the database is. Its sidecar loads no state store (the agents run no Dapr
workflows). On Kubernetes, like every Dapr app, its sidecar reads a secrets file of its own
(`nemesis-dapr-secrets-agents`), and it reaches Postgres only through pgbouncer, which routes Phoenix's and LiteLLM's
databases for it.

What else the service reaches: the object store (reading file text for its builders), web-api's MCP server, LiteLLM,
Phoenix (traces), the egress proxy (the chatbot's connectors), and pub/sub, where each component limits it to the
topics it uses ([Dapr topic scopes](https://docs.dapr.io/developing-applications/building-blocks/pubsub/pubsub-scopes/)):
it subscribes to `finding_alert` and `workflow_completed` (component `agents`) and `mcp_action_decided` (component
`mcp`), and publishes only `finding_triage_cancelled` (component `alerting`, a cancelled triage run's finding handed
back to alerting).

An existing deployment's database was created before this role had a password, its own key table and the functions
in Phoenix's and LiteLLM's databases: start from a fresh database (as with every Nemesis upgrade), or the agents service
can't log in, keep its keys, sync Phoenix's prices or show the spend totals.

## Agent Details

### Finding Validator

The `finding-validator` agent uses the configured LLM to triage findings as true_positive, false_positive, or needs_review, from the finding's summary and the file's path. It gives a 1-sentence reason for the decision along with a confidence score, and for a true positive a 1-sentence risk statement. Automated triage values are displayed in the main file-listing interface with a small robot icon for agent-powered triage. Mousing over the robot icon will give the explanation and confidence score:

![Nemesis Agents Finding Triage](images/agents_finding_triage.png)

Clicking the finding will give more details along with the risk statement if applicable:

![True Positive Finding Details](images/agents_true_positive_details.png)

It runs on every new finding that has never been triaged, except the categories "extracted_hash", "yara_match" and "extracted_data", each finding as its own run (several at once, within the concurrency limits above). Each run acts as the `triage-agent` service account, and only in the projects where the AI assistants are switched on and that account holds `assistants:RunTriage`, `findings:Triage` and `findings:View` ([Triggers](#triggers)): web-api gives it the seeded project role Agent in every project once; an administrator can confine it to some projects, and the other projects' findings are then left untriaged. Its decisions are recorded under `triage-agent`, through the MCP server's `triage_finding` (so each is an MCP
action, and the findings page shows it as "via MCP"; [How a run is built](#how-a-run-is-built), step 7).

Alerting holds a finding's alert until its LLM triage: every outcome either leaves a triage row (alerting then alerts on the decision) or, for a cancel, hands the alert back, so alerting is never left waiting:

| Outcome                                                                     | Triage row                                          |
| --------------------------------------------------------------------------- | --------------------------------------------------- |
| the model triaged it                                                        | its decision, explanation, confidence (and context) |
| the finding has no summary                                                  | `not_triaged`, "No summary available"               |
| `TRIAGE_CONSENSUS_THRESHOLD` (3) of the file's other findings agree         | that decision, confidence 1.0, no model call        |
| the run failed for good (bad output, a limit, configuration, a failed retry, budget spent, its worker lost, a handler tool not offered) | `not_triaged`, "Validation error: ..." (not through MCP: the run has ended, so web-api no longer takes its token; written by a database function, once per run, and not when the run's own `triage_finding` call already triaged the finding: [database access](#database-access)) |
| a transient failure with an attempt left                                    | none yet: the run is retried                        |
| refused because `triage-agent` no longer holds what triage needs in the finding's project, or the AI assistants were switched off there | none |
| cancelled by a person (queued or running, by itself or with its batch)      | none: the finding stays untriaged, and alerting sends its alert now as an untriaged finding, noting "LLM triage was cancelled" (unless another triage run of the finding is still queued or running, or it has been triaged since), once per finding |

The consensus counts only the agent's own decisions (not a person's, nor one an outside MCP client made). A blank
explanation from the model is recorded as "(no explanation given)", and a decision other than `true_positive` has
no context (it had an empty one).

### Credential Analyzer

The `credential-analyzer` agent examines a file's text for any credentials that might be present. It does **not** run automatically, but is started manually from a file details interface:

![Agent Credential Extraction](images/agent_credential_extraction.png)

Once processing is complete, a markdown file will appear with any results in the transforms tab (replacing the previous analysis), and when it found credentials, a `credential` finding (severity 8, origin `agent:credential-analyzer`), both written through the MCP server as the person who started it:

![Agent Credential Extraction Results](images/agent_credential_extraction_results.png)

### Text Summarizer

The `text-summarizer` agent summarizes a file's text. Like the credential analyzer, it does **not** run automatically, but is started manually from a file details interface. After processing, it will display the markdown-formatted text summary (replacing the previous one). A very long text is summarized in pieces whose summaries are then combined:

![Agent Text Summarizer](images/agent_text_summarizer.png)

### Text Translator

Almost the same as the text summarizer, the `translator` agent can be started manually for appropriate documents, with a target language to translate the entire document to (English when none is given). Each language gets its own tab; translating into the same language again replaces it. A long text is translated in pieces of about 8,000 characters, in order, so that each piece's translation fits in one model response (many models stop at 4,096 output tokens unless configured otherwise); up to 40 pieces, about 320,000 characters, after which the run ends as `limit` before any model call:

![Agent Translate](images/agent_translate_prompt.png)

### Report Generator

The `report-synthesizer` agent is used in the [Reporting](./reporting.md) interface to synthesize various statistical and finding details for a particular source, or the entire system, into an LLM-driven report. It needs `reports:Generate` in the project the report is written in (the active project, or the one project where the caller holds it), where the AI assistants must be switched on; the report's figures are gathered for the person asking, from what they may read, and the page waits for the run (up to about two minutes).

### Chatbot

The Chatbot agent powers the "Chatbot" icon in the left navigation panel. This allows operators with `assistants:Chat` to chat over Nemesis data, powered by the [MCP server's](mcp.md) read tools, run as the asking user, so it answers only from what they may read where the AI assistants are switched on ([Authentication](authentication.md#agents)).

![Nemesis Chatbot](images/nemesis_chatbot.png)

The chatbot runs as the built-in `chatbot` definition (Settings > Agents): read-only MCP tools, no triggers, one run
per message (`trigger_type` `chat`) acting as the person chatting in the chat's project, seen only by them. It can't be
started from a run, a batch or a test run (`409`); its `max_context_tokens` limit (else the model's, else `CHAT_DEFAULT_CONTEXT_TOKENS`) caps how long a chat may get, and
failed chat turns never trip the [breaker](#the-agent-runtime). See [Chats](chatbot.md#chats-the-chat-api).

### Metrics

With `--monitoring` (Helm: `monitoring.enabled`) and `--llm`, Prometheus scrapes the agents service's `GET /metrics` (port 8000, internal only, no token: agent names and counts, nothing else), and Grafana has a **Nemesis Agents** dashboard (`/grafana`, under Help for users with `system:Operate`): runs queued and running per agent, runs finished per minute by outcome and by agent, failures by class, chat turns, and a table of paused agents. They sit beside Phoenix's traces, which show what a run did; these show how many there are and how they end.

| Metric | Type | Labels | What it counts |
|---|---|---|---|
| `nemesis_agent_runs_queued` | gauge | `agent` | Runs waiting to be claimed (a retry waiting out its backoff counts). Test runs are not counted |
| `nemesis_agent_runs_running` | gauge | `agent` | Runs being worked on. Test runs are not counted |
| `nemesis_agent_paused` | gauge | `agent` | 1 while the agent is paused, else 0 |
| `nemesis_agent_paused_info` | gauge | `agent`, `reason` | 1 for each paused agent, `reason` `breaker` (failed runs in a row), `budget` or `manual`; and for each agent held for a full approval queue, `reason` `approval_queue` (it is then not `nemesis_agent_paused`) |
| `nemesis_agents_globally_paused` | gauge | none | 1 while every agent is paused (`AGENTS_PAUSED` or the switch) |
| `nemesis_agent_runs_finished_total` | counter | `agent`, `outcome`, `trigger_type`, `failure_class` | Runs that ended: `outcome` is `succeeded`, `failed`, `cancelled`, `budget_exceeded` or `skipped`; `trigger_type` is `manual`, `finding`, `file`, `batch`, `chat` or `test`; `failure_class` is `transient`, `model`, `limit`, `tool` or `internal` for a failed run, else `none` |
| `nemesis_agent_metrics_refreshed_timestamp_seconds` | gauge | none | When the gauges were last read from the database |

- The gauges are read from the database at a scrape (one grouped query, reused for 5 seconds), so every replica reports the same numbers: aggregate them with `max by (agent)`, not `sum`. The counter is per replica: `sum` it. A replica that restarts starts its counter at 0, which `rate()` and `increase()` handle.
- A retry is not an end: the run is counted once, when it ends. A run that timed out is `failed` with `failure_class` `limit`. A run whose worker went away and had no attempt left is `failed` with `internal`. Runs cancelled in bulk (a batch cancel, a project's expunge) are counted `cancelled`.
- Chat turns are the same counter with `trigger_type="chat"`, not a second metric, so the outcome and `failure_class` queries work for them too; the dashboard has a panel of chat turns alone, and its other rate panels include them. Test runs are labelled `test` rather than dropped: the gauges and the dashboard's panels leave them out, and a query can still ask for a draft's failures.
- Labels are bounded: agent names are the definitions, the others are fixed sets. No run, user, project or file ID is ever a label.

## The Nemesis Web Interface

### Phoenix LLM Tracing

When the `--llm` flag is passed to `./tools/nemesis-ctl.sh`, [Arize Phoenix](https://github.com/Arize-ai/phoenix) is deployed (available at the /phoenix route) to allow tracking of the inputs/outputs sent to the LLM.

![Arize Phoenix Tracing](images/arize_phoenix_tracing.png)

When Arize Phoenix is deployed, the Nemesis frontend will dynamically display links to the Phoenix interface in the Help menu.

![Nemesis Dynamic Help Menu](images/nemesis_dynamic_help_menu.png)

### LiteLLM Interface

If the lm profile is used and LiteLLM is deployed, the Nemesis frontend will dynamically display links to the LiteLLM in the Help menu as well. Clicking on the link you can log in with `admin` and the LiteLLM master key: `sk-` followed by `LITELLM_ADMIN_PASSWORD` (generated on the first start: `nemesis config show --secrets` prints it, or read it from `.env`), or on Kubernetes `kubectl get secret nemesis-secrets -n <namespace> -o jsonpath='{.data.LITELLM_MASTER_KEY}' | base64 -d`. This interface can give you additional breakdowns for tokens and costs.

The `/llm` route is one of the [operations tools](authentication.md#the-operations-tools): it opens for users with `system:Operate`, and a script proves that with its Nemesis API token in the `Authorization` header. LiteLLM is therefore configured (`litellm_key_header_name` in `infra/litellm/config.yml`) to read its own API keys from the `x-litellm-api-key` header instead. To call the LiteLLM API through Nemesis, send both:

```bash
curl -H "Authorization: Bearer $NEMESIS_API_TOKEN" -H "x-litellm-api-key: Bearer sk-..." https://<nemesis>/llm/models
```

Right after logging in, the LiteLLM UI sends a few requests (`/user/available_users`, `/health/license`, `/api/plugins`) before it switches to that header, so they fail and it may show a "Failed to load users" message. The rest of the UI works normally.


![LiteLLM Main Interface](images/litellm_main_interface.png)
