# Nemesis Chatbot

The `Chatbot` icon on the left navigation bar is dynamically enabled when the `--llm` profile is used.

## Usage

In order to use the Chatbot, see [agents.md](./agents.md) on configuring LLM functionionality.

Once enabled, the Chatbot interface allows operators to chat over Nemesis data, powered by the [MCP server's](mcp.md) read tools.

![Nemesis Chatbot](images/nemesis_chatbot.png)

Chats are kept on the server (see [Chats](#chats-the-chat-api)), so a reload or another browser shows them again:

- **Chats list** (the panel on the left): your chats in the active project, most recently used first; **New chat**
  starts an empty one (it is created with its first message), and the trash icon on a chat deletes it after asking.
  Opening a chat puts its id in the address (`/chatbot/<id>`). Changing the active project shows that project's chats.
- **Tool lines**: while the chatbot looks things up, each tool it calls shows as a line in its answer with the tool's
  name, a short summary of the arguments, and whether it is running, done or failed. Results are never shown there.
- **Ask the chatbot**: the file page and a finding's details have this button for those who may chat in the project.
  It starts a chat that knows which file or finding it is about (the chat's header says so); the model reads the
  content with a tool when a question needs it.
- A message is answered even if you leave the page: the turn finishes on the server and the chat shows it when opened
  again. While one is answering, the chat takes no other message; a chat opened while its message is still being
  answered shows "Answering..." and reads the chat every few seconds until the answer is stored.

### The token and cost bar

The bar above the input shows the size of the chat's last request against the limit (`142k / 200k`, with a thin
progress bar) and the chat's totals: input tokens, output tokens and cost. It updates after each model request while an
answer is written. A cost marked `~` is estimated from the model's price (the gateway reported none); `+` or "some
requests unpriced" means some requests have no known price, so the real cost is higher.

| Context used | The bar |
|---|---|
| under 60% | blue |
| from 60% | amber, with a note: long chats make replies slower and costlier |
| from 85% | red |
| 100% | the chat takes no more messages: **New chat**, or **New chat from a summary** (one model request) |

The warning is about the size of the context, not the totals: every message re-sends the whole chat, so the totals grow
fast in a long chat. Nothing is trimmed or summarized behind your back.

### Large files

The chatbot reads a file a slice at a time (`read_file`, about 8,000 characters a call), so in a large file it should
search first and then read around what it found. Ask for that when it matters: "find the failed logins in this log",
"which IP addresses appear in this file, and how often?".

- In one file, `search_content` with a `pattern` (a regular expression, RE2 syntax: no backreferences or lookaround)
  lists the matching lines with their line numbers and offsets, and with `group_by=["match"]` counts each distinct
  match (every IP address and how often it occurs). Patterns search one file at a time; words search across files.
  One call scans up to 50 million characters or 5 seconds and says where to continue. See
  [A pattern in one file](mcp.md#a-pattern-in-one-file).
- Only text Nemesis indexed can be searched. Text it did not index (a text file not indexed yet, a summary or other
  transform) can be read only from its first 1 MiB, and can't be searched by words or patterns.
- A pattern search returns file content, so it counts as reading files: connector tools are withheld afterwards, as
  for `read_file` ([below](#connector-tools-are-withheld-after-reading-files)).

### Connectors off in a chat

When the chat reads content from files or findings, a note under the messages says that connector tools are off for the
rest of the chat, and why ([details](#connector-tools-are-withheld-after-reading-files)). Start a new chat to use them
again; a new chat from a summary of that chat keeps them off.

The chatbot's system prompt and its limits (including the context limit, `max_context_tokens`) are part of its
definition: **Settings > Agents > Chatbot**.

## Access

The chatbot uses a user's connectors (outside MCP servers) only when every project it reads has its **Connectors** switch on (the project's **Tools** tab, off in new projects): what is asked, and what the chatbot reads, then reaches those servers ([Data Lifecycle](data_lifecycle.md#what-leaves-nemesis)).

The chatbot is part of the AI assistants tool: a user needs `assistants:Chat` in the active project, and the tool switched on for the deployment and the project (see [authentication.md](./authentication.md)). Its read tools run as the asking user, so they show only what that user may read: the active project only, and in it only the data of the tools they hold read permissions for (`files:List`, `findings:List`, `credentials:ViewDpapi`, `credentials:ViewChromium`, ...). A question about data the user can't see gets no rows, not an error.

## Connectors

The chatbot can also use MCP servers outside Nemesis, as the user who is asking. An administrator adds a connector under **Settings > Connectors**, and each user connects their own account under **Settings > Connections**. While connected, the chatbot gets that server's tools (named `<connector>_<tool>`) for that user's questions, and the other system applies that user's access. See [Connectors](./authentication.md#connectors), including what to consider before adding one.

## Chats (the chat API)

The chatbot runs on the [agent runtime](agents.md#the-agent-runtime) and the [MCP server](mcp.md). It keeps each
conversation on the server; the Chatbot page uses the routes below.

### How a chat works

- A chat belongs to the person who started it and to one project: the project they work in when it is created (with an
  API token and no `X-Nemesis-Project`, the one project where they hold `assistants:Chat`). Nobody else sees it, an
  administrator included: another user's chat is answered `404`, as one that doesn't exist. Every route needs
  `assistants:Chat` in the chat's project, with the AI assistants switched on there.
- Each message is answered by the built-in `chatbot` agent (**Settings > Agents**) as one agent run (`trigger_type`
  `chat`) acting as the person chatting, in the chat's project only. The run is shown in Agent runs only to that person,
  holds no chat text (its tool calls, with masked arguments, show what was looked up), and is deleted with the chat.
- The chatbot reads Nemesis through the MCP server's read tools (`get_overview`, `search_files`, `read_file`,
  `search_findings`, ...), with what the person may read there. It can't change anything: its definition may name read
  tools only, and saving it with a write tool is refused.
- A turn is started at once, not queued. It is refused while the chatbot is disabled or paused, or every agent is
  paused (`409 unavailable`), while the chatbot already answers `max_concurrent_runs` messages (`429 busy`, 8 by
  default), while the same chat is still answering (`409 turn_in_progress`), and in single-key mode when its budget is
  spent (`409 budget_exceeded`). A turn that fails is reported in the stream and kept in the chat as failed; it is not
  retried, and failed turns never pause the chatbot (a LiteLLM budget refusal still does, as for every agent).
- If the agents service restarts during a turn, the turn's run ends as failed once its lease runs out (the turn's
  timeout plus two minutes), and the chat keeps no record of that message: send it again.
- A chat opened from a file's or a finding's page tells the model which one (kind and id), never its content: the
  model reads it with a tool when the question needs it.
  The chat also keeps a short `label` for it (the file's name, the finding's name) for its header, read when the chat
  is created and only if the person may see that file or finding; the model is not given it.

### Working notes

Text the chatbot writes before a tool call is shown as a working note: while it answers, notes and tool lines appear
together in small muted text and the answer below at full size; when the turn ends they fold into one line (for
example "3 tool calls · 2 notes") that opens on a click. Only the text after the last tool call is the answer, so the
chatbot is told to put everything that matters there.

### Connector tools are withheld after reading files

A user's [connectors](#connectors) are offered in a chat as tools named `<connector>_<tool>`, when the chat's project
has its **Connectors** switch on. Once the chat calls a tool that returns content from files or findings
(`read_file`, `search_content`, `get_enrichment`, `get_finding`, `search_extracted_data`), connector tools are
withheld for the rest of the chat, starting with the next model request of the same message. The chat shows that it
happened, when, and why.

Why: text planted in a collected file could tell the model to send data out through a connector. Once the model has
read such text, it can't be trusted with tools that reach outside Nemesis.

- Looking up records (`get_file`, `search_files`, `search_findings`, ...) does not withhold them, nor does opening a
  chat from a file's or finding's page: only a tool call that reads content does.
- It lasts for the whole chat and can't be undone. To use connectors again, start a new chat.
- A new chat started from a summary of a chat whose connectors were withheld starts with them withheld: the summary
  carries what that chat read.
- Search and lookup results can still contain text from files (paths, a finding's excerpt). They don't withhold the
  connectors.

### How long a chat may get

Every message sends the whole chat so far to the model. The chatbot's `max_context_tokens` limit (Settings > Agents >
Chatbot > Limits) caps the size of one request; without it, the model's input limit as LiteLLM reports it (this needs
`LITELLM_ADMIN_KEY`), else the `CHAT_DEFAULT_CONTEXT_TOKENS` setting (250,000 by default; 1,000 to 10,000,000;
`nemesis.toml` `[llm] chat_default_context_tokens`, `llm.agents.env.chatDefaultContextTokens` in the Helm values). The
Limits tab shows the value in effect as the field's placeholder, and the agents service reports it as
`effective.context_limit` (`tokens`, `source`: `definition`, `gateway` or `setting`; `model_input_tokens`;
`default_tokens`) on the chatbot's definition (`GET /agents/definitions/chatbot`). Once the chat's last request reached it, a new message is refused
(`409 context_full`): start a new chat, or a new chat from a summary of this one. A summary is one model request,
counted and costed as a run of the chatbot.

Each chat shows its input and output tokens and its cost so far. The cost is LiteLLM's figure when it reports one;
otherwise it is estimated from the model's price (`cost_estimated`), or marked incomplete (`cost_incomplete`) when no
price is known.

### How long chats are kept

Chats, with the agent runs of their turns, are deleted `CHAT_RETENTION_DAYS` (default 90) after their last message, by
[housekeeping](housekeeping.md); `0` keeps them until the project's data is deleted. A chat is also deleted with its
project's data and with its user's account, and its owner can delete it at any time.

### Chat API

All routes are under `/api`, need `assistants:Chat` in the chat's project and the LLM services (`404` without them),
and act on the caller's own chats only.

| Route | |
|---|---|
| `POST /chat/sessions` | `{context?: {kind: "file" \| "finding", id}, from_session?: <chat id>}`: a new chat; with `from_session`, started from a summary of that chat (one model request) |
| `GET /chat/sessions?limit=&offset=` | the caller's chats in the project, most recently used first |
| `GET /chat/sessions/{id}` | the chat with its `messages` (each turn has `reply`, all the text it wrote, and, in order, `steps`: `{kind: "note", text}` and `{kind: "tool", id, tool, args, ok}` entries, and `answer`, the text after the last tool call, empty when the turn did not end in text), `totals`, `last_context_tokens`, `max_context_tokens`, `context_full`, `connectors_withheld` (`{at, reason}` or null) and `turn_running` (a message of it is queued or being answered). A chat opened from a page has `context: {kind, id, label}` |
| `DELETE /chat/sessions/{id}` | deletes the chat, its messages and their runs (`409 turn_in_progress` while a turn runs) |
| `POST /chat/sessions/{id}/messages` | `{message}`: answered as server-sent events (below) |

A message refused before its turn starts is answered with JSON `{detail, code}`: `404 not_found`,
`409 context_full`, `409 turn_in_progress`, `409 unavailable`, `409 budget_exceeded`, `429 busy`, `422` for an empty
message or one over 32,000 characters.

Otherwise the answer is `text/event-stream`, each event `event: <name>` and `data: <JSON>`, in this order:

| Event | Data |
|---|---|
| `start` | `{run_id, session_id}` |
| `text` | `{delta}`: the next piece of the answer |
| `tool_start` | `{id, tool, args}`: `args` a short summary of the arguments (secrets masked, at most 200 characters) |
| `tool_end` | `{id, tool, ok}`: never the tool's result |
| `usage` | after each model request: `{request: {input_tokens, output_tokens, cost}, context_tokens, totals: {input_tokens, output_tokens, cost, cost_estimated, cost_incomplete}, max_context_tokens}`; `cost` is null when unknown |
| `connectors_withheld` | `{reason, tool, had_connectors}`, once, when the chat withholds its connector tools |
| `done` | `{run_id, sequence, totals, context_tokens, max_context_tokens, context_full}` |
| `error` | `{code, message, run_id, sequence}`: `code` one of `model`, `tool`, `limit`, `budget_exceeded`, `unavailable`, `cancelled`, `internal`, or `stream_lost` when web-api lost the stream (the turn goes on and is stored: reload the chat) |

A comment line (`: keepalive`) is sent every 15 seconds while nothing else is. The turn finishes and is stored even if
the client goes away.
