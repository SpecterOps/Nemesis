# Nemesis Chatbot

The `Chatbot` icon on the left navigation bar is dynamically enabled when the `--llm` profile is used.

## Usage

In order to use the Chatbot, see [agents.md](./agents.md) on configuring LLM functionionality.

Once enabled, the Chatbot interface allows operators to chat over Nemesis data, powered by a Postgres MCP server and [custom query functions](https://github.com/SpecterOps/Nemesis/blob/main/projects/agents/agents/mcp/tools.yaml).

![Nemesis Chatbot](images/nemesis_chatbot.png)

History is automatically preserved and used when conversing with the chatbot - this will increase the number of tokens (tracked at the top of the page along with cost) used but allow for multi-turn conversations. You can clear the history with the "Clear History" button - a warning will also show when the conversation passes 50k tokens:

![Nemesis Chatbot Token Warning](images/nemesis_chatbot_token_warning.png)

## Settings

The Settings gear icon at the top of the page allows you to modify the temperature, system prompt, and/or whether to use the conversation history:

![Nemesis Chatbot Settings](images/nemesis_chatbot_settings.png)

## Access

The chatbot's query tools read every project, so it is only available to users whose role holds both `chatbot:Use` and `projects:AccessAll` (the built-in Manager and Admin roles; see [authentication.md](./authentication.md)). A role can't be given `chatbot:Use` without `projects:AccessAll`, and an API token limited to some projects can't use the chatbot.

## Connectors

The chatbot can also use MCP servers outside Nemesis, as the user who is asking. An administrator adds a connector under **Settings > Connectors**, and each user connects their own account under **Settings > Connections**. While connected, the chatbot gets that server's tools (named `<connector>_<tool>`) for that user's questions, and the other system applies that user's access. See [Connectors](./authentication.md#connectors), including what to consider before adding one.

## MCP

The query tools the chatbot uses run inside the agents service and are not reachable from outside Nemesis. Nemesis also has a separate [MCP server](mcp.md) at `/api/mcp` for outside AI clients; the chatbot does not use it yet.
