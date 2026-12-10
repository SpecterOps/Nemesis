# Nemesis Chatbot

The `Chatbot` icon on the left navigation bar is dynamically enabled when the `--llm` profile is used.

## Usage

In order to use the Chatbot, see [agents.md](./agents.md) on configuring LLM functionionality.

Once enabled, the Chatbot interface allows operators to chat over Nemesis data, powered by [query tools](https://github.com/SpecterOps/Nemesis/blob/main/projects/agents/agents/mcp/tools.yaml).

![Nemesis Chatbot](images/nemesis_chatbot.png)

History is automatically preserved and used when conversing with the chatbot - this will increase the number of tokens (tracked at the top of the page along with cost) used but allow for multi-turn conversations. You can clear the history with the "Clear History" button - a warning will also show when the conversation passes 50k tokens:

![Nemesis Chatbot Token Warning](images/nemesis_chatbot_token_warning.png)

## Settings

The Settings gear icon at the top of the page allows you to modify the temperature, system prompt, and/or whether to use the conversation history:

![Nemesis Chatbot Settings](images/nemesis_chatbot_settings.png)

## Access

The chatbot uses a user's connectors (outside MCP servers) only when every project it reads has its **Connectors** switch on (the project's **Tools** tab, off in new projects): what is asked, and what the chatbot reads, then reaches those servers ([Data Lifecycle](data_lifecycle.md#what-leaves-nemesis)).

The chatbot is part of the AI assistants tool: a user needs `assistants:Chat` in the active project, and the tool switched on for the deployment and the project (see [authentication.md](./authentication.md)). Its query tools run as the asking user, so the database shows them only what that user may read: the active project only, and in it only the data of the tools they hold read permissions for (`files:List`, `findings:List`, `credentials:ViewDpapi`, `credentials:ViewChromium`, ...). A question about data the user can't see gets no rows, not an error.

## Connectors

The chatbot can also use MCP servers outside Nemesis, as the user who is asking. An administrator adds a connector under **Settings > Connectors**, and each user connects their own account under **Settings > Connections**. While connected, the chatbot gets that server's tools (named `<connector>_<tool>`) for that user's questions, and the other system applies that user's access. See [Connectors](./authentication.md#connectors), including what to consider before adding one.

## Query tools

The query tools run inside the agents service, which is not reachable from outside Nemesis. Each call runs one SQL statement as the database role `nemesis_api`, named for the asking user, in a read-only transaction (the same row-level security as the web API's queries). Nemesis also has a separate [MCP server](mcp.md) at `/api/mcp` for outside AI clients; the chatbot does not use it.
