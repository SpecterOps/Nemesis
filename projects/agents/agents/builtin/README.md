# Built-in agent definitions

One `<name>.yaml` per built-in agent, each an `AgentDefinition` (`agents/definitions.py`) whose `name` is the file's
name. `definitions.load_seed_files()` reads them and `definitions.seed_builtins()` writes them at startup: a built-in
row nobody has edited takes the current file, an edited one is kept, and "reset to default" restores the file.

| File                      | Builder            | Handler               | Writes (MCP tool, write_policy)                                       |
|---------------------------|--------------------|-----------------------|-----------------------------------------------------------------------|
| `finding-validator.yaml`  | `finding_triage`   | `triage`              | a triage entry (`triage_finding`, auto; on failure a direct row)      |
| `text-summarizer.yaml`    | `file_text`        | `transform`           | a `text_summary` transform (`add_transform`, auto)                    |
| `translator.yaml`         | `translation_text` | `translation`         | a `text_translation` transform per language (`add_transform`, auto)   |
| `credential-analyzer.yaml`| `file_text`        | `credential_analysis` | an `llm_extracted_credentials` transform and a finding (`add_transform`, `create_finding`, both auto) |
| `report-synthesizer.yaml` | `report_data`      | `none`                | nothing: the report route returns the run's output                    |

The handlers write through web-api's MCP write tools as the run's principal (`common.agent_policy.HANDLER_TOOLS` names
them per handler); each needs a `write_policy` entry (`MCP_ENABLE_WRITE_TOOLS` governs outside clients only: agent runs get the write
tools their definitions allow either way).

## Writes that stay direct

Every data write of an output handler (a triage entry, a transform, a finding) goes through an MCP write tool, so it is
an action: it meets the definition's `write_policy`, shows on the MCP Actions page and counts against the agent's
approval queue. The writes that do not are these, and why:

| Write | Who writes it | Why it is not an MCP call |
|-------|---------------|---------------------------|
| The finding-validator's `not_triaged` row when a run fails for good (`triage_failed`) | the schema's `agents.record_triage_failure()`, a SECURITY DEFINER function: `nemesis_agents` may write no triage row itself | web-api accepts a run's token only while the run is `running`, and the run often failed because it could not call tools (its agent paused, the assistants switched off); alerting holds a finding's alert until its triage row, so a row must come whatever happened. The function writes it once, only for a failed triage run of a finding, and not when one of the run's actions already triaged it |
| The finding-validator's cancel handler (`triage_cancelled`) | a Dapr pub/sub message (`FindingTriageCancelled`) to alerting | not a data write: it tells alerting to send the finding's alert as untriaged, since a cancelled run writes no row |
| A transform's text above `MCP_INLINE_TEXT_CHARS` | the runtime PUTs it to web-api's `/transform-uploads/<token>` | still the `add_transform` action: only the bytes travel apart from the call, the action and its policy are the same |
| The run itself: its status, output, usage and tool calls, the spend ledger, the breaker's and budget's pause, chats and their messages | the agents service, in its own tables | the agents service's state, not an agent's result in a project; no tool and no policy applies. The chatbot has no write tool at all |

The `report-synthesizer` writes nothing: the report route returns the run's output. A handler that needs a write not
listed here should get a tool first; a direct write by the agents service needs a SECURITY DEFINER function like
`agents.record_triage_failure()`, since the role reads little and writes nothing outside its own tables.

The built-in hooks and output types are in `hooks.py` (imported by `agents.definitions`, so they are registered before
any definition is checked). A definition that isn't built-in can't use them.
