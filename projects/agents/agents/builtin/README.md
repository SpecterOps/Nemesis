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

The built-in hooks and output types are in `hooks.py` (imported by `agents.definitions`, so they are registered before
any definition is checked). A definition that isn't built-in can't use them.
