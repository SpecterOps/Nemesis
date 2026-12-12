# Built-in agent definitions

One `<name>.yaml` per built-in agent, each an `AgentDefinition` (`agents/definitions.py`) whose `name` is the file's
name. `definitions.load_seed_files()` reads them and `definitions.seed_builtins()` writes them at startup: a built-in
row nobody has edited takes the current file, an edited one is kept, and "reset to default" restores the file.

| File                      | Builder            | Handler               | Writes                                                      |
|---------------------------|--------------------|-----------------------|-------------------------------------------------------------|
| `finding-validator.yaml`  | `finding_triage`   | `triage`              | a `findings_triage_history` row (also on failure)           |
| `text-summarizer.yaml`    | `file_text`        | `transform`           | a `text_summary` transform                                  |
| `translator.yaml`         | `translation_text` | `translation`         | a `text_translation` transform per target language          |
| `credential-analyzer.yaml`| `file_text`        | `credential_analysis` | an `llm_extracted_credentials` transform, and a finding     |
| `report-synthesizer.yaml` | `report_data`      | `none`                | nothing: the report route returns the run's output          |

The built-in hooks and output types are in `hooks.py` (imported by `agents.definitions`, so they are registered before
any definition is checked). A definition that isn't built-in can't use them.
