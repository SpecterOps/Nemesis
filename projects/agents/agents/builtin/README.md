# Built-in agent definitions

One `<name>.yaml` per built-in agent, each an `AgentDefinition` (`agents/definitions.py`) whose `name` is the file's
name. `definitions.load_seed_files()` reads them and `definitions.seed_builtins()` writes them at startup: a built-in
row nobody has edited takes the current file, an edited one is kept, and "reset to default" restores the file.

The agents are ported here in step 4 of the agents rework; until then this directory has no definitions.
