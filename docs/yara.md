## Yara

Each project has its own Yara rules, which run against that project's files only (including plaintext extracted from applicable files). These rules are stored in the PostgreSQL backend and [dynamically loaded](https://github.com/SpecterOps/Nemesis/tree/main/libs/file_enrichment_modules/file_enrichment_modules/yara/yara_manager.py) by the Yara file enrichment module, which uses [yara-x](https://github.com/VirusTotal/yara-x) for performant scanning.

Yara rules are a tool of each project, **YARA rules** (`yara`), switched on or off like the others (Settings > Tools for the deployment, the project's Tools tab for one project; see [Authentication](authentication.md#tool-permissions)). `yara:View` shows the project's rules and `yara:Manage` adds, changes, enables and disables them. While the tool is off in a project, none of its rules runs on its files; the enrichment modules' own built-in YARA checks, which recognise file types, still run.

Clicking on "Yara Rules" tab on the left will bring you to the active project's Yara rules page. A new project starts with a copy of the seed rules (see [Adding New Default Rules](#adding-new-default-rules)): in development mode, a single test rule; in production mode, the rule files mounted in file enrichment, if any:

![Yara Rules](images/nemesis-dashboard-yara.png)

### Adding New Rules

Click the "New Rule" button on the top to draft a new Yara rule and click "Create". The rule name will be extracted from the definition:

![Yara Rules New](images/nemesis-dashboard-yara-new.png)

The rule is saved in the project and is in use for the next file scanned: file enrichment compiles a project's rules again whenever they changed, so there is nothing else to do after saving. The same goes for enabling or disabling a rule. Each worker also checks for changed rules every `YARA_RULESET_CHECK_SECONDS` (default 5) to record whether they compile (below).

### Rules That Don't Compile

A rule that doesn't compile (a syntax error, an undefined identifier, a reference to a rule from another source) is left out; every other rule of the project still runs. After it compiles the project's rules, file enrichment records why the rule failed, and the Yara page marks it "Doesn't compile" (hover the mark for the error, or open the rule: the editor shows the error under Details). The "Not Compiling" filter lists all of them. Fix the rule and save it, and the mark clears within a few seconds; disabling the rule clears it too.

Rules that reference each other (private or global helper rules) compile together when they have the same source (the same rule file, for the default rules).

### Adding New Default Rules

The rule files mounted in file enrichment (`YARA_RULES_FOLDER_PATH`, `/yara_rules/`) are the seed rules: at every start, file enrichment stores each of their rules that compiles as a seed rule, and every new project starts with its own copy of them. A project created before file enrichment first stored them gets its copy at file enrichment's next start. The copies belong to the project: editing or disabling them changes that project only, and a changed rule file reaches only the projects created after the change.

If you want to change the default set of rules _without_ having to add rules to each project, add a new yara file to `./libs/file_enrichment_modules/yara_rules/dev/` for development or `./libs/file_enrichment_modules/yara_rules/prod/` for production.

**Note:** Rule files must use a `.yar` or `.yara` extension to be loaded. Files with other extensions (e.g., `.txt`) will be ignored. The example production rules shipped in `./libs/file_enrichment_modules/yara_rules/prod/` are distributed as `.txt` files and must be renamed to `.yar` or `.yara` before they will be picked up.

### Editing Existing Rules

To edit an existing rule, click the "Edit Rule" button under actions, modify the rule as wanted, and click "Save":

![Yara Rules Edit](images/nemesis-dashboard-yara-edit.png)

As with a new rule, the change is in use for the project's next file scanned.

### Rule Alerts

Alerts for any matching rules will be shown in the [Findings](usage_guide.md#findings) tab. This will include the data match as well as the rule details:

![Yara Rules Edit](images/nemesis-dashboard-yara-match.png)
