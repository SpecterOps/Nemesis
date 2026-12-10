## Yara

Nemesis has the ability to dynamically edit existing, and deploy new, Yara rules which are run against all files (including plaintext extracted from applicable files). These rules are stored in the PostgreSQL backend and [dynamically loaded](https://github.com/SpecterOps/Nemesis/tree/main/libs/file_enrichment_modules/file_enrichment_modules/yara/yara_manager.py) by the Yara file enrichment module uses [yara-x](https://github.com/VirusTotal/yara-x) for performant scanning.

Clicking on "Yara Rules" tab on the left will bring you to the main Yara rules page. In development mode, a single test rule will be present; in production mode a number of existing rules will be loaded:

![Yara Rules](images/nemesis-dashboard-yara.png)

### Adding New Rules

Click the "New Rule" button on the top to draft a new Yara rule and click "Create". The rule name will be extracted from the definition:

![Yara Rules New](images/nemesis-dashboard-yara-new.png)

The rule is saved in the database and is in use within a few seconds: every file-enrichment worker checks for changed rules every `YARA_RULESET_CHECK_SECONDS` (default 5) and reloads them, so there is nothing else to do after saving. The same goes for enabling or disabling a rule.

### Rules That Don't Compile

A rule that doesn't compile (a syntax error, an undefined identifier, a reference to a rule from another source) is left out; every other rule still runs. After it loads the rules, file enrichment records why the rule failed, and the Yara page marks it "Doesn't compile" (hover the mark for the error, or open the rule: the editor shows the error under Details). The "Not Compiling" filter lists all of them. Fix the rule and save it, and the mark clears within a few seconds; disabling the rule clears it too.

Rules that reference each other (private or global helper rules) compile together when they have the same source (the same rule file, for the default rules).

### Adding New Default Rules

If you want to change the default set of rules _without_ having to add rules on each deployment, add a new yara file to `./libs/file_enrichment_modules/yara_rules/dev/` for development or `./libs/file_enrichment_modules/yara_rules/prod/` for production.

**Note:** Rule files must use a `.yar` or `.yara` extension to be loaded. Files with other extensions (e.g., `.txt`) will be ignored. The example production rules shipped in `./libs/file_enrichment_modules/yara_rules/prod/` are distributed as `.txt` files and must be renamed to `.yar` or `.yara` before they will be picked up.

### Editing Existing Rules

To edit an existing rule, click the "Edit Rule" button under actions, modify the rule as wanted, and click "Save":

![Yara Rules Edit](images/nemesis-dashboard-yara-edit.png)

As with a new rule, the change is in use within a few seconds of saving.

### Rule Alerts

Alerts for any matching rules will be shown in the [Findings](usage_guide.md#findings) tab. This will include the data match as well as the rule details:

![Yara Rules Edit](images/nemesis-dashboard-yara-match.png)
