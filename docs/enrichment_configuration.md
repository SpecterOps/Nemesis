# Enrichment Configuration

Several file enricment modules in Nemesis are configurable, and a few must be explicitly enabled due to the performance impact they impart. This document details all current enrichment configuration options.


## PII Detection

The [PII file enrichment module](https://github.com/SpecterOps/Nemesis/blob/main/libs/file_enrichment_modules/file_enrichment_modules/pii/analyzer.py) uses [Microsoft Presidio](https://github.com/microsoft/presidio) for PII detection across all scanned plaintext. Since this uses an English [spaCy machine learning model](https://spacy.io/models/en#en_core_web_lg), it is a performance hit, so PII scanning is disabled by default.

To enable PII scanning, set it in `nemesis.toml` (with the `nemesis` CLI) or in your `.env` (with `tools/nemesis-ctl.sh`), then start Nemesis again:

```toml
[processing]
enable_pii_detection = true
```

```bash
ENABLE_PII_DETECTION=true
```

The spaCy model (about 450 MB) is not part of the `file-enrichment` image. With PII detection on, Nemesis also pulls the `pii-model` image, which copies the model into the `pii_model` volume when Nemesis starts (in Kubernetes, an initContainer into the pod). Deployments with PII detection off never download it.

The model takes into account context around a match, and emits a confidence score of 0.0-1.0. The default threshold is 0.7. To change it, set `pii_detection_threshold` in `nemesis.toml`'s `[processing]` table, or `PII_DETECTION_THRESHOLD` in your `.env`:

```bash
PII_DETECTION_THRESHOLD=0.5
```

A higher score will return fewer false positives at the risk of increased false negatives.

Currently the PII module detects the following entity types: `CREDIT_CARD`, `US_SSN`, `UK_NINO`. To add or remove PII entity types (defined at https://microsoft.github.io/presidio/supported_entities/), modify the `PII_ENTITY_CONFIG` at the top of the [PII file enrichment module](https://github.com/SpecterOps/Nemesis/blob/main/libs/file_enrichment_modules/file_enrichment_modules/pii/analyzer.py).


## Nested Archives

Files extracted from an archive (or carved out of another file, such as unpacked Python from a PE) are submitted back into Nemesis with their nesting level increased by one. Files at or past `MAX_EXTRACTION_NESTING_LEVEL` (default `8`) are still enriched, but nothing more is extracted from them, so an archive that contains itself cannot be extracted forever. Set it in `nemesis.toml` (`[processing] max_extraction_nesting_level`) or your `.env`:

```bash
MAX_EXTRACTION_NESTING_LEVEL=5
```

## Module Timeouts and Parser Limits

Enrichment modules run on worker threads, so a slow parser can't stall the rest of the service. Each call has a time limit; a module that runs past it is recorded as failed for that file and the workflow continues. A thread can't be stopped, so a module stuck in a long computation keeps a CPU busy until it finishes; when too many are stuck, `/healthz` reports the container unhealthy so it gets restarted.

Parsers that crafted files can drive into very long runs or huge memory use (Office, certificates, PDF, LSASS dumps, registry hives, DPAPI masterkey decryption) run in separate processes with their own time and memory limits, and are killed when they exceed them.

Office, certificate, PDF, LSASS and registry parsing runs in a small pool of reusable worker processes. A worker runs one parse at a time; one that exceeds its limits, crashes or returns too much output is killed and replaced, and workers are replaced after a set number of parses. Parses beyond the pool size wait for a free worker (the parse time limit starts when a worker takes the file, but the wait counts towards `ENRICHMENT_MODULE_TIMEOUT_SECONDS`).

The first three settings below can be set in `nemesis.toml` (`[processing] enrichment_module_timeout_seconds` / `enrichment_module_workers` / `yara_ruleset_check_seconds`), your `.env` (or the Helm values `fileEnrichment.env.moduleTimeoutSeconds` / `moduleWorkers` / `yaraRulesetCheckSeconds`). The others are set in the `file-enrichment` service's `environment` in [compose.yaml](https://github.com/SpecterOps/Nemesis/blob/main/compose.yaml), or with Helm's `fileEnrichment.extraEnv`.

| Variable | Default | Meaning |
|---|---|---|
| `ENRICHMENT_MODULE_TIMEOUT_SECONDS` | `180` | Time limit for one module's `process` call. Keep it below `MAX_WORKFLOW_EXECUTION_TIME` (300). |
| `ENRICHMENT_MODULE_WORKERS` | `8` | Module calls that run at the same time in one file-enrichment container. |
| `YARA_RULESET_CHECK_SECONDS` | `5` | How often each file-enrichment worker checks for projects whose YARA rules changed, to record whether they compile; a saved rule's compile status shows within about this long (scans use the saved rule at once). |
| `ENRICHMENT_MODULE_SHOULD_PROCESS_TIMEOUT_SECONDS` | `30` | Time limit for one module's `should_process` check. |
| `ENRICHMENT_MODULE_MAX_STUCK_WORKERS` | `16` | Timed-out module calls still running at which new calls fail and `/healthz` reports unhealthy. |
| `ENRICHMENT_MODULE_DB_POOL_MAX_SIZE` | `3` | Database connections per worker thread. |
| `OFFICE_PARSE_TIMEOUT_SECONDS` / `OFFICE_PARSE_MEMORY_LIMIT_BYTES` | `120` / 1 GiB | Office document parsing (metadata, encryption, macros). |
| `CERTIFICATE_PARSE_TIMEOUT_SECONDS` | `60` | Certificate parsing and password attempts. |
| `CERTIFICATE_MAX_FILE_SIZE` | 5 MiB | Larger certificate files are skipped. |
| `CERTIFICATE_MAX_KDF_ITERATIONS` / `CERTIFICATE_MAX_SCRYPT_WORK` | `1000000` / `1048576` | No passwords are tried on PFX/PEM files that ask for more key-derivation work. |
| `PDF_PARSE_TIMEOUT_SECONDS` / `PDF_PARSE_MEMORY_LIMIT_BYTES` | `60` / 2 GiB | PDF parsing and hash extraction. |
| `LSASS_DUMP_MAX_FILE_SIZE` | 100 MB | Larger LSASS dumps are skipped. |
| `LSASS_PARSE_TIMEOUT_SECONDS` / `LSASS_PARSE_MEMORY_LIMIT_BYTES` | `150` / 3 GiB | LSASS dump parsing (pypykatz). |
| `REGISTRY_PARSE_TIMEOUT_SECONDS` / `REGISTRY_PARSE_MEMORY_LIMIT_BYTES` | `40` / 2 GiB | Each registry hive parsing step (one hive can take up to four). |
| `YARA_MAX_MATCHES_PER_PATTERN` | `10000` | Occurrences of one YARA string recorded per scan; bounds memory on files that repeat a matched string. A rule's `#a` count stops at this value, so only conditions like `#a > 10000` behave differently. |
| `DPAPI_MAX_MASTERKEY_ITERATIONS` | `100000` | Masterkeys declaring more key-derivation rounds are never decrypted (Windows uses about 4000-17400). |
| `DPAPI_DECRYPT_WORKERS` / `DPAPI_DECRYPT_TIMEOUT_SECONDS` | `2` / `60` | Processes that decrypt masterkeys, and the time limit for one masterkey. |
| `ISOLATED_PARSER_WORKERS` | `3` | Parser worker processes (parses that run at the same time) in one file-enrichment container. |
| `ISOLATED_PARSER_MAX_CALLS` | `200` | Parses a worker runs before it is replaced. |
| `ISOLATED_PARSER_MAX_MEMORY_BYTES` | 4 GiB | Hard address-space cap of a parser worker; the per-parser memory limits above apply on top of what the worker has already loaded, up to this. |
| `ISOLATED_PARSER_MAX_IDLE_RSS_BYTES` | 512 MiB | A worker using more memory than this after a parse is replaced instead of kept. |

A process memory limit applies to that parser only; the container's own memory limit (4 GiB in the Helm chart) still has to fit it.


## Archive Worker

Archives and disk images are opened by the `archive-worker` service, in its own locked-down container (no internet,
no database or queue access, read-only filesystem: see [Network Isolation](network.md#the-archive-worker)). Its
settings, in `nemesis.toml` `[archive]`, in `.env`, or under `archiveWorker` in the Helm values:

| ENV Variable (`[archive]` key) | Default | Description |
|---|---|---|
| `ARCHIVE_BATCH_SLOTS` (`batch_slots`) | 3 | Extraction batches one worker runs at once |
| `ARCHIVE_INTERACTIVE_SLOTS` (`interactive_slots`) | 1 | Interactive ZIP reads (MCP `read_file`) at once besides the batches |
| `ARCHIVE_INTERACTIVE_WAIT_SECONDS` (`interactive_wait_seconds`) | 5 | Seconds a read waits for its slot (at most 30) before it is refused as busy |
| `ARCHIVE_ZIP_CALL_SECONDS` (`zip_call_seconds`) | 30 | Seconds one interactive ZIP read may take in all (at most 50); the largest ZIP it opens is `MCP_MAX_ZIP_BYTES` (`[access] mcp_max_zip_bytes`) |
| `ARCHIVE_MEMBER_UPLOAD_CONCURRENCY` (`member_upload_concurrency`) | 4 | Extracted members a batch uploads at once (1 to 16) |
| `ARCHIVE_MEMBER_UPLOAD_WINDOW_BYTES` (`member_upload_window_bytes`) | 1073741824 | Bytes those members may hold in scratch together (a larger single member is still uploaded, alone) |
| `ARCHIVE_SCRATCH_MB` (`scratch_mb`) | 3584 | Scratch space in MB: batch slots x upload window plus headroom (Compose: in memory; Helm: `archiveWorker.scratchMb`, on the node's disk) |
| `ARCHIVE_WORKER_CPUS` (`cpus`) | 2 | The container's CPU limit (Helm: `archiveWorker.resources`) |
| `ARCHIVE_WORKER_MEMORY` (`memory`) | 6g | The container's memory limit; in Compose it must hold the worker (about 2 GiB) and its scratch (Helm: `archiveWorker.resources`, 2Gi) |
| `ARCHIVE_IMPORT_MAX_SECONDS` (`import_max_seconds`) | 21600 | Seconds one import (an upload to `POST /containers` or a file of the mounted folder) may take from its start, waiting for a worker included; then it ends as failed (file-enrichment; Helm `fileEnrichment.env.archiveImportMaxSeconds`) |
| `ARCHIVE_IMPORT_BATCHES_PER_RUN` (`import_batches_per_run`) | 20 | Extraction batches an import's workflow commits before it continues as new, which keeps its history small (1 to 1000; Helm `fileEnrichment.env.archiveImportBatchesPerRun`) |
| `ARCHIVE_LISTING_TIMEOUT_SECONDS` (`listing_timeout_seconds`) | 120 | Seconds an enrichment workflow waits for the worker's listing of an archive before it goes on without it (10 to 240; Helm `fileEnrichment.env.archiveListingTimeoutSeconds`) |
| `STORED_ARCHIVE_MAX_EXTRACTED_BYTES` (`stored_max_extracted_bytes`) | 1073741824 | The most **Extract/Process Container Contents** writes, all members together (Helm `fileEnrichment.env.storedArchiveMaxExtractedBytes`) |

Raise `ARCHIVE_SCRATCH_MB` (and `ARCHIVE_WORKER_MEMORY` with it, in Compose) when you raise the batch slots or the
upload window. On Kubernetes the worker scales from zero with the archive work waiting (see
[KEDA Autoscaling](kubernetes.md#keda-autoscaling)).

## Document Conversion

### ENV Variables

The [Document Conversion service](https://github.com/SpecterOps/Nemesis/tree/main/projects/document_conversion) has several ENV variables variable that can be passed through from the environment launching Nemesis, or modified in [compose.yaml](https://github.com/SpecterOps/Nemesis/blob/main/compose.yaml):

| ENV Variable                                | Default Value | Description                                                     |
|---------------------------------------------|---------------|-----------------------------------------------------------------|
| `DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS` | 5             | Maxmimum number of parallel conversion workflows allows         |
| `MAX_WORKFLOW_EXECUTION_TIME`               | 300           | Maximum time (in seconds) workflows can run before being killed |
| `TIKA_USE_OCR`                              | (empty)       | Any non-empty value enables OCR via Tesseract                   |
| `TIKA_OCR_LANGUAGES`                        | eng           | Tesseract's OCR languages (space or `+` separated)              |

With the `nemesis` CLI these are `nemesis.toml`'s `[processing]` keys (`documentconversion_max_parallel_workflows`, `max_workflow_execution_time`, `ocr = true`, `ocr_languages`); with `tools/nemesis-ctl.sh`, the variables above in `.env`. For OCR in more languages (see https://github.com/tesseract-ocr/tessdata_fast for the codes; `script/Latin` and the other script models work too):

```bash
TIKA_OCR_LANGUAGES="eng chi_sim chi_tra jpn rus deu spa"
```

English is built into the `document-conversion` image. With OCR on and any other language named, Nemesis also pulls the `ocr-languages` image (about 670 MB, every language), which copies the named languages into the `ocr_languages` volume when Nemesis starts (in Kubernetes, an initContainer into the pod). Changing the languages needs only a restart, not a rebuild. An unknown language code stops the `ocr-languages` service, naming the code.

**NOTE:** in `.env`, any non-empty `TIKA_USE_OCR` turns OCR on (Docker's variable substitution checks only that it is set), so `TIKA_USE_OCR=false` enables it too; `TIKA_USE_OCR=""` (the default) leaves it off. `nemesis.toml`'s `ocr = true`/`false` has no such catch. Enabling OCR significantly increases CPU as it will OCR standalone images as well as all images embedded in documents.

## Titus

### ENV Variables

The [Titus scanner service](https://github.com/SpecterOps/Nemesis/tree/main/projects/titus_scanner) has several ENV variables variable that can be passed through from the environment launching Nemesis, or modified in [compose.yaml](https://github.com/SpecterOps/Nemesis/blob/main/compose.yaml):

| ENV Variable               | Default Value | Description                                                                          |
|----------------------------|---------------|--------------------------------------------------------------------------------------|
| `SNIPPET_LENGTH`           | 512           | Bytes of context length around Titus matches to pull in for findings                 |
| `MAX_CONCURRENT_FILES`     | 2             | Maximum number of concurrent files to scan (raising increases resources needed)      |
| `MAX_FILE_SIZE_MB`         | 200           | Maximum file size to scan (in megabytes)                                             |
| `EXTRACT_ARCHIVES`         | true          | Extract+scan archive contents (zip, jar, war, ear, apk, tar, tar.gz, 7z)            |
| `EXTRACT_MAX_FILE_SIZE_MB` | 10            | Maximum per-file size within archives (in megabytes)                                 |
| `EXTRACT_MAX_TOTAL_SIZE_MB`| 1000          | Total extraction budget per archive (in megabytes)                                   |
| `EXTRACT_MAX_DEPTH`        | 2             | Maximum nesting depth for recursive archives                                         |
| `ENABLE_VALIDATION`        | false         | Whether to enable credential validation                                              |
| `VALIDATION_WORKERS`       | 4             | Concurrent validation workers (only used when validation enabled)                    |
| `DISABLED_RULES`           | (none)        | Comma-separated Titus rule IDs to exclude (e.g. `np.linkedin.3,np.generic.1`)        |

**Supported archive formats:** `.zip`, `.jar`, `.war`, `.ear`, `.apk`, `.ipa`, `.xpi`, `.crx`, `.tar`, `.tar.gz`/`.tgz`, `.7z`. Document formats (xlsx, docx, pdf, etc.) are intentionally excluded — Nemesis handles those via the document_conversion service.

### Custom Rules

Nemesis uses [Titus](https://github.com/praetorian-inc/titus) wrapped through [a customized Dapr pub/sub scanner implementation](https://github.com/SpecterOps/Nemesis/tree/main/projects/titus_scanner).

There are a number of custom rules that are specified at [projects/titus_scanner/custom_rules/rules.yaml](https://github.com/SpecterOps/Nemesis/tree/main/projects/titus_scanner/custom_rules/rules.yaml).

```yaml
rules:
  - name: sha256crypt Hash
    id: custom.sha256crypt
    pattern: '(\$5\$(?:rounds=\d+\$)?[\./A-Za-z0-9]{1,16}\$(?:(?:[\./A-Za-z0-9]{43})))'
    references:
      - https://akkadia.org/drepper/SHA-crypt.txt
      - https://hashcat.net/wiki/doku.php?id=example_hashes
    examples:
      - '$5$rounds=5000$GX7BopJZJxPc/KEK$le16UF8I2Anb.rOrn22AUPWvzUETDGefUmAV8AZkGcD'
      - '$5$B7RCoZun804NXFH3$PltCS6kymC/bJTQ21oQOMCLlItYP9uXvEaCV89jl5iB'
      - '$5$JzPB.C/yL0uBMMIK$/2Jr.LeQUg0Sgbm8UhF01d1X643/YHdmRzwlVmt3ut3'
      - '$5$rounds=80000$wnsT7Yr92oJoP28r$cKhJImk5mfuSKV9b3mumNzlbstFUplKtQXXMo4G6Ep5'
      - '$5$rounds=12345$q3hvJE5mn5jKRsW.$BbbYTFiaImz9rTy03GGi.Jf9YY5bmxN0LU3p3uI1iUB'

  - name: sha512crypt Hash
    id: custom.sha512crypt
    pattern: '(\$6\$(?:rounds=\d+\$)?[\./A-Za-z0-9]{1,16}\$(?:(?:[\./A-Za-z0-9]{43})))'
    references:
      - https://akkadia.org/drepper/SHA-crypt.txt
      - https://hashcat.net/wiki/doku.php?id=example_hashes
    examples:
      - '$6$52450745$k5ka2p8bFuSmoVT1tzOyyuaREkkKBcCNqoDKzYiJL9RaE8yMnPgh2XzzF0NDrUhgrcLwg78xs1w5pJiypEdFX/'
      - '$6$Blzt0pLMHZqPNTwR$jR4F0zo6hXipl/0Xs8do1YWRpr47mGcH49l.NCsJ6hH0VQdORfUP1K1HYar1a5XgH1/JFyTGnyrTPmKJBIoLx.'

...
```

If you want to add additional rules, just modify [rules.yaml](https://github.com/SpecterOps/Nemesis/tree/main/projects/titus_scanner/custom_rules/rules.yaml) with the new rule (or add a new rules.yaml) and restart the titus-scanner container.

### Secret Validation

Titus supports live validation of detected secrets against their source APIs (e.g., checking if an AWS key is active via STS, testing a GitHub token, etc.). This is **opt-in** and disabled by default because validation makes outbound network calls to third-party services.

To enable secret validation:

```bash
export ENABLE_VALIDATION=true
```

Validation requests reach the internet only through the [egress proxy](network.md#the-egress-proxy) (role `titus`,
which exists only while validation is on). It allows no destination by default: list the APIs of the services whose
credentials you want checked in `EGRESS_PROXY_TITUS_ALLOW` (e.g. `api.github.com,slack.com`), or `*` for any public
host. Validators
that don't use HTTP(S), such as database logins, can't connect.

When enabled, each detected secret is validated and assigned one of three outcomes:

| Status | Label | Description |
|---|---|---|
| `valid` | CONFIRMED ACTIVE | The secret was verified as active against the target service |
| `invalid` | INACTIVE | The secret was tested and confirmed to be expired or revoked |
| `undetermined` | UNVERIFIED | Validation could not determine the secret's status |

Confirmed active secrets are escalated to severity 9 (from the default 7), while inactive secrets have their severity reduced. The `VALIDATION_WORKERS` variable controls the number of concurrent validation goroutines (default: 4).

Titus supports validation for 100+ secret types, including: AWS access keys, GitHub tokens, GitLab tokens, Slack tokens, Stripe API keys, PostgreSQL connection strings, Twilio credentials, SendGrid API keys, and many more. See the [Titus documentation](https://github.com/praetorian-inc/titus) for the full list.


## .NET Service

The [.NET scanning service](https://github.com/SpecterOps/Nemesis/tree/main/projects/dotnet_service) has a single ENV variable to configure.

### ENV Variables

| ENV Variable                | Default Value | Description                                   |
| --------------------------- | ------------- | --------------------------------------------- |
| `MAX_CONCURRENT_PROCESSING` | 5             | Maximum number of concurrent files to process |
