# Settings in Three Places

Nemesis is configured in a different place for each kind of deployment:

- **Docker Compose with the `nemesis` CLI:** `nemesis.toml` (see [nemesis.toml.example](https://github.com/SpecterOps/Nemesis/blob/main/nemesis.toml.example)) and environment variables, layered as described in the [CLI documentation](cli.md).
- **Docker Compose's `.env` file** (see [env.example](https://github.com/SpecterOps/Nemesis/blob/main/env.example)), which `compose.yaml` turns into each container's environment variables.
- **Kubernetes:** the Helm chart's values (`k8s/helm/nemesis/values.yaml`, set with `--set` or a values file; see [Kubernetes Deployment](kubernetes.md)).

The Helm chart is separate from the CLI: it doesn't read `nemesis.toml` or `.env`. The tables below show where the same setting lives in each.

Each service reads its settings from its container's environment variables, and checks them when it starts:

- **A malformed value stops the service.** The error names the variable.
- **Unknown variables are logged.** A variable close to a known name (a typo, the wrong case, `_` for `__`) or an old name is logged as a warning.

The tests check that the default of every service setting is the same in the service's code, in `compose.yaml` and in the Helm chart (`common/settings_contract.py`).

## Deployment (`nemesis` CLI)

| `nemesis.toml` | Environment variable | Helm value | Notes |
|---|---|---|---|
| `[deploy] profiles` (`monitoring`) | `NEMESIS_PROFILES` | `monitoring.enabled` | Grafana, Prometheus, Jaeger, Loki |
| `[deploy] profiles` (`llm`) | `NEMESIS_PROFILES` | `llm.enabled` | LiteLLM, the agents and Phoenix |
| `[deploy] profiles` (`jupyter`) | `NEMESIS_PROFILES` | `jupyter.enabled` | |
| `[deploy] phoenix_enabled` | `PHOENIX_ENABLED` | `llm.agents.env.phoenixEnabled` | default false |
| `[deploy] enrichment_replicas` | `NEMESIS_ENRICHMENT_REPLICAS` | `fileEnrichment.replicas` | Helm: also KEDA autoscaling (`keda.*`) |
| `[egress] llm` | `EGRESS_PROXY_LLM_ALLOW` | `egressProxy.allow.llm` | hosts the egress proxy lets through |
| `[egress] alerting` | `EGRESS_PROXY_ALERTING_ALLOW` | `egressProxy.allow.alerting` | |
| `[egress] titus` | `EGRESS_PROXY_TITUS_ALLOW` | `egressProxy.allow.titus` | |
| `[egress] jupyter` | `EGRESS_PROXY_JUPYTER_ALLOW` | `egressProxy.allow.jupyter` | |
| `[egress] symbols` | `EGRESS_PROXY_SYMBOLS_ALLOW` | `egressProxy.allow.symbols` | default: Microsoft's symbol store and its shards |
| `[egress] ports` | `EGRESS_PROXY_ALLOWED_PORTS` | `egressProxy.allowedPorts` | default 443, 80 |
| `[egress] storage` | `EGRESS_PROXY_STORAGE_ALLOW` | `egressProxy.allow.storage` | an external object store; default: `S3_ENDPOINT`'s host |
| `[storage] backend` | `STORAGE_BACKEND` | `storage.backend` | `seaweedfs` (bundled) or `s3` (an external S3-compatible store) |
| `[storage] endpoint` | `S3_ENDPOINT` | `storage.s3.endpoint` | `http://seaweedfs:8333` for the bundled store |
| `[storage] region` | `S3_REGION` | `storage.s3.region` | |
| `[storage] bucket` | `S3_BUCKET` | `storage.s3.bucket` | an external store's bucket must already exist |
| `[symbols] stores` | `SYMBOL_STORES` | `decompilerService.env.symbolStores` | a JSON list in the environment and Helm; empty: Microsoft's public symbol server |

`[deploy] environment`, `build`, `wait` and `wait_timeout` only concern Docker Compose. The equivalents for Kubernetes are the image tags and `helm upgrade --wait`.

## Service Settings

The container variable is what the service reads. In `.env`, some have a service-specific name, e.g. `ENRICHMENT_MAX_PARALLEL_WORKFLOWS` and `DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS` both set a container's `MAX_PARALLEL_WORKFLOWS`, each for its own service.

| Service | Container variable | `.env` | Helm value | Default |
|---|---|---|---|---|
| all | `LOG_LEVEL` | `LOG_LEVEL` | `nemesis.logLevel` | `INFO` |
| file-enrichment, alerting | `NEMESIS_URL` | `NEMESIS_URL` | `nemesis.url` | (required) |
| file-enrichment | `MAX_PARALLEL_WORKFLOWS` | `ENRICHMENT_MAX_PARALLEL_WORKFLOWS` | `fileEnrichment.env.maxParallelWorkflows` | `5` |
| file-enrichment | `MAX_WORKFLOW_EXECUTION_TIME` | `MAX_WORKFLOW_EXECUTION_TIME` | `fileEnrichment.env.maxWorkflowExecutionTime` | `300` |
| file-enrichment | `ENRICHMENT_MODULE_TIMEOUT_SECONDS` | `ENRICHMENT_MODULE_TIMEOUT_SECONDS` | `fileEnrichment.env.moduleTimeoutSeconds` | `180` |
| file-enrichment | `ENRICHMENT_MODULE_WORKERS` | `ENRICHMENT_MODULE_WORKERS` | `fileEnrichment.env.moduleWorkers` | `8` |
| file-enrichment | `ENABLE_PII_DETECTION` | `ENABLE_PII_DETECTION` | `fileEnrichment.env.enablePiiDetection` | `false` |
| file-enrichment | `PII_DETECTION_THRESHOLD` | `PII_DETECTION_THRESHOLD` | `fileEnrichment.env.piiDetectionThreshold` | `0.7` |
| file-enrichment | `MAX_EXTRACTION_NESTING_LEVEL` | `MAX_EXTRACTION_NESTING_LEVEL` | `fileEnrichment.env.maxExtractionNestingLevel` | `8` |
| file-enrichment | `WORKFLOW_RUNTIME_LOG_LEVEL` | `WORKFLOW_RUNTIME_LOG_LEVEL` | `fileEnrichment.env.workflowRuntimeLogLevel` | `WARNING` |
| file-enrichment | `WORKFLOW_CLIENT_LOG_LEVEL` | `WORKFLOW_CLIENT_LOG_LEVEL` | `fileEnrichment.env.workflowClientLogLevel` | `WARNING` |
| document-conversion | `MAX_PARALLEL_WORKFLOWS` | `DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS` | `documentConversion.env.maxParallelWorkflows` | `5` |
| document-conversion | `MAX_WORKFLOW_EXECUTION_TIME` | `MAX_WORKFLOW_EXECUTION_TIME` | `documentConversion.env.maxWorkflowExecutionTime` | `300` |
| document-conversion | `TIKA_OCR_LANGUAGES` | `TIKA_OCR_LANGUAGES` | `documentConversion.env.tikaOcrLanguages` | `eng` |
| web-api, housekeeping | `DEFAULT_EXPIRATION_DAYS` | `DEFAULT_EXPIRATION_DAYS` | `nemesis.defaultExpirationDays` | `100` |
| web-api | `DISK_SPACE_ALERTS_ENABLED` | `DISK_SPACE_ALERTS_ENABLED` | `webApi.env.diskSpaceAlertsEnabled` | `true` |
| web-api | `DISK_SPACE_ALERT_THRESHOLD_PERCENT` | `DISK_SPACE_ALERT_THRESHOLD_PERCENT` | `webApi.env.diskSpaceAlertThresholdPercent` | `5` |
| alerting | `APPRISE_URLS` | `APPRISE_URLS` | `alerting.env.appriseUrls` | (none) |
| housekeeping | `CLEANUP_SCHEDULE` | — | `housekeeping.env.cleanupSchedule` | `*/5 * * * *` |
| agents | `MAX_BUDGET` | `LLM_MAX_BUDGET` | `llm.agents.env.maxBudget` | `100` |
| agents | `BUDGET_DURATION` | `LLM_BUDGET_DURATION` | `llm.agents.env.budgetDuration` | `30d` |
| agents | `PHOENIX_ENABLED` | `PHOENIX_ENABLED` | `llm.agents.env.phoenixEnabled` | `false` |
| agents | `MCP_MAX_RESULTS` | `MCP_MAX_RESULTS` | `llm.agents.env.mcpMaxResults` | `100` |
| agents | `TRIAGE_CONSENSUS_THRESHOLD` | `TRIAGE_CONSENSUS_THRESHOLD` | `llm.agents.env.triageConsensusThreshold` | `3` |
| agents | `DOTNET_ANALYSIS_RUN_REQUEST_LIMIT` | `DOTNET_ANALYSIS_RUN_REQUEST_LIMIT` | `llm.agents.env.dotnetAnalysisRunRequestLimit` | `25` |
| agents | `DOTNET_ANALYSIS_RUN_TOKENS_LIMIT` | `DOTNET_ANALYSIS_RUN_TOKENS_LIMIT` | `llm.agents.env.dotnetAnalysisRunTokensLimit` | `1000000` |
| agents | `WORKFLOW_RUNTIME_LOG_LEVEL` | `WORKFLOW_RUNTIME_LOG_LEVEL` | `llm.agents.env.workflowRuntimeLogLevel` | `WARNING` |
| agents | `WORKFLOW_CLIENT_LOG_LEVEL` | `WORKFLOW_CLIENT_LOG_LEVEL` | `llm.agents.env.workflowClientLogLevel` | `WARNING` |
| decompiler-service | `DECOMPILERS` | `DECOMPILERS` | `decompilerService.env.decompilers` | `kuna` |
| decompiler-service | `DECOMPILER_MAX_CONCURRENT` | `DECOMPILER_MAX_CONCURRENT` | `decompilerService.env.maxConcurrent` | `1` |
| decompiler-service | `DECOMPILER_TIMEOUT_SECONDS` | `DECOMPILER_TIMEOUT_SECONDS` | `decompilerService.env.timeoutSeconds` | `1200` |
| decompiler-service | `DECOMPILER_JOBS` | `DECOMPILER_JOBS` | `decompilerService.env.jobs` | `2` |
| decompiler-service | `DECOMPILER_MAX_FUNCTION_SECONDS` | `DECOMPILER_MAX_FUNCTION_SECONDS` | `decompilerService.env.maxFunctionSeconds` | `60` |
| decompiler-service | `SYMBOL_MAX_PDB_MB` | `SYMBOL_MAX_PDB_MB` | `decompilerService.env.symbolMaxPdbMb` | `1024` |
| decompiler-service | `DECOMPILER_PDB_CACHE_MB` | `DECOMPILER_PDB_CACHE_MB` | `decompilerService.env.pdbCacheMb` | `4096` |

### Tuning Knobs

Some settings have a default in the code only, and neither `compose.yaml` nor the Helm chart passes them by name:

- the enrichment modules' parser limits and DPAPI limits (see [Enrichment Configuration](enrichment_configuration.md#module-timeouts-and-parser-limits))
- the workflow slot wait
- alerting's retries

To change one:

- **Docker Compose:** add the variable to the service in a compose override file.
- **Helm:** add it to `fileEnrichment.extraEnv` for file-enrichment.

Each service's `settings.py` lists its settings, defaults and limits.
