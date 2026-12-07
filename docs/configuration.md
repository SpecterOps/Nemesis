# Settings in Three Places

Nemesis is configured in a different place for each kind of deployment:

- **Docker Compose with the `nemesis` CLI:** `nemesis.toml` (see [nemesis.toml.example](https://github.com/SpecterOps/Nemesis/blob/main/nemesis.toml.example)) and environment variables, layered as described in the [CLI documentation](cli.md). `nemesis.toml` is the only file to edit: the CLI passes every setting to compose itself, and keeps just the secrets it generates in `.env`.
- **Docker Compose with `tools/nemesis-ctl.sh`:** the `.env` file (see [env.example](https://github.com/SpecterOps/Nemesis/blob/main/env.example)), which `compose.yaml` turns into each container's environment variables.

`env.example` and `nemesis.toml.example` list every setting, uncommented, with the same defaults, and `compose.yaml` has no defaults of its own: a setting missing from `.env` stops `tools/nemesis-ctl.sh` (and `docker compose`) with its name, and a key missing from `nemesis.toml` keeps its default.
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
| `[egress] sso` | `EGRESS_PROXY_SSO_ALLOW` | `egressProxy.allow.sso` | the single sign-on provider's hosts |
| `[egress] connectors` | `EGRESS_PROXY_CONNECTORS_ALLOW` | `egressProxy.allow.connectors` | the connectors' hosts and their authorization servers'; default: none |
| `[egress] ports` | `EGRESS_PROXY_ALLOWED_PORTS` | `egressProxy.allowedPorts` | default 443, 80 |
| `[egress] storage` | `EGRESS_PROXY_STORAGE_ALLOW` | `egressProxy.allow.storage` | an external object store; default: `S3_ENDPOINT`'s host |
| `[storage] backend` | `STORAGE_BACKEND` | `storage.backend` | `seaweedfs` (bundled) or `s3` (an external S3-compatible store) |
| `[storage] endpoint` | `S3_ENDPOINT` | `storage.s3.endpoint` | `http://seaweedfs:8333` for the bundled store |
| `[storage] region` | `S3_REGION` | `storage.s3.region` | |
| `[storage] bucket` | `S3_BUCKET` | `storage.s3.bucket` | an external store's bucket must already exist |
| `[symbols] stores` | `SYMBOL_STORES` | `decompilerService.env.symbolStores` | a JSON list in the environment and Helm; default: Microsoft's public symbol server, enabled; empty: none |

`[deploy] environment`, `build`, `wait` and `wait_timeout` only concern Docker Compose. The equivalents for Kubernetes are the image tags and `helm upgrade --wait`.

## Service Settings

The container variable is what the service reads; the `nemesis.toml` key sets the `.env` variable for the CLI. In `.env`, some have a service-specific name, e.g. `ENRICHMENT_MAX_PARALLEL_WORKFLOWS` and `DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS` both set a container's `MAX_PARALLEL_WORKFLOWS`, each for its own service.

| Service | Container variable | `.env` | Helm value | Default | `nemesis.toml` |
|---|---|---|---|---|---|
| all | `LOG_LEVEL` | `LOG_LEVEL` | `nemesis.logLevel` | `INFO` | `logging.level` |
| file-enrichment, alerting, web-api | `NEMESIS_URL` | `NEMESIS_URL` | `nemesis.url` | (required) | `access.url` |
| file-enrichment | `MAX_PARALLEL_WORKFLOWS` | `ENRICHMENT_MAX_PARALLEL_WORKFLOWS` | `fileEnrichment.env.maxParallelWorkflows` | `5` | `processing.enrichment_max_parallel_workflows` |
| file-enrichment | `MAX_WORKFLOW_EXECUTION_TIME` | `MAX_WORKFLOW_EXECUTION_TIME` | `fileEnrichment.env.maxWorkflowExecutionTime` | `300` | `processing.max_workflow_execution_time` |
| file-enrichment | `ENRICHMENT_MODULE_TIMEOUT_SECONDS` | `ENRICHMENT_MODULE_TIMEOUT_SECONDS` | `fileEnrichment.env.moduleTimeoutSeconds` | `180` | `processing.enrichment_module_timeout_seconds` |
| file-enrichment | `ENRICHMENT_MODULE_WORKERS` | `ENRICHMENT_MODULE_WORKERS` | `fileEnrichment.env.moduleWorkers` | `8` | `processing.enrichment_module_workers` |
| file-enrichment | `ENABLE_PII_DETECTION` | `ENABLE_PII_DETECTION` | `fileEnrichment.env.enablePiiDetection` | `false` | `processing.enable_pii_detection` |
| file-enrichment | `PII_DETECTION_THRESHOLD` | `PII_DETECTION_THRESHOLD` | `fileEnrichment.env.piiDetectionThreshold` | `0.7` | `processing.pii_detection_threshold` |
| file-enrichment | `MAX_EXTRACTION_NESTING_LEVEL` | `MAX_EXTRACTION_NESTING_LEVEL` | `fileEnrichment.env.maxExtractionNestingLevel` | `8` | `processing.max_extraction_nesting_level` |
| file-enrichment | `WORKFLOW_RUNTIME_LOG_LEVEL` | `WORKFLOW_RUNTIME_LOG_LEVEL` | `fileEnrichment.env.workflowRuntimeLogLevel` | `WARNING` | `logging.workflow_runtime` |
| file-enrichment | `WORKFLOW_CLIENT_LOG_LEVEL` | `WORKFLOW_CLIENT_LOG_LEVEL` | `fileEnrichment.env.workflowClientLogLevel` | `WARNING` | `logging.workflow_client` |
| document-conversion | `MAX_PARALLEL_WORKFLOWS` | `DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS` | `documentConversion.env.maxParallelWorkflows` | `5` | `processing.documentconversion_max_parallel_workflows` |
| document-conversion | `MAX_WORKFLOW_EXECUTION_TIME` | `MAX_WORKFLOW_EXECUTION_TIME` | `documentConversion.env.maxWorkflowExecutionTime` | `300` | `processing.max_workflow_execution_time` |
| document-conversion | `TIKA_OCR_LANGUAGES` | `TIKA_OCR_LANGUAGES` | `documentConversion.env.tikaOcrLanguages` | `eng` | `processing.ocr_languages` |
| web-api, housekeeping | `DEFAULT_EXPIRATION_DAYS` | `DEFAULT_EXPIRATION_DAYS` | `nemesis.defaultExpirationDays` | `100` | `processing.default_expiration_days` |
| web-api | `NEMESIS_USER` | `NEMESIS_USER` | `credentials.admin.user` | `nemesis` | `access.user` |
| web-api | `NEMESIS_LOCAL_LOGIN` | `NEMESIS_LOCAL_LOGIN` | `auth.localLogin` | `true` | `access.local_login` |
| web-api | `NEMESIS_SESSION_TTL_HOURS` | `NEMESIS_SESSION_TTL_HOURS` | `auth.sessionTtlHours` | `8` | `access.session_ttl_hours` |
| web-api | `MCP_ENABLE_SQL_TOOL` | `MCP_ENABLE_SQL_TOOL` | `webApi.env.mcpEnableSqlTool` | `true` | `access.mcp_sql_tool` |
| web-api | `MCP_SQL_TIMEOUT_MS` | `MCP_SQL_TIMEOUT_MS` | `webApi.env.mcpSqlTimeoutMs` | `15000` | `access.mcp_sql_timeout_ms` |
| web-api | `MCP_ENABLE_WRITE_TOOLS` | `MCP_ENABLE_WRITE_TOOLS` | `webApi.env.mcpEnableWriteTools` | `false` | `access.mcp_write_tools` |
| web-api | `MCP_OUTPUT_CHAR_BUDGET` | `MCP_OUTPUT_CHAR_BUDGET` | `webApi.env.mcpOutputCharBudget` | `20000` | `access.mcp_output_char_budget` |
| web-api | `OIDC_ISSUER_URL` | `OIDC_ISSUER_URL` | `auth.oidc.issuerUrl` | (none: single sign-on off) | `sso.issuer_url` |
| web-api | `OIDC_CLIENT_ID` | `OIDC_CLIENT_ID` | `auth.oidc.clientId` | (none) | `sso.client_id` |
| web-api | `OIDC_DISPLAY_NAME` | `OIDC_DISPLAY_NAME` | `auth.oidc.displayName` | `single sign-on` | `sso.display_name` |
| web-api | `OIDC_SCOPES` | `OIDC_SCOPES` | `auth.oidc.scopes` | `openid profile email` | `sso.scopes` |
| web-api | `OIDC_GROUPS_CLAIM` | `OIDC_GROUPS_CLAIM` | `auth.oidc.groupsClaim` | `groups` | `sso.groups_claim` |
| web-api | `OIDC_GROUP_ROLE_MAP` | `OIDC_GROUP_ROLE_MAP` | `auth.oidc.groupRoleMap` | (none) | `sso.group_role_map` |
| web-api | `OIDC_REQUIRED_GROUP` | `OIDC_REQUIRED_GROUP` | `auth.oidc.requiredGroup` | (none) | `sso.required_group` |
| web-api | `OIDC_AUTO_PROVISION` | `OIDC_AUTO_PROVISION` | `auth.oidc.autoProvision` | `true` | `sso.auto_provision` |
| web-api | `OIDC_ACCEPT_ACCESS_TOKENS` | `OIDC_ACCEPT_ACCESS_TOKENS` | `auth.oidc.acceptAccessTokens` | `false` | `sso.accept_access_tokens` |
| web-api | `OIDC_API_AUDIENCE` | `OIDC_API_AUDIENCE` | `auth.oidc.apiAudience` | `nemesis-api` | `sso.api_audience` |
| web-api | `DISK_SPACE_ALERTS_ENABLED` | `DISK_SPACE_ALERTS_ENABLED` | `webApi.env.diskSpaceAlertsEnabled` | `true` | `alerts.disk_space_alerts_enabled` |
| web-api | `DISK_SPACE_ALERT_THRESHOLD_PERCENT` | `DISK_SPACE_ALERT_THRESHOLD_PERCENT` | `webApi.env.diskSpaceAlertThresholdPercent` | `5` | `alerts.disk_space_alert_threshold_percent` |
| alerting | `APPRISE_URLS` | `APPRISE_URLS` | `alerting.env.appriseUrls` | (none) | `alerts.apprise_urls` |
| housekeeping | `CLEANUP_SCHEDULE` | — | `housekeeping.env.cleanupSchedule` | `*/5 * * * *` | — |
| agents | `MAX_BUDGET` | `LLM_MAX_BUDGET` | `llm.agents.env.maxBudget` | `100` | `llm.max_budget` |
| agents | `BUDGET_DURATION` | `LLM_BUDGET_DURATION` | `llm.agents.env.budgetDuration` | `30d` | `llm.budget_duration` |
| agents | `PHOENIX_ENABLED` | `PHOENIX_ENABLED` | `llm.agents.env.phoenixEnabled` | `false` | `deploy.phoenix_enabled` |
| agents | `MCP_MAX_RESULTS` | `MCP_MAX_RESULTS` | `llm.agents.env.mcpMaxResults` | `100` | `llm.mcp_max_results` |
| agents | `TRIAGE_CONSENSUS_THRESHOLD` | `TRIAGE_CONSENSUS_THRESHOLD` | `llm.agents.env.triageConsensusThreshold` | `3` | `llm.triage_consensus_threshold` |
| agents | `DOTNET_ANALYSIS_RUN_REQUEST_LIMIT` | `DOTNET_ANALYSIS_RUN_REQUEST_LIMIT` | `llm.agents.env.dotnetAnalysisRunRequestLimit` | `25` | `llm.dotnet_analysis_run_request_limit` |
| agents | `DOTNET_ANALYSIS_RUN_TOKENS_LIMIT` | `DOTNET_ANALYSIS_RUN_TOKENS_LIMIT` | `llm.agents.env.dotnetAnalysisRunTokensLimit` | `1000000` | `llm.dotnet_analysis_run_tokens_limit` |
| agents | `WORKFLOW_RUNTIME_LOG_LEVEL` | `WORKFLOW_RUNTIME_LOG_LEVEL` | `llm.agents.env.workflowRuntimeLogLevel` | `WARNING` | `logging.workflow_runtime` |
| agents | `WORKFLOW_CLIENT_LOG_LEVEL` | `WORKFLOW_CLIENT_LOG_LEVEL` | `llm.agents.env.workflowClientLogLevel` | `WARNING` | `logging.workflow_client` |
| decompiler-service | `DECOMPILERS` | `DECOMPILERS` | `decompilerService.env.decompilers` | `kuna` | `decompiler.decompilers` |
| decompiler-service | `DECOMPILER_MAX_CONCURRENT` | `DECOMPILER_MAX_CONCURRENT` | `decompilerService.env.maxConcurrent` | `1` | `decompiler.max_concurrent` |
| decompiler-service | `DECOMPILER_TIMEOUT_SECONDS` | `DECOMPILER_TIMEOUT_SECONDS` | `decompilerService.env.timeoutSeconds` | `1200` | `decompiler.timeout_seconds` |
| decompiler-service | `DECOMPILER_JOBS` | `DECOMPILER_JOBS` | `decompilerService.env.jobs` | `2` | `decompiler.jobs` |
| decompiler-service | `DECOMPILER_MAX_FUNCTION_SECONDS` | `DECOMPILER_MAX_FUNCTION_SECONDS` | `decompilerService.env.maxFunctionSeconds` | `60` | `decompiler.max_function_seconds` |
| decompiler-service | `SYMBOL_MAX_PDB_MB` | `SYMBOL_MAX_PDB_MB` | `decompilerService.env.symbolMaxPdbMb` | `1024` | `symbols.max_pdb_mb` |
| decompiler-service | `DECOMPILER_PDB_CACHE_MB` | `DECOMPILER_PDB_CACHE_MB` | `decompilerService.env.pdbCacheMb` | `4096` | `decompiler.pdb_cache_mb` |

### Tuning Knobs

Some settings have a default in the code only, and neither `compose.yaml` nor the Helm chart passes them by name:

- the enrichment modules' parser limits and DPAPI limits (see [Enrichment Configuration](enrichment_configuration.md#module-timeouts-and-parser-limits))
- the workflow slot wait
- alerting's retries

To change one:

- **Docker Compose:** add the variable to the service in a compose override file (neither `.env` nor `nemesis.toml` reaches it).
- **Helm:** add it to `fileEnrichment.extraEnv` for file-enrichment.

Each service's `settings.py` lists its settings, defaults and limits.
