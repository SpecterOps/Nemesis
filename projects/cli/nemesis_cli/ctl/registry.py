"""The service settings nemesis.toml sets: one entry per env.example setting the services read, with its nemesis.toml
table and key, and how its value is checked and passed to compose.

nemesis.toml.example (config.EXAMPLE_CONFIG) gives each one its default, the same value env.example has
(tests/test_ctl_registry.py keeps the two in step). The tables with settings of their own ([deploy], [egress],
[symbols], [storage]) are read in config.py; the entries here for those tables are their plain extra keys.
"""

import json
import math
from dataclasses import dataclass

BOOL, INT, NUMBER, TEXT, LIST, PORTS, CHOICE = "bool", "int", "number", "text", "list", "ports", "choice"


@dataclass(frozen=True)
class Setting:
    env: str  # the .env / compose variable
    table: str
    key: str
    kind: str
    help: str = ""
    choices: tuple[str, ...] = ()
    minimum: float = 0  # int/number
    maximum: float = math.inf
    empty_ok: bool = False  # text/list: "" (or []) is a value
    # bool: the compose value for false (TIKA_USE_OCR is on whenever it is non-empty)
    false_value: str = "false"
    # text: passed to compose ending in exactly one "/" (compose appends paths to it, e.g. NEMESIS_URL's grafana)
    trailing_slash: bool = False

    @property
    def name(self) -> str:
        return f"{self.table}.{self.key}"


JSON_MAP = "json_map"

_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
_DAPR_LOG_LEVELS = ("debug", "info", "warn", "error")

SETTINGS: tuple[Setting, ...] = (
    # [deploy]
    Setting("NEMESIS_IMAGE_TAG", "deploy", "image_tag", TEXT, "tag of the ghcr.io/specterops/nemesis images"),
    # [access]
    Setting("NEMESIS_URL", "access", "url", TEXT, trailing_slash=True),
    Setting("NEMESIS_PORT", "access", "port", INT, minimum=1, maximum=65535),
    Setting("NEMESIS_USER", "access", "user", TEXT),
    Setting("NEMESIS_LOCAL_LOGIN", "access", "local_login", BOOL),
    Setting("NEMESIS_SESSION_TTL_HOURS", "access", "session_ttl_hours", INT, minimum=1),
    Setting("NEMESIS_ALLOW_HTTP_AUTH", "access", "allow_http_auth", BOOL),
    Setting("MCP_ENABLE_WRITE_TOOLS", "access", "mcp_write_tools", BOOL),
    Setting("MCP_OUTPUT_CHAR_BUDGET", "access", "mcp_output_char_budget", INT, minimum=1000),
    Setting("MCP_EXTERNAL_WRITE_POLICY", "access", "mcp_write_policy", CHOICE, choices=("default", "approve", "auto")),
    Setting("MCP_ACTION_TTL_HOURS", "access", "mcp_action_ttl_hours", INT, minimum=1, maximum=8760),
    Setting("MCP_MAX_PENDING_ACTIONS", "access", "mcp_max_pending_actions", INT, minimum=1, maximum=10000),
    Setting("MCP_INLINE_TEXT_CHARS", "access", "mcp_inline_text_chars", INT, minimum=100, maximum=1000000),
    Setting("MCP_MAX_TRANSFORM_BYTES", "access", "mcp_max_transform_bytes", INT, minimum=1, maximum=1073741824),
    Setting("MCP_UPLOAD_TTL_SECONDS", "access", "mcp_upload_ttl_seconds", INT, minimum=60, maximum=86400),
    Setting("MCP_MAX_ZIP_BYTES", "access", "mcp_max_zip_bytes", INT, minimum=1, maximum=4294967296),
    # [sso]
    Setting("OIDC_ISSUER_URL", "sso", "issuer_url", TEXT, empty_ok=True),
    Setting("OIDC_CLIENT_ID", "sso", "client_id", TEXT, empty_ok=True),
    Setting("OIDC_DISPLAY_NAME", "sso", "display_name", TEXT),
    Setting("OIDC_SCOPES", "sso", "scopes", TEXT),
    Setting("OIDC_GROUPS_CLAIM", "sso", "groups_claim", TEXT),
    Setting("OIDC_REQUIRED_GROUP", "sso", "required_group", TEXT, empty_ok=True),
    Setting("OIDC_AUTO_PROVISION", "sso", "auto_provision", BOOL),
    Setting("OIDC_DEFAULT_ROLE", "sso", "default_role", TEXT, empty_ok=True),
    Setting("OIDC_ACCEPT_ACCESS_TOKENS", "sso", "accept_access_tokens", BOOL),
    Setting("OIDC_API_AUDIENCE", "sso", "api_audience", TEXT),
    # [logging]
    Setting("LOG_LEVEL", "logging", "level", CHOICE, choices=_LOG_LEVELS),
    Setting("DAPR_LOG_LEVEL", "logging", "dapr", CHOICE, choices=_DAPR_LOG_LEVELS),
    Setting("FILE_ENRICHMENT_DAPR_LOG_LEVEL", "logging", "file_enrichment_dapr", CHOICE, choices=_DAPR_LOG_LEVELS),
    Setting("WORKFLOW_RUNTIME_LOG_LEVEL", "logging", "workflow_runtime", CHOICE, choices=_LOG_LEVELS),
    Setting("WORKFLOW_CLIENT_LOG_LEVEL", "logging", "workflow_client", CHOICE, choices=_LOG_LEVELS),
    # [processing]
    Setting("ENRICHMENT_MAX_PARALLEL_WORKFLOWS", "processing", "enrichment_max_parallel_workflows", INT, minimum=1),
    Setting(
        "DOCUMENTCONVERSION_MAX_PARALLEL_WORKFLOWS",
        "processing",
        "documentconversion_max_parallel_workflows",
        INT,
        minimum=1,
    ),  # fmt: skip
    Setting("MAX_WORKFLOW_EXECUTION_TIME", "processing", "max_workflow_execution_time", INT, minimum=1),
    Setting("ENRICHMENT_MODULE_TIMEOUT_SECONDS", "processing", "enrichment_module_timeout_seconds", INT, minimum=1),
    Setting("ENRICHMENT_MODULE_WORKERS", "processing", "enrichment_module_workers", INT, minimum=1),
    Setting("YARA_RULESET_CHECK_SECONDS", "processing", "yara_ruleset_check_seconds", INT, minimum=1),
    Setting("MAX_EXTRACTION_NESTING_LEVEL", "processing", "max_extraction_nesting_level", INT),
    Setting("DEFAULT_RAW_RETENTION_DAYS", "processing", "default_raw_retention_days", INT, minimum=1),
    Setting("DEFAULT_EXPIRATION_DAYS", "processing", "default_expiration_days", INT, minimum=1),
    Setting("CHAT_RETENTION_DAYS", "processing", "chat_retention_days", INT, minimum=0),
    Setting("MOUNTED_CONTAINER_PATH", "processing", "mounted_container_path", TEXT),
    Setting("ENABLE_MOUNTED_CONTAINERS", "processing", "mounted_containers", BOOL),
    Setting("ENABLE_CONTAINER_UPLOAD_API", "processing", "container_upload_api", BOOL),
    Setting("CLEANUP_CONTAINERS_AFTER_PROCESSING", "processing", "cleanup_mounted_containers", BOOL),
    Setting(
        "MOUNTED_CONTAINER_SETTLE_SECONDS",
        "processing",
        "mounted_container_settle_seconds",
        INT,
        minimum=1,
        maximum=3600,
    ),
    Setting("ENABLE_PII_DETECTION", "processing", "enable_pii_detection", BOOL),
    Setting("PII_DETECTION_THRESHOLD", "processing", "pii_detection_threshold", NUMBER, maximum=1),
    Setting("TIKA_USE_OCR", "processing", "ocr", BOOL, false_value=""),
    Setting("TIKA_OCR_LANGUAGES", "processing", "ocr_languages", TEXT),
    # [alerts]
    Setting(
        "PROJECT_ALERT_PROVIDERS",
        "alerts",
        "project_providers",
        LIST,
        empty_ok=True,
        choices=("slack", "discord", "pushover", "matrix", "mattermost", "signal", "telegram", "gotify", "whatsapp"),
    ),
    Setting("PROJECT_ALERT_SERVERS", "alerts", "project_servers", JSON_MAP),
    Setting("DISK_SPACE_ALERTS_ENABLED", "alerts", "disk_space_alerts_enabled", BOOL),
    Setting("DISK_SPACE_ALERT_THRESHOLD_PERCENT", "alerts", "disk_space_alert_threshold_percent", NUMBER, maximum=100),
    Setting("SEAWEEDFS_METRICS_URL", "alerts", "seaweedfs_metrics_url", TEXT),
    # [llm]
    Setting("LLM_MAX_BUDGET", "llm", "max_budget", NUMBER),
    Setting("LLM_BUDGET_DURATION", "llm", "budget_duration", TEXT),
    Setting("CHAT_DEFAULT_CONTEXT_TOKENS", "llm", "chat_default_context_tokens", INT, minimum=1000, maximum=10_000_000),
    Setting("PHOENIX_ENDPOINT", "llm", "phoenix_endpoint", TEXT),
    Setting("TRIAGE_CONSENSUS_THRESHOLD", "llm", "triage_consensus_threshold", INT, minimum=1),
    Setting("AWS_REGION_NAME", "llm", "aws_region", TEXT),
    Setting("AGENTS_PAUSED", "llm", "agents_paused", BOOL),
    Setting("AGENTS_MAX_CONCURRENT_RUNS", "llm", "agents_max_concurrent_runs", INT, minimum=1),
    Setting("AGENT_MAX_DEPTH", "llm", "agent_max_depth", INT),
    Setting("AGENT_MAX_BATCH_SIZE", "llm", "agent_max_batch_size", INT, minimum=1),
    Setting("AGENT_MAX_ATTEMPTS", "llm", "agent_max_attempts", INT, minimum=1),
    Setting("AGENT_SINGLE_SHOT_MAX_REQUESTS", "llm", "agent_single_shot_max_requests", INT, minimum=1),
    Setting("AGENT_SINGLE_SHOT_TIMEOUT_SECONDS", "llm", "agent_single_shot_timeout_seconds", INT, minimum=1),
    Setting("AGENT_TOOL_LOOP_MAX_REQUESTS", "llm", "agent_tool_loop_max_requests", INT, minimum=1),
    Setting("AGENT_TOOL_LOOP_MAX_TOOL_CALLS", "llm", "agent_tool_loop_max_tool_calls", INT, minimum=1),
    Setting("AGENT_TOOL_LOOP_TIMEOUT_SECONDS", "llm", "agent_tool_loop_timeout_seconds", INT, minimum=1),
    Setting("AGENT_MAX_TOTAL_TOKENS", "llm", "agent_max_total_tokens", INT, minimum=1),
    Setting("AGENT_MAX_CONCURRENT_RUNS", "llm", "agent_max_concurrent_runs", INT, minimum=1),
    Setting("AGENT_MAX_RUNS_PER_HOUR", "llm", "agent_max_runs_per_hour", INT, minimum=1),
    Setting("AGENT_MAX_BUDGET", "llm", "agent_max_budget", NUMBER),
    Setting("AGENT_BUDGET_DURATION", "llm", "agent_budget_duration", TEXT),
    Setting("AGENT_BREAKER_THRESHOLD", "llm", "agent_breaker_threshold", INT, minimum=1),
    Setting("AGENT_LEASE_SECONDS", "llm", "agent_lease_seconds", INT, minimum=60),
    Setting("AGENT_SHUTDOWN_GRACE_SECONDS", "llm", "agent_shutdown_grace_seconds", INT),
    Setting("AGENT_LITELLM_KEY_MODE", "llm", "agent_litellm_key_mode", CHOICE, choices=("auto", "per_agent", "single")),
    Setting("LITELLM_API_URL", "llm", "litellm_url", TEXT),
    Setting("LITELLM_CONFIG_FILE", "llm", "litellm_config", TEXT, "the bundled LiteLLM's config file (a path)"),
    Setting("UPSTREAM_LITELLM_API_BASE", "llm", "upstream_litellm_api_base", TEXT, empty_ok=True),
    # [titus]
    Setting("TITUS_MAX_CONCURRENT_FILES", "titus", "max_concurrent_files", INT, minimum=1),
    Setting("MAX_FILE_SIZE_MB", "titus", "max_file_size_mb", INT, minimum=1),
    Setting("MAX_MATCHES_PER_FILE", "titus", "max_matches_per_file", INT, minimum=1),
    Setting("SNIPPET_LENGTH", "titus", "snippet_length", INT),
    Setting("EXTRACT_ARCHIVES", "titus", "extract_archives", BOOL),
    Setting("EXTRACT_MAX_FILE_SIZE_MB", "titus", "extract_max_file_size_mb", INT, minimum=1),
    Setting("EXTRACT_MAX_TOTAL_SIZE_MB", "titus", "extract_max_total_size_mb", INT, minimum=1),
    Setting("EXTRACT_MAX_DEPTH", "titus", "extract_max_depth", INT),
    Setting("ENABLE_VALIDATION", "titus", "enable_validation", BOOL),
    Setting("VALIDATION_WORKERS", "titus", "validation_workers", INT, minimum=1),
    Setting("DISABLED_RULES", "titus", "disabled_rules", LIST, empty_ok=True),
    Setting("BULK_MAX_MESSAGES", "titus", "bulk_max_messages", INT, minimum=1),
    Setting("BULK_MAX_AWAIT_DURATION_MS", "titus", "bulk_max_await_duration_ms", INT, minimum=1),
    # [decompiler]
    Setting("DECOMPILERS", "decompiler", "decompilers", LIST),
    Setting("DECOMPILER_MAX_CONCURRENT", "decompiler", "max_concurrent", INT, minimum=1),
    Setting("DECOMPILER_TIMEOUT_SECONDS", "decompiler", "timeout_seconds", INT, minimum=1),
    Setting("DECOMPILER_JOBS", "decompiler", "jobs", INT, minimum=1),
    Setting("DECOMPILER_MAX_FUNCTION_SECONDS", "decompiler", "max_function_seconds", INT, minimum=1),
    Setting("DECOMPILER_CPUS", "decompiler", "cpus", NUMBER),
    Setting("DECOMPILER_MEMORY", "decompiler", "memory", TEXT),
    Setting("DECOMPILER_PDB_CACHE_MB", "decompiler", "pdb_cache_mb", INT),
    # [archive]
    Setting("ARCHIVE_BATCH_SLOTS", "archive", "batch_slots", INT, minimum=1),
    Setting("ARCHIVE_INTERACTIVE_SLOTS", "archive", "interactive_slots", INT, minimum=1),
    Setting("ARCHIVE_INTERACTIVE_WAIT_SECONDS", "archive", "interactive_wait_seconds", NUMBER, maximum=30),
    Setting("ARCHIVE_ZIP_CALL_SECONDS", "archive", "zip_call_seconds", NUMBER, maximum=50),
    Setting("ARCHIVE_MEMBER_UPLOAD_CONCURRENCY", "archive", "member_upload_concurrency", INT, minimum=1, maximum=16),
    Setting("ARCHIVE_MEMBER_UPLOAD_WINDOW_BYTES", "archive", "member_upload_window_bytes", INT, minimum=1),
    Setting("ARCHIVE_SCRATCH_MB", "archive", "scratch_mb", INT, minimum=1),
    Setting("ARCHIVE_WORKER_CPUS", "archive", "cpus", NUMBER),
    Setting("ARCHIVE_WORKER_MEMORY", "archive", "memory", TEXT),
    Setting("ARCHIVE_IMPORT_MAX_SECONDS", "archive", "import_max_seconds", INT, minimum=1),
    Setting("ARCHIVE_IMPORT_BATCHES_PER_RUN", "archive", "import_batches_per_run", INT, minimum=1, maximum=1000),
    Setting("ARCHIVE_LISTING_TIMEOUT_SECONDS", "archive", "listing_timeout_seconds", INT, minimum=10, maximum=240),
    Setting("STORED_ARCHIVE_MAX_EXTRACTED_BYTES", "archive", "stored_max_extracted_bytes", INT, minimum=1),
    # [symbols] (stores: config.py)
    Setting("SYMBOL_MAX_PDB_MB", "symbols", "max_pdb_mb", INT, minimum=1),
    # [egress] (the allowlists and ports: config.py)
    Setting("EGRESS_PROXY_STORAGE_PORTS", "egress", "storage_ports", PORTS, empty_ok=True),
    # [storage] (backend, endpoint, region, bucket: config.py)
    Setting("S3_ACCESS_KEY", "storage", "access_key", TEXT),
    # [database]
    Setting("POSTGRES_USER", "database", "postgres_user", TEXT),
    Setting("POSTGRES_HOST", "database", "postgres_host", TEXT),
    Setting("POSTGRES_PORT", "database", "postgres_port", INT, minimum=1, maximum=65535),
    Setting("POSTGRES_DB", "database", "postgres_db", TEXT),
    Setting("POSTGRES_PARAMETERS", "database", "postgres_parameters", TEXT),
    Setting("RABBITMQ_USER", "database", "rabbitmq_user", TEXT),
)

# Settings that were removed. nemesis.toml files copied from an older nemesis.toml.example still carry them, and the
# CLI refuses unknown keys, so these are ignored with a warning instead (never passed to compose, even when the value
# has the wrong type). (table, key) -> (variable name, what to do). Drop an entry a release or two after its removal.
RETIRED: dict[tuple[str, str], tuple[str, str]] = {
    ("llm", "mcp_max_results"): (
        "MCP_MAX_RESULTS",
        "the chatbot's old query tools were removed; delete this line",
    ),
}

BY_ENV = {s.env: s for s in SETTINGS}
TABLES = tuple(dict.fromkeys(s.table for s in SETTINGS))


def keys_of(table: str) -> dict[str, Setting]:
    return {s.key: s for s in SETTINGS if s.table == table}


# Secrets: generated into .env on the first start (env.example's <N_CHAR_RANDOM_STRING> values), or set in
# nemesis.toml's [secrets] table (key: the variable's name in lower case), which wins. AWS_*, OIDC_CLIENT_SECRET,
# LITELLM_API_KEY and UPSTREAM_LITELLM_API_KEY have no generated value: empty unless set.
SECRETS: tuple[str, ...] = (
    "NEMESIS_PASSWORD",
    "S3_SECRET_KEY",
    "RABBITMQ_PASSWORD",
    "RABBITMQ_UI_TOKEN_KEY",
    "POSTGRES_PASSWORD",
    "NEMESIS_API_DB_PASSWORD",
    "NEMESIS_ALERTING_DB_PASSWORD",
    "NEMESIS_WEB_DB_PASSWORD",
    "NEMESIS_ENRICHMENT_DB_PASSWORD",
    "NEMESIS_CONVERSION_DB_PASSWORD",
    "NEMESIS_DECOMPILER_DB_PASSWORD",
    "NEMESIS_HOUSEKEEPING_DB_PASSWORD",
    "NEMESIS_AGENTS_DB_PASSWORD",
    "NEMESIS_HASURA_DB_PASSWORD",
    "NEMESIS_LITELLM_DB_PASSWORD",
    "NEMESIS_PHOENIX_DB_PASSWORD",
    "NEMESIS_DAPR_DB_PASSWORD",
    "NEMESIS_EXPORTER_DB_PASSWORD",
    "NEMESIS_PGBOUNCER_DB_PASSWORD",
    "NEMESIS_SECRETS_KEY",
    "HASURA_ADMIN_SECRET",
    "DAPR_API_TOKEN",
    "DAPR_APP_API_TOKEN",
    "AGENTS_APP_API_TOKEN",
    "FILE_ENRICHMENT_APP_API_TOKEN",
    "DOCUMENT_CONVERSION_APP_API_TOKEN",
    "DECOMPILER_APP_API_TOKEN",
    "HOUSEKEEPING_APP_API_TOKEN",
    "ARCHIVE_WORKER_APP_API_TOKEN",
    "FOLDER_WATCHER_APP_API_TOKEN",
    "LITELLM_ADMIN_PASSWORD",
    "LITELLM_SALT_KEY",
    "EGRESS_PROXY_LLM_PASSWORD",
    "EGRESS_PROXY_ALERTING_PASSWORD",
    "EGRESS_PROXY_TITUS_PASSWORD",
    "EGRESS_PROXY_SYMBOLS_PASSWORD",
    "EGRESS_PROXY_SSO_PASSWORD",
    "EGRESS_PROXY_CONNECTORS_PASSWORD",
    "EGRESS_PROXY_STORAGE_PASSWORD",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "OIDC_CLIENT_SECRET",
    "LITELLM_API_KEY",
    "UPSTREAM_LITELLM_API_KEY",
)
OPTIONAL_SECRETS = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "OIDC_CLIENT_SECRET",
    "LITELLM_API_KEY",
    "UPSTREAM_LITELLM_API_KEY",
)  # empty unless set


def check(setting: Setting, value: object) -> str | None:
    """Why `value` (as TOML gives it) can't be this setting's, or None."""
    kind = setting.kind
    if kind == BOOL:
        return None if isinstance(value, bool) else "true or false"
    if kind in (INT, NUMBER):
        numeric = (int,) if kind == INT else (int, float)
        if isinstance(value, bool) or not isinstance(value, numeric):
            return "a whole number" if kind == INT else "a number"
        if not setting.minimum <= value <= setting.maximum:
            upper = "" if setting.maximum == math.inf else f" to {setting.maximum:g}"
            return f"a number from {setting.minimum:g}{upper}"
        return None
    if kind == CHOICE:
        return None if value in setting.choices else f"one of {', '.join(setting.choices)}"
    if kind == TEXT:
        if not isinstance(value, str):
            return "a string"
        return None if value.strip() or setting.empty_ok else "a non-empty string"
    if kind == LIST:
        if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
            return "a list of non-empty strings"
        if any("," in v for v in value):
            return "a list of strings without commas"
        if setting.choices and any(v not in setting.choices for v in value):
            return f"a list containing only {', '.join(setting.choices)}"
        return None if value or setting.empty_ok else "a non-empty list"
    if kind == JSON_MAP:
        if isinstance(value, dict) and all(
            isinstance(servers, dict) and all(isinstance(url, str) for url in servers.values())
            for servers in value.values()
        ):
            return None
        return "a map of provider names to named server URLs"
    if kind == PORTS:
        if not isinstance(value, list) or not all(
            isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535 for p in value
        ):
            return "a list of port numbers"
        return None if value or setting.empty_ok else "a non-empty list of port numbers"
    raise ValueError(f"unknown kind {kind!r}")


def render(setting: Setting, value: object) -> str:
    """The value as compose reads it from the environment (and as env.example writes it)."""
    if setting.kind == BOOL:
        return "true" if value else setting.false_value
    if setting.kind in (LIST, PORTS):
        return ",".join(str(v) for v in value)  # ty: ignore[not-iterable]
    if setting.kind == JSON_MAP:
        return json.dumps(value)
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if setting.trailing_slash:
        return str(value).rstrip("/") + "/"
    return str(value)


def parse(setting: Setting, raw: str) -> object:
    """An environment variable's value as its TOML type (the inverse of render; errors are the caller's)."""
    kind = setting.kind
    if kind == BOOL:
        if setting.false_value == "":
            return raw != ""
        lowered = raw.strip().lower()
        if lowered in ("true", "1", "yes"):
            return True
        if lowered in ("false", "0", "no"):
            return False
        raise ValueError("must be true or false")
    if kind == INT:
        return int(raw.strip())
    if kind == NUMBER:
        number = float(raw.strip())
        return int(number) if number.is_integer() else number
    if kind in (LIST, PORTS):
        items = [item.strip() for item in raw.split(",") if item.strip()]
        return [int(item) for item in items] if kind == PORTS else items
    if kind == JSON_MAP:
        return json.loads(raw)
    return raw if kind == TEXT else raw.strip()
