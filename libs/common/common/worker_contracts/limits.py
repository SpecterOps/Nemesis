"""Every bound the coordinator holds worker output to, in one place.

Workers parse hostile files, so everything they return or stage is checked against these before it is committed.
Activity outputs land in Dapr workflow history: they are kept small (counts, slot numbers, short errors) and the
bulky part is staged in object storage, where the per-kind byte limits below apply.
"""

# --- names and short text ---

# Module names are identifiers ("yara_scanner", "chrome_local_state_parser")
MODULE_NAME_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
# A failed module's error as the worker reports it. Today's runner keeps 100 characters of the exception; a little
# more room for the module name and the exception class. Stored on the workflow record, never logged.
MAX_ERROR_CHARS = 300
# Dapr workflow instance IDs: <name>.<project id>.<hex>.<object id> today, about 120 characters
MAX_WORKFLOW_ID_CHARS = 256
# libmagic's description can be long (document properties, PE details); files_enriched.magic_type is TEXT
MAX_MAGIC_TYPE_CHARS = 2048
MAX_MIME_TYPE_CHARS = 255
# findings.finding_name, findings.origin_name, transforms.type are VARCHAR(255)
MAX_FINDING_NAME_CHARS = 255
MAX_TRANSFORM_TYPE_CHARS = 255
MAX_FILE_OBJECT_TYPE_CHARS = 255

# --- enrichment-worker: module runs ---

# There are about 40 modules; a job lists the ones to try, in execution order
MAX_MODULES_PER_JOB = 64
# Files a module may read besides the job's own (registry_hive pairs SYSTEM with SAM and SECURITY)
MAX_RELATED_FILES = 8
# Objects one module may write (transforms, derived files). evtx resubmits up to 100 script blocks plus its reports.
MAX_OUTPUT_OBJECTS_PER_MODULE = 128
# All modules of a job together, so a manifest listing output slots stays small in workflow history
MAX_OUTPUT_OBJECTS_PER_JOB = 1024
MAX_TRANSFORMS_PER_MODULE = 32
# yara_scanner makes one finding per matching rule
MAX_FINDINGS_PER_MODULE = 500
MAX_FILE_OBJECTS_PER_FINDING = 16
# lsass_dump can carry many masterkeys
MAX_EFFECTS_PER_MODULE = 256
# A module's staged result (results, findings, transforms, effects as JSON): today it becomes one enrichments row
MAX_STAGED_RESULT_BYTES = 64 * 1024 * 1024
# The worker's progress record for a module run: one short entry per module
MAX_PROGRESS_BYTES = 256 * 1024
# Upper bound on how long one module may report it ran (a day): rejects nonsense, not slow modules
MAX_MODULE_DURATION_MS = 24 * 3600 * 1000

# --- enrichment-worker: plaintext preparation ---

# Same as today's plaintext_content chunking: keeps each row's tsvector under PostgreSQL's 1 MB limit
PLAINTEXT_CHUNK_MAX_BYTES = 100_000
# The decoded text of one file. Today's indexing has no cap; this one keeps a staged object the coordinator reads
# into memory bounded.
MAX_STAGED_PLAINTEXT_BYTES = 256 * 1024 * 1024

# --- archive-worker ---

# Members per extraction batch: each becomes one new_file message the coordinator publishes before the next batch
DEFAULT_BATCH_MEMBERS = 256
MAX_BATCH_MEMBERS = 1000
# Bytes per batch: a batch stops before the member that would exceed it (a single larger member still goes alone)
DEFAULT_BATCH_BYTES = 1024 * 1024 * 1024
MAX_BATCH_BYTES = 16 * 1024 * 1024 * 1024
# One member's decompressed size: a larger one is not extracted (reported as too large) whatever the batch allows
DEFAULT_MAX_MEMBER_BYTES = 8 * 1024 * 1024 * 1024
MAX_MEMBER_BYTES = 64 * 1024 * 1024 * 1024
# A member that decompresses to more than this many times its compressed size is taken for a bomb and not extracted
# (only where the format records a member's compressed size, and only past RATIO_CHECK_MIN_BYTES: tiny members of
# zeros reach any ratio). Today's container extraction logs this ratio as suspicious.
DEFAULT_MAX_COMPRESSION_RATIO = 1000
RATIO_CHECK_MIN_BYTES = 1024 * 1024
# A guard against a worker that never reports done: 100k batches is far past any real archive or disk image
MAX_BATCHES_PER_IMPORT = 100_000
# The worker's resume position (format-specific, opaque to the coordinator)
MAX_CURSOR_CHARS = 1024
# A member's identity inside its archive, e.g. its central-directory index and header offset
MAX_MEMBER_KEY_CHARS = 512
# A member's path inside its archive; Linux PATH_MAX
MAX_MEMBER_PATH_CHARS = 4096
# Failed members reported by name per batch (the rest are only counted)
MAX_REPORTED_MEMBER_FAILURES = 32
# The claimed input of a mounted-folder import, relative to the claims folder
MAX_CLAIM_PATH_CHARS = 4096
# SecurityInfo owner and group as files_enriched stores them
MAX_OWNER_CHARS = 1000

# --- archive-worker: interactive ZIP reads (MCP) ---

# Shared with web-api so its messages can state the worker's bounds without taking those numbers from the worker.

# The MCP listing pages at most this many members (web_api.mcp.tools.content.ZIP_LIST_MAX)
ZIP_LIST_MAX = 1000
# Members a ZIP may have for a listing or a read (its end record's count, then the parsed directory's)
ZIP_MAX_MEMBERS = 100_000
# The central directory's size, from the end record, checked before it is read
ZIP_MAX_DIRECTORY_BYTES = 16 * 1024 * 1024
# Bytes one member read returns (also the most of a member read as text)
ZIP_READ_MAX_BYTES = 8 * 1024 * 1024
# A compressed member is decompressed from its start: at most this much of it per call
ZIP_MAX_MEMBER_SCAN_BYTES = 64 * 1024 * 1024
# One storage fetch reads at least this much; one call fetches at most ZIP_MAX_FETCH_BYTES in all (compressed data can
# be a quarter larger than what it decompresses to, plus the directory and a few blocks)
ZIP_READ_BLOCK = 1024 * 1024
ZIP_MAX_FETCH_BYTES = ZIP_MAX_MEMBER_SCAN_BYTES * 5 // 4 + ZIP_MAX_DIRECTORY_BYTES + 8 * ZIP_READ_BLOCK
# The ranges of the worker's ZIP settings (ZIP_MAX_ARCHIVE_BYTES, ZIP_CALL_SECONDS), which a refusal may report
ZIP_MAX_ARCHIVE_BYTES_LIMIT = 4_294_967_296
ZIP_MAX_CALL_SECONDS = 50
# A ZIP's entry count and directory size as its end record states them (ZIP64: 8-byte fields)
ZIP_MAX_RECORD_VALUE = 2**64 - 1
MAX_ZIP_MEMBER_KIND_CHARS = 32

# --- errors the coordinator raises ---

# Violations listed in one ContractViolation (the count of the rest is given)
MAX_REPORTED_VIOLATIONS = 20
