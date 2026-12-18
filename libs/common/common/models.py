# src/common/models.py
import re
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Annotated, Any, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid5

from common.data_issues import DataIssueKind, log_data_issue
from common.helpers import MAX_EXTENSION_LENGTH
from common.models2.api import AgentId, SecurityInfo, SourceName, UTCDatetime, is_known_source
from common.models2.base import NemesisModel
from pydantic import BaseModel, Field, field_serializer, field_validator, model_validator

from .logger import get_logger

if TYPE_CHECKING:
    from .models2.api import FileMetadata

logger = get_logger(__name__)

# findings_triage_history.explanation and true_positive_context are VARCHAR(5000): the most triage text a writer (the
# triage agent, the MCP server's triage_finding) may store
TRIAGE_TEXT_MAX_LENGTH = 5000


##########################################
#
# Used for findings
#
##########################################
class FileObject(NemesisModel):
    type: str
    object_id: UUID | None = None
    metadata: dict | None = None


class FindingCategory(StrEnum):
    CREDENTIAL = "credential"
    EXTRACTED_HASH = "extracted_hash"
    EXTRACTED_DATA = "extracted_data"
    VULNERABILITY = "vulnerability"
    YARA_MATCH = "yara_match"
    PII = "pii"
    MISC = "misc"
    INFORMATIONAL = "informational"


class FindingOrigin(StrEnum):
    ENRICHMENT_MODULE = "enrichment_module"
    AI_AGENT = "ai_agent"
    MANUAL = "manual"


class Finding(NemesisModel):
    category: FindingCategory
    finding_name: str
    origin_type: FindingOrigin
    origin_name: str
    object_id: UUID
    severity: int = Field(ge=0, le=10)
    raw_data: dict[str, Any]
    data: list[FileObject]


##########################################
#
# Used for publishing alerts
#
##########################################
class FindingAlert(NemesisModel):
    """A new finding to alert on (file_enrichment -> alerting). Alerting builds the message from it and leaves the
    finding to LLM triage instead when that is enabled for its category."""

    finding_id: int
    project_id: UUID  # the finding's project
    finding_name: str
    category: FindingCategory
    severity: int = Field(ge=0, le=10)
    origin_name: str
    object_id: UUID
    file_path: str  # "UNKNOWN" when the file has no path
    # Secret-scanner (Titus) findings: the rule that matched and the validation outcome, when there was one
    rule_name: str | None = None
    rule_id: str | None = None
    validation_status: Literal["valid", "invalid", "undetermined"] | None = None


class FindingTriageCancelled(NemesisModel):
    """A triage run of the finding was cancelled, so no triage row will come for it (agents -> alerting). Alerting sends
    the alert it held for LLM triage, as an untriaged finding, unless the finding is gone or has been triaged since."""

    finding_id: int
    project_id: UUID


class Alert(NemesisModel):
    body: str
    title: str | None = None  # title is optional, will have a default
    tag: str | None = None  # optional
    service: str | None = None  # service that sent the message (optional)
    category: str | None = None  # finding category (optional)
    severity: int | None = None  # finding severity 0-10 (optional)
    file_path: str | None = None  # file path associated with the alert (optional)


##########################################
#
# .NET
#
##########################################


class DotNetInput(NemesisModel):
    object_id: UUID
    project_id: UUID  # the file's project: its objects' key, and the project the results go to
    file_name: str  # names the decompiled sources' zip


class DotNetMethodInfo(BaseModel):
    MethodName: str
    FilterLevel: str | None = None


class DotNetAssemblyAnalysis(BaseModel):
    AssemblyName: str
    Error: str | None = None
    RemotingChannels: list[str] | None = None
    IsWCFServer: bool = False
    IsWCFClient: bool = False
    SerializationGadgetCalls: dict[str, list[DotNetMethodInfo]] | None = None
    WcfServerCalls: dict[str, list[DotNetMethodInfo]] | None = None
    ClientCalls: dict[str, list[DotNetMethodInfo]] | None = None
    RemotingCalls: dict[str, list[DotNetMethodInfo]] | None = None
    ExecutionCalls: dict[str, list[DotNetMethodInfo]] | None = None

    @field_validator("RemotingChannels", mode="before")
    @classmethod
    def convert_null_to_empty_list(cls, v):
        """Convert null RemotingChannels to empty list."""
        return [] if v is None else v

    @field_validator(
        "SerializationGadgetCalls",
        "WcfServerCalls",
        "ClientCalls",
        "RemotingCalls",
        "ExecutionCalls",
        mode="before",
    )
    @classmethod
    def convert_null_to_empty_dict(cls, v):
        """Convert null dict fields to empty dict."""
        return {} if v is None else v


##########################################
#
# Titus Models
#
##########################################


class GitCommitInfo(BaseModel):
    commit_id: str
    author: str
    author_email: str
    commit_date: str
    message: str


class MatchLocation(BaseModel):
    line: int
    column: int


class ValidationResult(BaseModel):
    status: str = "undetermined"  # "valid", "invalid", "undetermined"
    confidence: float = 0.0
    message: str | None = None
    validated_at: str | None = None
    details: dict[str, str] | None = None

    @property
    def is_valid(self) -> bool:
        return self.status == "valid"


class MatchInfo(BaseModel):
    rule_name: str
    rule_id: str | None = None
    rule_type: str
    matched_content: str
    location: MatchLocation
    snippet: str
    file_path: str | None = None
    git_commit: GitCommitInfo | None = None
    validation_result: ValidationResult | None = None


class ScanStats(BaseModel):
    blobs_seen: int
    blobs_scanned: int
    bytes_seen: int
    bytes_scanned: int
    matches_found: int


class ScanResults(BaseModel):
    scan_duration_ms: int
    bytes_scanned: int
    matches: list[MatchInfo] = []
    stats: ScanStats
    scan_type: str = "regular"  # "regular", "archive", "git_repo"

    @field_validator("matches", mode="before")
    @classmethod
    def coerce_null_matches(cls, v: Any) -> Any:
        """Accept null/None matches from Go's nil-slice JSON serialization."""
        if v is None:
            return []
        return v


class TitusInput(NemesisModel):
    object_id: UUID
    project_id: UUID  # the file's project: its object's key, and the project the results go to
    workflow_id: str
    original_path: str = ""
    # Check the secrets found against the outside services they belong to: only when the project's secret
    # validation switch is on (common.workspaces.SECRET_VALIDATION) and Titus has validation enabled (ENABLE_VALIDATION)
    validate_secrets: bool = False


##########################################
#
# Bulk Enrichment
#
##########################################


class BulkEnrichmentEvent(NemesisModel):
    enrichment_name: str
    object_id: UUID
    project_id: UUID  # the file's project


class SingleEnrichmentWorkflowInput(NemesisModel):
    """Input model for single enrichment workflows (bulk operations)."""

    enrichment_name: str
    object_id: UUID


##########################################
#
# Model for files submitted to the API
#
##########################################
class File(NemesisModel):
    object_id: UUID
    agent_id: AgentId
    source: SourceName
    project_id: UUID
    timestamp: UTCDatetime
    path: str  # | None = None
    originating_object_id: UUID | None = None
    originating_container_id: UUID | None = None
    nesting_level: int | None = None
    # Times and ownership of the file on its original system, when the producer knows them
    creation_time: UTCDatetime | None = None
    access_time: UTCDatetime | None = None
    modification_time: UTCDatetime | None = None
    security_info: SecurityInfo | None = None
    # Stable across a redelivery or a repeated publish of the same submission (an archive member: the contracts'
    # archive_submission_id): file-enrichment admits each submission ID once. None: every message is a new one.
    submission_id: UUID | None = None

    @field_validator("nesting_level")
    @classmethod
    def validate_nesting_level(cls, v):
        """Ensure nesting_level is non-negative when set."""
        if v is not None and v < 0:
            raise ValueError("nesting_level must be >= 0")
        return v

    @field_serializer("timestamp")
    def serialize_datetime(self, dt: datetime, _info):
        return dt.isoformat()

    @classmethod
    def from_file_metadata(cls, metadata: "FileMetadata", object_id: UUID) -> "File":
        """
        Create a File instance from FileMetadata and object_id.

        Args:
            metadata: FileMetadata object containing upload metadata
            object_id: The object ID of the uploaded file

        Returns:
            File instance ready for submission
        """
        assert metadata.timestamp is not None, "FileMetadata.timestamp must not be None"
        if not is_known_source(metadata.source):
            log_data_issue(DataIssueKind.SOURCE_DEFAULTED, field="files.source", object_id=object_id)
        return cls(
            object_id=object_id,
            agent_id=metadata.agent_id,
            source=metadata.source,
            project_id=metadata.project_id,
            timestamp=metadata.timestamp,
            path=metadata.path,
            creation_time=metadata.creation_time,
            access_time=metadata.access_time,
            modification_time=metadata.modification_time,
            security_info=metadata.security_info,
        )

    def is_extracted_from_archive(self) -> bool:
        """
        Check if this file was extracted from a container/archive file.

        Returns:
            True if file has an originating_object_id and nesting_level > 0,
            False otherwise
        """
        return self.originating_object_id is not None and self.nesting_level is not None and self.nesting_level > 0

    def is_transform(self) -> bool:
        """
        Check if this file is a transform of another file.

        A transform is a file derived from another file through processing
        (e.g., decompilation, conversion) rather than extraction from an archive.

        Returns:
            True if file has an originating_object_id and nesting_level is None or 0,
            False otherwise
        """
        return self.originating_object_id is not None and (self.nesting_level is None or self.nesting_level == 0)


##########################################
#
# Models for enriched files
#
##########################################
class Transform(FileObject):
    object_id: UUID  # ty: ignore[incompatible-mutable-override]  # required: transforms.transform_object_id is NOT NULL


# what's returned by enrichment modules
class EnrichmentResult(NemesisModel):
    module_name: str  # Keeping this from original model
    results: dict[str, Any] | None = None  # Raw parsed data
    transforms: list[Transform] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    dependencies: list[str] = Field(default_factory=list)


class FileHashes(BaseModel):
    md5: str
    sha1: str
    sha256: str


class FileEnriched(File):
    file_name: str
    extension: Annotated[str, Field(max_length=MAX_EXTENSION_LENGTH)] | None = None
    size: int
    hashes: FileHashes
    magic_type: str
    mime_type: str
    is_plaintext: bool
    is_container: bool


##########################################
#
# Results published by external analysis services (titus_scanner, dotnet_service), stored by file_enrichment
#
##########################################
class FindingSummaryMetadata(NemesisModel):
    summary: str


class FindingSummaryObject(NemesisModel):
    """A finding's markdown summary display object (a FileObject of type "finding_summary")."""

    type: Literal["finding_summary"]
    metadata: FindingSummaryMetadata

    def to_file_object(self) -> FileObject:
        return FileObject(type=self.type, metadata=self.metadata.model_dump())


class _ExternalFinding(NemesisModel):
    category: FindingCategory
    finding_name: str
    origin_type: FindingOrigin
    origin_name: str
    object_id: UUID
    severity: int = Field(ge=0, le=10)
    data: list[FindingSummaryObject]

    def _raw_data(self) -> dict[str, Any]:
        raise NotImplementedError

    def to_finding(self) -> Finding:
        return Finding(
            category=self.category,
            finding_name=self.finding_name,
            origin_type=self.origin_type,
            origin_name=self.origin_name,
            object_id=self.object_id,
            severity=self.severity,
            raw_data=self._raw_data(),
            data=[obj.to_file_object() for obj in self.data],
        )


class TitusFindingRawData(BaseModel):
    match: MatchInfo


class TitusFinding(_ExternalFinding):
    raw_data: TitusFindingRawData

    def _raw_data(self) -> dict[str, Any]:
        return {"match": self.raw_data.match.model_dump()}


class DotNetFinding(_ExternalFinding):
    raw_data: DotNetAssemblyAnalysis

    def _raw_data(self) -> dict[str, Any]:
        return self.raw_data.model_dump()


class TitusResults(BaseModel):
    matches: list[MatchInfo]
    stats: ScanStats


class DotNetResults(BaseModel):
    inspect_assembly: DotNetAssemblyAnalysis


class DecompilationTransformMetadata(NemesisModel):
    file_name: str
    offer_as_download: bool
    display_title: str


class DecompilationTransform(NemesisModel):
    type: Literal["decompilation"]
    object_id: UUID
    metadata: DecompilationTransformMetadata

    def to_transform(self) -> Transform:
        return Transform(type=self.type, object_id=self.object_id, metadata=self.metadata.model_dump())


class DerivedFile(NemesisModel):
    """An output file to submit as a new file derived from the analyzed one (inherits its metadata)."""

    object_id: UUID
    path_suffix: Annotated[str, Field(min_length=1, pattern=r"^[^/\\]+$")]  # one file name, appended to the parent path


class TitusEnrichmentResult(NemesisModel):
    """titus_scanner's result for one scanned file (titus/titus_output)."""

    object_id: UUID
    project_id: UUID
    module_name: Literal["titus"]
    workflow_id: str  # the file_enrichment workflow that submitted the scan
    results: TitusResults
    findings: list[TitusFinding] = Field(default_factory=list)

    @property
    def has_results(self) -> bool:
        """A scan without matches stores nothing (it only counts as a successful module)."""
        return bool(self.results.matches)

    def to_enrichment_result(self) -> EnrichmentResult:
        return EnrichmentResult(
            module_name=self.module_name,
            results={
                "matches": [match.model_dump() for match in self.results.matches],
                "stats": self.results.stats.model_dump(),
            },
            findings=[finding.to_finding() for finding in self.findings],
        )


class DotNetEnrichmentResult(NemesisModel):
    """dotnet_service's result for one processed assembly (dotnet/dotnet_output)."""

    object_id: UUID
    project_id: UUID
    module_name: Literal["dotnet_service"]
    results: DotNetResults | None = None
    findings: list[DotNetFinding] = Field(default_factory=list)
    transforms: list[DecompilationTransform] = Field(default_factory=list)
    derived_files: list[DerivedFile] = Field(default_factory=list)

    @property
    def has_results(self) -> bool:
        return True

    def to_enrichment_result(self) -> EnrichmentResult:
        return EnrichmentResult(
            module_name=self.module_name,
            results={"inspect_assembly": self.results.inspect_assembly.model_dump()} if self.results else {},
            transforms=[transform.to_transform() for transform in self.transforms],
            findings=[finding.to_finding() for finding in self.findings],
        )


##########################################
#
# Decompilation (decompiler_service) and PDB symbols
#
##########################################
# A PDB file name as a PE's CodeView record names it and symbol stores index it: one path component (no separators,
# no "..", no control characters), so it is safe to use in a store URL and as a local file name
PDB_NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+ -]{0,250}\.pdb", re.IGNORECASE)
DECOMPILER_NAME_PATTERN = r"^[a-z][a-z0-9_]{0,31}$"
SYMBOL_STORE_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$"


class CodeViewInfo(NemesisModel):
    """A PE's PDB fingerprint (CodeView RSDS record), as the pe module stores it in results["codeview"]."""

    guid: Annotated[str, Field(pattern=r"^[0-9A-F]{32}$")]
    age: int = Field(ge=0, le=0xFFFFFFFF)
    pdb_name: str
    symbol_key: str

    @field_validator("pdb_name")
    @classmethod
    def _plain_pdb_name(cls, v: str) -> str:
        if not PDB_NAME_RE.fullmatch(v):
            raise ValueError("pdb_name must be a single *.pdb file name")
        return v

    @model_validator(mode="after")
    def _key_matches(self) -> "CodeViewInfo":
        if self.symbol_key != f"{self.pdb_name}/{self.guid}{self.age:X}/{self.pdb_name}":
            raise ValueError("symbol_key does not match pdb_name, guid and age")
        return self


class SymbolStore(NemesisModel):
    """A SYMSRV-layout HTTP(S) symbol store (one symbol_stores row; the secret is kept out of this model)."""

    name: Annotated[str, Field(pattern=SYMBOL_STORE_NAME_PATTERN)]
    url: str
    enabled: bool = False
    priority: int = Field(default=100, ge=0, le=100000)
    auth_type: Literal["none", "basic", "bearer"] = "none"

    @field_validator("url")
    @classmethod
    def _http_url(cls, v: str) -> str:
        parts = urlsplit(v.strip())
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("url must be an http(s) URL with a host")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("url must not carry credentials, a query or a fragment (set the store's secret instead)")
        return v.strip().rstrip("/")


DECOMPILER_OPTION_NAME_PATTERN = r"^[a-z][a-z0-9_]{0,31}$"
DECOMPILER_OPTION_VALUE_PATTERN = r"^[a-z0-9][a-z0-9_-]{0,31}$"
DecompilerOptionName = Annotated[str, Field(pattern=DECOMPILER_OPTION_NAME_PATTERN)]
DecompilerOptionValue = Annotated[str, Field(pattern=DECOMPILER_OPTION_VALUE_PATTERN)]


class DecompilerOptionChoice(NemesisModel):
    value: DecompilerOptionValue
    label: str
    description: str | None = None


class DecompilerOption(NemesisModel):
    """One setting a decompiler offers in the Decompile dialog: a choice among fixed values."""

    name: DecompilerOptionName
    label: str
    description: str | None = None
    choices: Annotated[list[DecompilerOptionChoice], Field(min_length=1)]
    default: DecompilerOptionValue

    @model_validator(mode="after")
    def _default_is_a_choice(self) -> "DecompilerOption":
        if self.default not in {c.value for c in self.choices}:
            raise ValueError(f"default {self.default!r} is not one of the choices of {self.name}")
        return self


def resolve_decompiler_options(offered: list[DecompilerOption], requested: dict[str, str]) -> dict[str, str]:
    """Every offered option's value: the requested one, else its default. Raises ValueError for an option the decompiler
    doesn't offer or a value that isn't one of its choices."""
    by_name = {option.name: option for option in offered}
    if unknown := sorted(set(requested) - set(by_name)):
        raise ValueError(f"unknown option(s): {', '.join(unknown)}")
    resolved = {}
    for option in offered:
        value = requested.get(option.name, option.default)
        if value not in {c.value for c in option.choices}:
            raise ValueError(f"{option.name} must be one of {', '.join(c.value for c in option.choices)}")
        resolved[option.name] = value
    return resolved


class DecompileStart(NemesisModel):
    """A user's request to decompile a file (POST /decompilations)."""

    object_id: UUID
    decompiler: Annotated[str, Field(pattern=DECOMPILER_NAME_PATTERN)]
    resolve_symbols: bool = True
    # The decompiler's options (GET /decompilers lists them); left out ones take their default
    options: Annotated[dict[DecompilerOptionName, DecompilerOptionValue], Field(max_length=16)] = Field(
        default_factory=dict
    )


class DecompileRequest(DecompileStart):
    """web_api -> decompiler_service (decompiler/decompile_request)."""

    project_id: UUID  # the file's project (web-api reads it): its object's key, and where the results go


class SymbolLookup(NemesisModel):
    """One symbol store's answer for a run's PDB (when no store had it)."""

    store: str
    status: Literal["missing", "error", "blocked"]
    error: str | None = None


class DecompilerSymbols(NemesisModel):
    """What symbol resolution did for a run."""

    requested: bool
    store: str | None = None  # the store the PDB came from
    cached: bool = False  # the PDB came from the decompiler service's own cache (no store queried)
    # When no PDB was found: each enabled store's answer, in priority order (empty: no store is enabled)
    lookups: list[SymbolLookup] | None = None
    pdb_name: str | None = None
    guid: str | None = None
    age: int | None = None


# A run in progress is one `decompilation` transform with status queued/running and no stored file (its object ID is
# decompilation_placeholder_id). web_api adds it when the run is requested, decompiler_service marks it running and
# refreshes its progress every DECOMPILATION_HEARTBEAT_SECONDS, and the run's result replaces it.
DECOMPILATION_HEARTBEAT_SECONDS = 3
# A placeholder older than this is abandoned (the service stopped, the request was lost): it may be requested again.
# The frontend uses the same values (FileViewer/decompilation.js).
DECOMPILATION_QUEUED_STALE_SECONDS = 6 * 3600
DECOMPILATION_RUNNING_STALE_SECONDS = 120
_DECOMPILATION_PLACEHOLDER_NAMESPACE = UUID("6d0f3c0e-6f1b-4c55-9a39-0d4c3d1f5e21")

DecompilationStatus = Literal["queued", "running", "completed", "failed"]
# rendering: a second pass writing the code in another language (kuna: Rust)
DecompilationPhase = Literal["symbols", "decompiling", "rendering", "finalizing"]


def decompilation_placeholder_id(object_id: UUID, decompiler: str) -> UUID:
    """The transform object ID of a file's in-progress run with one decompiler (one at a time per backend)."""
    return uuid5(_DECOMPILATION_PLACEHOLDER_NAMESPACE, f"{object_id}:{decompiler}")


class DecompilationProgress(NemesisModel):
    """How far a running decompilation is (function counts when the backend reports them)."""

    phase: DecompilationPhase
    functions_done: Annotated[int, Field(ge=0)] | None = None
    functions_total: Annotated[int, Field(ge=0)] | None = None
    functions_failed: Annotated[int, Field(ge=0)] | None = None


class DecompilationMetadata(NemesisModel):
    """Metadata on every transform of a decompilation run (the frontend reads the run's status from it)."""

    decompiler: Annotated[str, Field(pattern=DECOMPILER_NAME_PATTERN)]
    status: DecompilationStatus
    file_name: str
    display_title: str
    offer_as_download: bool = False
    # A failed run's log shows as text in its own tab on the file page
    display_type_in_dashboard: Literal["monaco"] | None = None
    symbols: DecompilerSymbols | None = None
    # The decompiler options the run used (defaults filled in)
    options: dict[DecompilerOptionName, DecompilerOptionValue] | None = None
    duration_s: float | None = None
    error: str | None = None
    # In progress only: when it was requested, when the service last reported on it, and how far it is
    requested_at: UTCDatetime | None = None
    updated_at: UTCDatetime | None = None
    progress: DecompilationProgress | None = None


def decompilation_placeholder(request: "DecompileRequest", requested_at: datetime) -> "DecompilerTransform":
    """The `decompilation` transform standing for a requested run until its result replaces it."""
    return DecompilerTransform(
        type="decompilation",
        object_id=decompilation_placeholder_id(request.object_id, request.decompiler),
        metadata=DecompilationMetadata(
            decompiler=request.decompiler,
            status="queued",
            file_name="",
            display_title=f"Decompilation ({request.decompiler})",
            symbols=DecompilerSymbols(requested=request.resolve_symbols),
            options=request.options or None,
            requested_at=requested_at,
            updated_at=requested_at,
        ),
    )


class DecompilerTransform(NemesisModel):
    """A run's one transform on the file: the zip of the decompiled project (or, for a failed run, its log). PDBs from
    symbol stores are never stored in Nemesis (decompiler_service caches them itself)."""

    type: Literal["decompilation"]
    object_id: UUID
    metadata: DecompilationMetadata

    def to_transform(self) -> Transform:
        return Transform(type=self.type, object_id=self.object_id, metadata=self.metadata.model_dump(exclude_none=True))


class DecompilerEnrichmentResult(NemesisModel):
    """decompiler_service's result for one run (decompiler/decompile_output); stored as the run's transforms."""

    object_id: UUID
    project_id: UUID
    module_name: Literal["decompiler"]
    decompiler: Annotated[str, Field(pattern=DECOMPILER_NAME_PATTERN)]
    status: Literal["completed", "failed"]
    error: str | None = None
    symbols: DecompilerSymbols | None = None
    transforms: Annotated[list[DecompilerTransform], Field(min_length=1, max_length=1)]
    # The run's zip, submitted as a file derived from the binary (browsable in the File Viewer's ZIP Explorer)
    derived_files: list[DerivedFile] = Field(default_factory=list)

    @model_validator(mode="after")
    def _finished_transforms(self) -> "DecompilerEnrichmentResult":
        if any(t.metadata.status not in ("completed", "failed") for t in self.transforms):
            raise ValueError("a run's result holds only finished (completed/failed) transforms")
        return self

    @property
    def findings(self) -> list[Finding]:
        return []  # a decompilation makes no findings

    @property
    def has_results(self) -> bool:
        return True

    @property
    def storage_module_name(self) -> str:
        """Each backend keeps its own transforms, so a re-run replaces only that backend's output."""
        return f"decompiler:{self.decompiler}"

    def to_enrichment_result(self) -> EnrichmentResult:
        return EnrichmentResult(
            module_name=self.storage_module_name,
            results={
                "decompiler": self.decompiler,
                "status": self.status,
                "error": self.error,
                "symbols": self.symbols.model_dump() if self.symbols else None,
            },
            transforms=[transform.to_transform() for transform in self.transforms],
        )


ExternalEnrichmentResult = Annotated[
    TitusEnrichmentResult | DotNetEnrichmentResult | DecompilerEnrichmentResult, Field(discriminator="module_name")
]


##########################################
#
# Dapr helper models
#
##########################################
class WorkflowCompletion(NemesisModel):
    """A file's enrichment workflow finished (file_enrichment -> web-api), for the progress of the container it came
    from."""

    object_id: UUID
    project_id: UUID
    originating_container_id: UUID
    workflow_id: str
    completed: bool  # False: the workflow failed
    file_size: int = 0
    timestamp: datetime


class McpActionDecided(NemesisModel):
    """An MCP write reached its end: executed, failed, rejected or expired (web-api -> nothing yet; the agents runtime
    later)."""

    action_id: int
    project_id: UUID
    status: Literal["executed", "failed", "rejected", "expired"]
    agent_run_id: UUID | None = None


class WorkflowResponse(BaseModel):
    workflow_id: str
    status_url: str


class WorkflowStatus(BaseModel):
    status: str
    result: dict | None = None


class CloudEvent[T](BaseModel):
    """Cloud event schema used in Dapr pub/sub"""

    data: T
    datacontenttype: str
    id: str
    pubsubname: str
    source: str
    specversion: str
    topic: str
    traceid: str
    traceparent: str
    tracestate: str
    type: str
