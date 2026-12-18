"""enrichment-worker (and archive-worker listing): run enrichment modules on one file, from one download.

**Input** (ModuleRunInput): the job, the file's ``FileEnriched`` (what nearly every module reads from the database
today through get_file_enriched_async), the modules to try in execution order, the related files a module may read
(registry_hive's other hives) and the project's YARA rule set reference. Nothing else is read from the database.

**Staging.** For each module that produces a result, the worker stages:
- its result (StagedModuleResult, JSON) at module_result_object_id(job, module), and
- every file it makes (transforms, derived files) at module_output_object_id(job, module, slot), slots numbered from
  0 as the module asks for them.
The manifest it returns (ModuleRunManifest) lists per module only an outcome, a short error, the result's size, the
output slots it used and declares, and counts. Results, findings, keys and file bytes stay in object storage.

**Retries and poison files.** Before it starts a module the worker writes a progress record (ModuleRunProgress, at
progress_object_id(job)) marking it started, and replaces the mark with the module's outcome when it ends. A retry
of the same job reads the record (plan_module_run): finished modules keep their outcome and are not run again, and a
module still marked started (the attempt died in it: a crash, OOM or kill) is reported INTERRUPTED and not run
again, so a file that kills the worker is not fed to the same module twice. This replaces today's marker in the
workflows row, which a worker can't write.

**Dependencies.** The only declared dependency (dotnet_analyzer after pe_analyzer) orders modules and passes no data,
and no module reads another module's result for the same file. Modules run in the order given in one activity, so
a later dependency that needs an earlier result can read it from the earlier module's staged result.

**Commit.** The coordinator validates the manifest (validate_module_run_manifest), then reads and validates each
staged result (parse_staged_module_result) and commits it. Output objects become the transforms' and derived files'
objects as they are, without a copy. Afterwards it deletes what is left (staged_objects_after_commit), or everything
the job may have written when it discards the job (staged_objects_of_discarded_job).
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import AfterValidator, Field, model_validator

from ..models import EnrichmentResult, FileEnriched, FileObject, Finding, FindingCategory, FindingOrigin, Transform
from .base import (
    ContractViolation,
    ModuleName,
    NonNegativeInt,
    ShortError,
    StrictModel,
    Violation,
    ViolationCode,
    no_nul,
    parse_staged_json,
    raise_if_any,
)
from .effects import (
    ARCHIVE_WORKER_MODULES,
    EFFECTS_BY_MODULE,
    NOT_SUPPORTED_UNDER_BOUNDARY,
    DerivedFileEffect,
    DotNetDispatchEffect,
    Effect,
)
from .identity import (
    WorkerActivity,
    module_output_object_id,
    module_result_object_id,
    progress_object_id,
    yara_rules_object_id,
)
from .jobs import JobEnvelope, check_job_binding
from .limits import (
    MAX_EFFECTS_PER_MODULE,
    MAX_FILE_OBJECT_TYPE_CHARS,
    MAX_FILE_OBJECTS_PER_FINDING,
    MAX_FINDING_NAME_CHARS,
    MAX_FINDINGS_PER_MODULE,
    MAX_MODULE_DURATION_MS,
    MAX_MODULES_PER_JOB,
    MAX_OUTPUT_OBJECTS_PER_JOB,
    MAX_OUTPUT_OBJECTS_PER_MODULE,
    MAX_RELATED_FILES,
    MAX_STAGED_RESULT_BYTES,
    MAX_TRANSFORM_TYPE_CHARS,
    MAX_TRANSFORMS_PER_MODULE,
)

# --- input ---


class RelatedFile(StrictModel):
    """Another file of the project a module may read, chosen by the coordinator (registry_hive: the SYSTEM hive
    that decrypts a SAM or SECURITY hive)."""

    role: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
    file: FileEnriched


class YaraRulesRef(StrictModel):
    """The project's enabled YARA rules, staged by the coordinator as a YaraRulesBundle at
    yara_rules_object_id(project, version). Absent from the input while the YARA tool is off in the project."""

    version: NonNegativeInt
    object_id: UUID


class YaraRulesBundle(StrictModel):
    """What the coordinator stages for YaraRulesRef: rule name -> rule text, the enabled rules only."""

    project_id: UUID
    version: NonNegativeInt
    rules: dict[str, str]


class ModuleRunInput(StrictModel):
    job: JobEnvelope
    file: FileEnriched
    # In execution order; the worker asks each module's should_process first
    modules: Annotated[list[ModuleName], Field(min_length=1, max_length=MAX_MODULES_PER_JOB)]
    related_files: Annotated[list[RelatedFile], Field(max_length=MAX_RELATED_FILES)] = Field(default_factory=list)
    yara_rules: YaraRulesRef | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        job = self.job
        if job.activity not in (WorkerActivity.RUN_MODULES, WorkerActivity.LIST_ARCHIVE):
            raise ValueError("the job is not a module run")
        if job.object_id != self.file.object_id or job.project_id != self.file.project_id:
            raise ValueError("the file is not the job's object")
        if len(set(self.modules)) != len(self.modules):
            raise ValueError("a module is listed twice")
        if unsupported := sorted(set(self.modules) & NOT_SUPPORTED_UNDER_BOUNDARY.keys()):
            raise ValueError(f"modules not supported on a worker: {', '.join(unsupported)}")
        archive_modules = set(self.modules) & ARCHIVE_WORKER_MODULES
        if job.activity == WorkerActivity.LIST_ARCHIVE and archive_modules != set(self.modules):
            raise ValueError("an archive listing runs archive modules only")
        if job.activity == WorkerActivity.RUN_MODULES and archive_modules:
            raise ValueError("archive modules run on the archive worker")
        related_ids = [related.file.object_id for related in self.related_files]
        if len(set(related_ids)) != len(related_ids) or self.file.object_id in related_ids:
            raise ValueError("related files must be distinct and other than the job's file")
        if any(related.file.project_id != job.project_id for related in self.related_files):
            raise ValueError("related files must be in the job's project")
        if self.yara_rules is not None and self.yara_rules.object_id != yara_rules_object_id(
            job.project_id, self.yara_rules.version
        ):
            raise ValueError("yara_rules does not name the project's staged rule set")
        return self


# --- outcomes, progress and manifest ---


class ModuleOutcome(StrEnum):
    STARTED = "started"  # in a progress record only: the module is running (or its attempt died in it)
    SUCCEEDED = "succeeded"  # its result is staged
    NO_RESULT = "no_result"  # it ran and found nothing to store
    NOT_APPLICABLE = "not_applicable"  # should_process said no
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    INTERRUPTED = "interrupted"  # an earlier attempt died in it; not run again
    NOT_STARTED = "not_started"  # the job's deadline passed first


# Outcomes after which the module may have written output slots whose count the worker can't vouch for: a timed-out
# module may still be running on an abandoned thread, an interrupted one died mid-write
_UNKNOWN_SLOTS = frozenset({ModuleOutcome.FAILED, ModuleOutcome.TIMED_OUT, ModuleOutcome.INTERRUPTED})
# Outcomes of a module that never ran, so it staged nothing
_DID_NOT_RUN = frozenset({ModuleOutcome.NOT_APPLICABLE, ModuleOutcome.NOT_STARTED})

INTERRUPTED_ERROR = "started in an earlier attempt that did not finish"


class ModuleEntry(StrictModel):
    """One module's outcome. Its staged result and output objects are found by derivation from the job and the
    module name; the entry only says how big the result is and which output slots it declares."""

    module_name: ModuleName
    outcome: ModuleOutcome
    error: ShortError | None = None
    result_bytes: Annotated[int, Field(ge=0, le=MAX_STAGED_RESULT_BYTES)] = 0
    # How many output slots the module asked for (0..n-1), and those its result refers to
    output_slots_used: Annotated[int, Field(ge=0, le=MAX_OUTPUT_OBJECTS_PER_MODULE)] = 0
    output_slots: Annotated[
        list[Annotated[int, Field(ge=0, lt=MAX_OUTPUT_OBJECTS_PER_MODULE)]],
        Field(max_length=MAX_OUTPUT_OBJECTS_PER_MODULE),
    ] = Field(default_factory=list)
    finding_count: Annotated[int, Field(ge=0, le=MAX_FINDINGS_PER_MODULE)] = 0
    transform_count: Annotated[int, Field(ge=0, le=MAX_TRANSFORMS_PER_MODULE)] = 0
    effect_count: Annotated[int, Field(ge=0, le=MAX_EFFECTS_PER_MODULE)] = 0
    duration_ms: Annotated[int, Field(ge=0, le=MAX_MODULE_DURATION_MS)] = 0


class ModuleRunManifest(StrictModel):
    """What the activity returns: one entry per requested module."""

    job_id: UUID
    project_id: UUID
    object_id: UUID
    entries: Annotated[list[ModuleEntry], Field(max_length=MAX_MODULES_PER_JOB)]


class ModuleRunProgress(StrictModel):
    """The worker's own record of a module run, rewritten as each module starts and ends (see the module docstring)."""

    job_id: UUID
    entries: Annotated[list[ModuleEntry], Field(max_length=MAX_MODULES_PER_JOB)] = Field(default_factory=list)

    def record(self, entry: ModuleEntry) -> "ModuleRunProgress":
        """The record with ENTRY in place of the module's earlier entry (or added)."""
        entries = [e for e in self.entries if e.module_name != entry.module_name] + [entry]
        return ModuleRunProgress(job_id=self.job_id, entries=entries)

    def to_manifest(self, job: ModuleRunInput) -> ModuleRunManifest:
        """The manifest to return once every module of JOB has an outcome, in JOB's module order."""
        by_name = {e.module_name: e for e in self.entries}
        if missing := [m for m in job.modules if m not in by_name]:
            raise ValueError(f"no outcome yet for: {', '.join(missing)}")
        if running := [m for m in job.modules if by_name[m].outcome == ModuleOutcome.STARTED]:
            raise ValueError(f"still marked started: {', '.join(running)}")
        return ModuleRunManifest(
            job_id=job.job.job_id,
            project_id=job.job.project_id,
            object_id=job.file.object_id,
            entries=[by_name[m] for m in job.modules],
        )


@dataclass(frozen=True)
class ModuleRunPlan:
    """What a (re)started module run does: keep ``carried`` (outcomes from earlier attempts, a module that was
    running when an attempt died now INTERRUPTED) and run ``to_run`` in order."""

    carried: tuple[ModuleEntry, ...]
    to_run: tuple[str, ...]


def plan_module_run(job: ModuleRunInput, progress: ModuleRunProgress | None) -> ModuleRunPlan:
    """The plan for an attempt of JOB, given the progress record an earlier attempt left (None on the first)."""
    if progress is None:
        return ModuleRunPlan(carried=(), to_run=tuple(job.modules))
    if progress.job_id != job.job.job_id:
        raise ContractViolation([Violation(ViolationCode.WRONG_JOB, "progress.job_id", "not this job")])
    by_name = {e.module_name: e for e in progress.entries}
    carried = []
    for name in job.modules:
        entry = by_name.get(name)
        if entry is None:
            continue
        if entry.outcome == ModuleOutcome.STARTED:
            entry = ModuleEntry(module_name=name, outcome=ModuleOutcome.INTERRUPTED, error=INTERRUPTED_ERROR)
        carried.append(entry)
    done = {e.module_name for e in carried}
    return ModuleRunPlan(carried=tuple(carried), to_run=tuple(m for m in job.modules if m not in done))


# --- the staged result ---


class StagedFileObject(StrictModel):
    type: Annotated[str, Field(min_length=1, max_length=MAX_FILE_OBJECT_TYPE_CHARS), AfterValidator(no_nul)]
    object_id: UUID | None = None
    metadata: dict[str, Any] | None = None

    def to_file_object(self) -> FileObject:
        return FileObject(type=self.type, object_id=self.object_id, metadata=self.metadata)


class StagedFinding(StrictModel):
    category: FindingCategory
    finding_name: Annotated[str, Field(min_length=1, max_length=MAX_FINDING_NAME_CHARS), AfterValidator(no_nul)]
    origin_type: Literal["enrichment_module"] = "enrichment_module"
    origin_name: ModuleName
    object_id: UUID
    severity: Annotated[int, Field(ge=0, le=10)]
    raw_data: dict[str, Any]
    data: Annotated[list[StagedFileObject], Field(max_length=MAX_FILE_OBJECTS_PER_FINDING)] = Field(
        default_factory=list
    )

    def to_finding(self) -> Finding:
        return Finding(
            category=self.category,
            finding_name=self.finding_name,
            origin_type=FindingOrigin.ENRICHMENT_MODULE,
            origin_name=self.origin_name,
            object_id=self.object_id,
            severity=self.severity,
            raw_data=self.raw_data,
            data=[obj.to_file_object() for obj in self.data],
        )


class StagedTransform(StrictModel):
    type: Annotated[str, Field(min_length=1, max_length=MAX_TRANSFORM_TYPE_CHARS), AfterValidator(no_nul)]
    object_id: UUID  # one of the module's declared output objects
    metadata: dict[str, Any] | None = None

    def to_transform(self) -> Transform:
        return Transform(type=self.type, object_id=self.object_id, metadata=self.metadata)


class StagedModuleResult(StrictModel):
    """One module's result as the worker stages it: today's EnrichmentResult plus the effects the coordinator
    applies (effects.py)."""

    job_id: UUID
    object_id: UUID
    module_name: ModuleName
    results: dict[str, Any] | None = None
    transforms: Annotated[list[StagedTransform], Field(max_length=MAX_TRANSFORMS_PER_MODULE)] = Field(
        default_factory=list
    )
    findings: Annotated[list[StagedFinding], Field(max_length=MAX_FINDINGS_PER_MODULE)] = Field(default_factory=list)
    effects: Annotated[list[Effect], Field(max_length=MAX_EFFECTS_PER_MODULE)] = Field(default_factory=list)

    def to_enrichment_result(self) -> EnrichmentResult:
        """The result as the coordinator stores it (common.models.EnrichmentResult)."""
        return EnrichmentResult(
            module_name=self.module_name,
            results=self.results,
            transforms=[t.to_transform() for t in self.transforms],
            findings=[f.to_finding() for f in self.findings],
        )


# --- validation (coordinator) ---


def declared_output_ids(job: ModuleRunInput, entry: ModuleEntry) -> dict[UUID, int]:
    """The output objects ENTRY declares, by object ID -> slot."""
    return {module_output_object_id(job.job.job_id, entry.module_name, slot): slot for slot in entry.output_slots}


def validate_module_run_manifest(job: ModuleRunInput, manifest: ModuleRunManifest) -> None:
    """Raises ContractViolation unless MANIFEST answers JOB: one entry per requested module and nothing else,
    outcomes consistent with what they declare, and output slots within what the module used and the job allows."""
    violations = check_job_binding(
        job.job, job_id=manifest.job_id, project_id=manifest.project_id, object_id=manifest.object_id
    )
    requested = set(job.modules)
    seen: set[str] = set()
    total_slots = 0
    for i, entry in enumerate(manifest.entries):
        where = f"entries[{i}]"
        # An unexpected name is worker text: it is never echoed
        if entry.module_name not in requested:
            violations.append(Violation(ViolationCode.UNEXPECTED_ENTRY, where, "a module the job did not request"))
            continue
        if entry.module_name in seen:
            violations.append(Violation(ViolationCode.DUPLICATE_ENTRY, where, f"second entry for {entry.module_name}"))
            continue
        seen.add(entry.module_name)
        violations.extend(_entry_violations(entry, where))
        total_slots += len(entry.output_slots)
    if missing := [m for m in job.modules if m not in seen]:
        violations.append(Violation(ViolationCode.MISSING_ENTRY, "entries", f"no outcome for {', '.join(missing)}"))
    if total_slots > MAX_OUTPUT_OBJECTS_PER_JOB:
        violations.append(
            Violation(ViolationCode.LIMIT_EXCEEDED, "entries", f"over {MAX_OUTPUT_OBJECTS_PER_JOB} output objects")
        )
    raise_if_any(violations)


def _entry_violations(entry: ModuleEntry, where: str) -> list[Violation]:
    violations = []
    succeeded = entry.outcome == ModuleOutcome.SUCCEEDED
    if entry.outcome == ModuleOutcome.STARTED:
        violations.append(Violation(ViolationCode.INCONSISTENT, f"{where}.outcome", "started is for progress only"))
    if succeeded != (entry.result_bytes > 0):
        violations.append(
            Violation(ViolationCode.INCONSISTENT, f"{where}.result_bytes", "set exactly when the module succeeded")
        )
    if not succeeded and (entry.output_slots or entry.finding_count or entry.transform_count or entry.effect_count):
        violations.append(Violation(ViolationCode.INCONSISTENT, where, "declares output without a result"))
    if entry.outcome in _DID_NOT_RUN and entry.output_slots_used:
        violations.append(Violation(ViolationCode.INCONSISTENT, f"{where}.output_slots_used", "the module did not run"))
    if len(set(entry.output_slots)) != len(entry.output_slots):
        violations.append(Violation(ViolationCode.DUPLICATE_ENTRY, f"{where}.output_slots", "a slot is listed twice"))
    if any(slot >= entry.output_slots_used for slot in entry.output_slots):
        violations.append(
            Violation(ViolationCode.UNDECLARED_OBJECT, f"{where}.output_slots", "a slot past output_slots_used")
        )
    return violations


def parse_staged_module_result(job: ModuleRunInput, entry: ModuleEntry, data: bytes) -> StagedModuleResult:
    """The staged result of ENTRY's module (DATA: the object's bytes), validated against JOB and ENTRY. Call with
    entries of a manifest that passed validate_module_run_manifest."""
    where = f"result[{entry.module_name}]"
    if entry.outcome != ModuleOutcome.SUCCEEDED:
        raise ContractViolation([Violation(ViolationCode.INCONSISTENT, where, "the module staged no result")])
    if len(data) != entry.result_bytes:
        raise ContractViolation([Violation(ViolationCode.INCONSISTENT, where, "size differs from result_bytes")])
    result = parse_staged_json(StagedModuleResult, data, max_bytes=MAX_STAGED_RESULT_BYTES, where=where)
    validate_staged_module_result(job, entry, result)
    return result


def validate_staged_module_result(job: ModuleRunInput, entry: ModuleEntry, result: StagedModuleResult) -> None:
    """Raises ContractViolation unless RESULT is ENTRY's module's result for JOB's file, makes findings only about
    that file in the module's name, refers only to the file and the outputs ENTRY declares (and to each of those),
    and holds only effects the module produces."""
    module = entry.module_name
    where = f"result[{module}]"
    violations = []
    if result.job_id != job.job.job_id:
        violations.append(Violation(ViolationCode.WRONG_JOB, f"{where}.job_id", "not this job"))
    if result.object_id != job.file.object_id:
        violations.append(Violation(ViolationCode.WRONG_JOB, f"{where}.object_id", "not this job's object"))
    if result.module_name != module:
        violations.append(Violation(ViolationCode.WRONG_JOB, f"{where}.module_name", "not the entry's module"))

    declared = declared_output_ids(job, entry)
    referenced: set[UUID] = set()

    transform_ids = [t.object_id for t in result.transforms]
    for i, object_id in enumerate(transform_ids):
        if object_id not in declared:
            violations.append(Violation(ViolationCode.UNDECLARED_OBJECT, f"{where}.transforms[{i}].object_id"))
    if len(set(transform_ids)) != len(transform_ids):
        violations.append(Violation(ViolationCode.DUPLICATE_ENTRY, f"{where}.transforms", "an object used twice"))
    referenced.update(transform_ids)

    for i, finding in enumerate(result.findings):
        if finding.object_id != job.file.object_id:
            violations.append(Violation(ViolationCode.FOREIGN_FINDING, f"{where}.findings[{i}].object_id"))
        if finding.origin_name != module:
            violations.append(Violation(ViolationCode.FOREIGN_FINDING, f"{where}.findings[{i}].origin_name"))
        for j, obj in enumerate(finding.data):
            if obj.object_id is None or obj.object_id == job.file.object_id:
                continue
            if obj.object_id not in declared:
                violations.append(
                    Violation(ViolationCode.UNDECLARED_OBJECT, f"{where}.findings[{i}].data[{j}].object_id")
                )
            referenced.add(obj.object_id)

    allowed_effects = EFFECTS_BY_MODULE.get(module, frozenset())
    derived_ids = []
    dispatches = 0
    for i, effect in enumerate(result.effects):
        if effect.kind not in allowed_effects:
            violations.append(Violation(ViolationCode.EFFECT_NOT_ALLOWED, f"{where}.effects[{i}]", effect.kind))
            continue
        if isinstance(effect, DerivedFileEffect):
            if effect.object_id not in declared:
                violations.append(Violation(ViolationCode.UNDECLARED_OBJECT, f"{where}.effects[{i}].object_id"))
            derived_ids.append(effect.object_id)
        elif isinstance(effect, DotNetDispatchEffect):
            dispatches += 1
    if len(set(derived_ids)) != len(derived_ids):
        violations.append(Violation(ViolationCode.DUPLICATE_ENTRY, f"{where}.effects", "a file derived twice"))
    if dispatches > 1:
        violations.append(Violation(ViolationCode.DUPLICATE_ENTRY, f"{where}.effects", "more than one dispatch"))
    referenced.update(derived_ids)

    if unreferenced := sorted(declared[oid] for oid in declared.keys() - referenced):
        violations.append(
            Violation(ViolationCode.INCONSISTENT, f"{where}", f"declared output slots not referenced: {unreferenced}")
        )
    for field, count, actual in (
        ("finding_count", entry.finding_count, len(result.findings)),
        ("transform_count", entry.transform_count, len(result.transforms)),
        ("effect_count", entry.effect_count, len(result.effects)),
    ):
        if count != actual:
            violations.append(Violation(ViolationCode.INCONSISTENT, f"{where}", f"{field} differs from the result"))
    raise_if_any(violations)


# --- cleanup (coordinator) ---


def staged_objects_after_commit(job: ModuleRunInput, manifest: ModuleRunManifest) -> list[UUID]:
    """What to delete once a validated MANIFEST's results are committed: the progress record, every staged result
    (now in the database), and every output slot a module may have written that its result does not refer to."""
    job_id = job.job.job_id
    ids = [progress_object_id(job_id)]
    for entry in manifest.entries:
        if entry.outcome in _DID_NOT_RUN:
            continue
        ids.append(module_result_object_id(job_id, entry.module_name))
        used = MAX_OUTPUT_OBJECTS_PER_MODULE if entry.outcome in _UNKNOWN_SLOTS else entry.output_slots_used
        kept = set(entry.output_slots)
        ids.extend(module_output_object_id(job_id, entry.module_name, s) for s in range(used) if s not in kept)
    return ids


def staged_objects_of_discarded_job(job: ModuleRunInput) -> list[UUID]:
    """Every object JOB may have written, for a job whose output is not committed (refused, too late, abandoned).
    Doesn't rely on the worker's manifest, which a discarded job may not have or may have lied in."""
    job_id = job.job.job_id
    ids = [progress_object_id(job_id)]
    for module in job.modules:
        ids.append(module_result_object_id(job_id, module))
        ids.extend(module_output_object_id(job_id, module, s) for s in range(MAX_OUTPUT_OBJECTS_PER_MODULE))
    return ids
