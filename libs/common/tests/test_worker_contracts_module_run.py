"""worker_contracts: module runs, the staged result manifest, effects, retries and cleanup."""

import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
from common.models import FileEnriched, FileHashes
from common.worker_contracts.base import ContractViolation, ViolationCode
from common.worker_contracts.effects import (
    EFFECTS_BY_MODULE,
    NOT_SUPPORTED_UNDER_BOUNDARY,
    DerivedFileEffect,
    DpapiMasterkeyEffect,
)
from common.worker_contracts.identity import (
    WorkerActivity,
    module_output_object_id,
    module_result_object_id,
    progress_object_id,
    yara_rules_object_id,
)
from common.worker_contracts.jobs import JobEnvelope
from common.worker_contracts.limits import MAX_OUTPUT_OBJECTS_PER_MODULE
from common.worker_contracts.module_run import (
    INTERRUPTED_ERROR,
    ModuleEntry,
    ModuleOutcome,
    ModuleRunInput,
    ModuleRunManifest,
    ModuleRunProgress,
    RelatedFile,
    YaraRulesRef,
    parse_staged_module_result,
    plan_module_run,
    staged_objects_after_commit,
    staged_objects_of_discarded_job,
    validate_module_run_manifest,
)
from pydantic import ValidationError

PROJECT = UUID("11111111-1111-1111-1111-111111111111")
OBJECT = UUID("22222222-2222-2222-2222-222222222222")
MODULES = ["pe_analyzer", "dotnet_analyzer", "lnk_parser"]


def make_file(object_id: UUID = OBJECT, project_id: UUID = PROJECT) -> FileEnriched:
    return FileEnriched(
        object_id=object_id,
        agent_id="agent",
        source="host://ws01",
        project_id=project_id,
        timestamp=datetime(2026, 12, 1, tzinfo=UTC),
        path="/C:/Windows/System32/config/SYSTEM",
        file_name="SYSTEM",
        size=10,
        hashes=FileHashes(md5="a" * 32, sha1="b" * 40, sha256="c" * 64),
        magic_type="data",
        mime_type="application/octet-stream",
        is_plaintext=False,
        is_container=False,
    )


def make_input(
    modules: list[str] | None = None, activity: WorkerActivity = WorkerActivity.RUN_MODULES, **overrides: Any
) -> ModuleRunInput:
    job = JobEnvelope.create(
        workflow_id="wf",
        activity=activity,
        project_id=PROJECT,
        object_id=OBJECT,
        deadline=datetime(2026, 12, 16, tzinfo=UTC),
    )
    fields: dict[str, Any] = {"job": job, "file": make_file(), "modules": modules or MODULES}
    return ModuleRunInput(**(fields | overrides))


JOB = make_input()
JOB_ID = JOB.job.job_id


def entry(module: str, outcome: ModuleOutcome = ModuleOutcome.NOT_APPLICABLE, **fields: Any) -> ModuleEntry:
    return ModuleEntry(module_name=module, outcome=outcome, **fields)


def manifest(entries: list[ModuleEntry], **overrides: Any) -> ModuleRunManifest:
    fields: dict[str, Any] = {"job_id": JOB_ID, "project_id": PROJECT, "object_id": OBJECT, "entries": entries}
    return ModuleRunManifest(**(fields | overrides))


def out(module: str, slot: int) -> UUID:
    return module_output_object_id(JOB_ID, module, slot)


# --- input ---


class TestModuleRunInput:
    def test_round_trips_through_a_dapr_payload(self):
        assert ModuleRunInput.model_validate(JOB.model_dump()) == JOB

    def test_unsupported_modules_are_never_dispatched(self):
        with pytest.raises(ValidationError, match="not supported on a worker"):
            make_input(["lnk_parser", "chrome_cookies_parser"])

    def test_a_module_listed_twice_is_refused(self):
        with pytest.raises(ValidationError, match="twice"):
            make_input(["lnk_parser", "lnk_parser"])

    def test_archive_modules_run_on_the_archive_worker(self):
        with pytest.raises(ValidationError, match="archive worker"):
            make_input(["container_analyzer"])
        listing = make_input(["container_analyzer"], activity=WorkerActivity.LIST_ARCHIVE)
        assert listing.modules == ["container_analyzer"]
        with pytest.raises(ValidationError, match="archive modules only"):
            make_input(["lnk_parser"], activity=WorkerActivity.LIST_ARCHIVE)

    def test_other_activities_are_refused(self):
        with pytest.raises(ValidationError, match="not a module run"):
            make_input(activity=WorkerActivity.BASIC_ANALYSIS)

    def test_file_must_be_the_jobs_object(self):
        with pytest.raises(ValidationError, match="not the job's object"):
            make_input(file=make_file(object_id=uuid4()))

    def test_related_files_stay_in_the_project(self):
        hive = RelatedFile(role="system_hive", file=make_file(object_id=uuid4()))
        assert make_input(["registry_hive"], related_files=[hive]).related_files == [hive]
        with pytest.raises(ValidationError, match="job's project"):
            make_input(related_files=[RelatedFile(role="x", file=make_file(uuid4(), uuid4()))])
        with pytest.raises(ValidationError, match="distinct"):
            make_input(related_files=[RelatedFile(role="x", file=make_file())])

    def test_yara_rules_must_be_the_projects(self):
        good = YaraRulesRef(version=4, object_id=yara_rules_object_id(PROJECT, 4))
        assert make_input(["yara_scanner"], yara_rules=good).yara_rules == good
        with pytest.raises(ValidationError, match="yara_rules"):
            make_input(yara_rules=YaraRulesRef(version=4, object_id=yara_rules_object_id(uuid4(), 4)))

    def test_bad_module_names_are_refused(self):
        with pytest.raises(ValidationError):
            make_input(["Bad-Name"])


# --- retries ---


class TestPlanAndProgress:
    def test_first_attempt_runs_everything(self):
        plan = plan_module_run(JOB, None)
        assert plan.carried == () and plan.to_run == tuple(MODULES)

    def test_a_retry_skips_finished_modules_and_the_one_that_died(self):
        progress = ModuleRunProgress(job_id=JOB_ID)
        progress = progress.record(entry("pe_analyzer", ModuleOutcome.STARTED))
        progress = progress.record(entry("pe_analyzer", ModuleOutcome.NO_RESULT))
        progress = progress.record(entry("dotnet_analyzer", ModuleOutcome.STARTED))
        plan = plan_module_run(JOB, progress)
        assert plan.to_run == ("lnk_parser",)
        assert [(e.module_name, e.outcome) for e in plan.carried] == [
            ("pe_analyzer", ModuleOutcome.NO_RESULT),
            ("dotnet_analyzer", ModuleOutcome.INTERRUPTED),
        ]
        assert plan.carried[1].error == INTERRUPTED_ERROR

    def test_progress_of_another_job_is_refused(self):
        with pytest.raises(ContractViolation) as caught:
            plan_module_run(JOB, ModuleRunProgress(job_id=uuid4()))
        assert caught.value.codes == {ViolationCode.WRONG_JOB}

    def test_progress_for_unrequested_modules_is_ignored(self):
        progress = ModuleRunProgress(job_id=JOB_ID).record(entry("pdf_analyzer", ModuleOutcome.STARTED))
        assert plan_module_run(JOB, progress).to_run == tuple(MODULES)

    def test_record_replaces_the_modules_entry(self):
        progress = ModuleRunProgress(job_id=JOB_ID).record(entry("lnk_parser", ModuleOutcome.STARTED))
        progress = progress.record(entry("lnk_parser", ModuleOutcome.FAILED, error="boom"))
        assert [(e.module_name, e.outcome) for e in progress.entries] == [("lnk_parser", ModuleOutcome.FAILED)]

    def test_manifest_comes_in_job_order_once_all_are_done(self):
        progress = ModuleRunProgress(job_id=JOB_ID)
        for module in reversed(MODULES):
            progress = progress.record(entry(module))
        result = progress.to_manifest(JOB)
        assert [e.module_name for e in result.entries] == MODULES
        validate_module_run_manifest(JOB, result)

    def test_manifest_needs_every_outcome(self):
        progress = ModuleRunProgress(job_id=JOB_ID).record(entry("pe_analyzer"))
        with pytest.raises(ValueError, match="no outcome yet"):
            progress.to_manifest(JOB)
        for module in MODULES[1:]:
            progress = progress.record(entry(module, ModuleOutcome.STARTED))
        with pytest.raises(ValueError, match="still marked started"):
            progress.to_manifest(JOB)


# --- manifest ---


def succeeded(module: str, slots: list[int], **fields: Any) -> ModuleEntry:
    defaults: dict[str, Any] = {"result_bytes": 100, "output_slots_used": len(slots), "output_slots": slots}
    return entry(module, ModuleOutcome.SUCCEEDED, **(defaults | fields))


def valid_entries() -> list[ModuleEntry]:
    return [
        succeeded("pe_analyzer", [0], transform_count=1, finding_count=1, effect_count=1),
        entry("dotnet_analyzer", ModuleOutcome.FAILED, error="ValueError: bad header"),
        entry("lnk_parser"),
    ]


class TestManifest:
    def test_valid_manifest(self):
        validate_module_run_manifest(JOB, manifest(valid_entries()))

    @pytest.mark.parametrize(
        "overrides", [{"job_id": uuid4()}, {"project_id": uuid4()}, {"object_id": uuid4()}], ids=str
    )
    def test_manifest_for_another_job_is_refused(self, overrides):
        with pytest.raises(ContractViolation) as caught:
            validate_module_run_manifest(JOB, manifest(valid_entries(), **overrides))
        assert caught.value.codes == {ViolationCode.WRONG_JOB}

    def test_unrequested_module_is_refused_without_echoing_its_name(self):
        entries = [*valid_entries(), entry("leaked_secret_name")]
        with pytest.raises(ContractViolation) as caught:
            validate_module_run_manifest(JOB, manifest(entries))
        assert caught.value.codes == {ViolationCode.UNEXPECTED_ENTRY}
        assert "leaked_secret_name" not in str(caught.value)

    def test_duplicate_and_missing_entries(self):
        entries = [entry("pe_analyzer"), entry("pe_analyzer"), entry("dotnet_analyzer")]
        with pytest.raises(ContractViolation) as caught:
            validate_module_run_manifest(JOB, manifest(entries))
        assert caught.value.codes == {ViolationCode.DUPLICATE_ENTRY, ViolationCode.MISSING_ENTRY}
        assert "lnk_parser" in str(caught.value)

    @pytest.mark.parametrize(
        "bad",
        [
            entry("lnk_parser", ModuleOutcome.STARTED),
            entry("lnk_parser", ModuleOutcome.SUCCEEDED),  # no result size
            entry("lnk_parser", ModuleOutcome.NO_RESULT, result_bytes=5),
            entry("lnk_parser", ModuleOutcome.FAILED, output_slots_used=1, output_slots=[0]),
            entry("lnk_parser", ModuleOutcome.NO_RESULT, finding_count=1),
            entry("lnk_parser", ModuleOutcome.NOT_APPLICABLE, output_slots_used=2),
        ],
        ids=["started", "succeeded-without-size", "no-result-with-size", "failed-with-output", "counts", "not-run"],
    )
    def test_inconsistent_entries_are_refused(self, bad):
        with pytest.raises(ContractViolation) as caught:
            validate_module_run_manifest(JOB, manifest([*valid_entries()[:2], bad]))
        assert caught.value.codes == {ViolationCode.INCONSISTENT}

    def test_slots_must_be_used_and_distinct(self):
        with pytest.raises(ContractViolation) as caught:
            validate_module_run_manifest(JOB, manifest([*valid_entries()[1:], succeeded("pe_analyzer", [0, 0])]))
        assert ViolationCode.DUPLICATE_ENTRY in caught.value.codes
        with pytest.raises(ContractViolation) as caught:
            entries = [*valid_entries()[1:], succeeded("pe_analyzer", [3], output_slots_used=2)]
            validate_module_run_manifest(JOB, manifest(entries))
        assert caught.value.codes == {ViolationCode.UNDECLARED_OBJECT}

    def test_slots_past_the_module_limit_do_not_parse(self):
        with pytest.raises(ValidationError):
            succeeded("pe_analyzer", [MAX_OUTPUT_OBJECTS_PER_MODULE])

    def test_outputs_of_the_whole_job_are_bounded(self):
        modules = [f"module_{i}" for i in range(9)]
        job = make_input(modules)
        slots = list(range(MAX_OUTPUT_OBJECTS_PER_MODULE))
        entries = [succeeded(m, slots) for m in modules]
        with pytest.raises(ContractViolation) as caught:
            validate_module_run_manifest(job, manifest(entries, job_id=job.job.job_id))
        assert caught.value.codes == {ViolationCode.LIMIT_EXCEEDED}


# --- staged results ---


def finding(**overrides: Any) -> dict[str, Any]:
    value = {
        "category": "credential",
        "finding_name": "unpacked_python",
        "origin_name": "pe_analyzer",
        "object_id": str(OBJECT),
        "severity": 5,
        "raw_data": {"k": "v"},
        "data": [{"type": "finding_summary", "metadata": {"summary": "x"}}],
    }
    return value | overrides


def staged(module: str = "pe_analyzer", **overrides: Any) -> dict[str, Any]:
    value = {
        "job_id": str(JOB_ID),
        "object_id": str(OBJECT),
        "module_name": module,
        "results": {"parsed": {"sections": 3}},
        "transforms": [{"type": "UnpackedPython", "object_id": str(out(module, 0)), "metadata": {"a": 1}}],
        "findings": [finding(origin_name=module)],
        "effects": [{"kind": "derived_file", "object_id": str(out(module, 0)), "path_suffix": "UnpackedPython.zip"}],
    }
    return value | overrides


def encode(value: dict[str, Any]) -> bytes:
    return json.dumps(value).encode()


def parse(value: dict[str, Any], module_entry: ModuleEntry | None = None, job: ModuleRunInput = JOB):
    data = encode(value)
    module_entry = module_entry or succeeded(
        "pe_analyzer",
        [0],
        transform_count=len(value["transforms"]),
        finding_count=len(value["findings"]),
        effect_count=len(value["effects"]),
    )
    return parse_staged_module_result(job, module_entry.model_copy(update={"result_bytes": len(data)}), data)


def codes(value: dict[str, Any], module_entry: ModuleEntry | None = None) -> set[ViolationCode]:
    with pytest.raises(ContractViolation) as caught:
        parse(value, module_entry)
    return caught.value.codes


class TestStagedResult:
    def test_valid_result_converts_to_the_stored_form(self):
        result = parse(staged())
        stored = result.to_enrichment_result()
        assert stored.module_name == "pe_analyzer"
        assert stored.transforms[0].object_id == out("pe_analyzer", 0)
        assert stored.findings[0].object_id == OBJECT and stored.findings[0].origin_type == "enrichment_module"
        assert isinstance(result.effects[0], DerivedFileEffect)

    def test_size_must_match_the_entry(self):
        data = encode(staged())
        with pytest.raises(ContractViolation) as caught:
            parse_staged_module_result(JOB, succeeded("pe_analyzer", [0], result_bytes=len(data) + 1), data)
        assert caught.value.codes == {ViolationCode.INCONSISTENT}

    def test_entry_without_result_has_nothing_to_parse(self):
        with pytest.raises(ContractViolation):
            parse_staged_module_result(JOB, entry("pe_analyzer", ModuleOutcome.NO_RESULT), b"{}")

    def test_result_of_another_job_or_module(self):
        assert codes(staged(job_id=str(uuid4()))) == {ViolationCode.WRONG_JOB}
        assert codes(staged(object_id=str(uuid4()))) == {ViolationCode.WRONG_JOB}
        assert ViolationCode.WRONG_JOB in codes(staged(module_name="lnk_parser"))

    def test_findings_only_about_this_file_in_the_modules_name(self):
        assert codes(staged(findings=[finding(object_id=str(uuid4()))])) == {ViolationCode.FOREIGN_FINDING}
        assert codes(staged(findings=[finding(origin_name="yara_scanner")])) == {ViolationCode.FOREIGN_FINDING}

    def test_findings_from_other_origins_do_not_parse(self):
        assert codes(staged(findings=[finding(origin_type="manual")])) == {ViolationCode.MALFORMED}

    def test_references_only_to_declared_outputs(self):
        stray = str(uuid4())
        transforms = [{"type": "t", "object_id": stray}]
        assert ViolationCode.UNDECLARED_OBJECT in codes(staged(transforms=transforms))
        # The job's own file is not an output either: a transform can't point a tab at the original
        assert ViolationCode.UNDECLARED_OBJECT in codes(staged(transforms=[{"type": "t", "object_id": str(OBJECT)}]))
        data = [{"type": "file", "object_id": stray}]
        assert ViolationCode.UNDECLARED_OBJECT in codes(staged(findings=[finding(data=data)]))

    def test_finding_may_point_at_the_file_itself(self):
        parse(staged(findings=[finding(data=[{"type": "file", "object_id": str(OBJECT)}])]))

    def test_every_declared_output_is_referenced(self):
        module_entry = succeeded("pe_analyzer", [0, 1], transform_count=1, finding_count=1, effect_count=1)
        assert codes(staged(), module_entry) == {ViolationCode.INCONSISTENT}

    def test_counts_must_match_the_entry(self):
        module_entry = succeeded("pe_analyzer", [0], transform_count=1, finding_count=2, effect_count=1)
        assert codes(staged(), module_entry) == {ViolationCode.INCONSISTENT}

    def test_an_output_used_by_two_transforms_is_refused(self):
        transforms = [{"type": "a", "object_id": str(out("pe_analyzer", 0))}] * 2
        assert ViolationCode.DUPLICATE_ENTRY in codes(staged(transforms=transforms))

    def test_modules_produce_only_their_own_effects(self):
        effects = [{"kind": "dpapi_system_credential", "machine_key": "aa" * 20, "user_key": "bb" * 20}]
        assert codes(staged(effects=effects)) == {ViolationCode.EFFECT_NOT_ALLOWED}
        assert "dpapi_system_credential" in EFFECTS_BY_MODULE["registry_hive"]

    def test_derived_file_must_be_a_declared_output(self):
        effects = [{"kind": "derived_file", "object_id": str(uuid4()), "path_suffix": "x.zip"}]
        assert ViolationCode.UNDECLARED_OBJECT in codes(staged(effects=effects))

    def test_dotnet_dispatch_at_most_once(self):
        job = make_input(["dotnet_analyzer"])
        value = staged("dotnet_analyzer", transforms=[], findings=[], effects=[{"kind": "dotnet_dispatch"}] * 2)
        value["job_id"] = str(job.job.job_id)
        module_entry = succeeded("dotnet_analyzer", [], effect_count=2)
        with pytest.raises(ContractViolation) as caught:
            parse(value, module_entry, job)
        assert caught.value.codes == {ViolationCode.DUPLICATE_ENTRY}

    @pytest.mark.parametrize(
        "change",
        [
            {"unexpected": 1},
            {"findings": [finding(severity=11)]},
            {"findings": [finding(finding_name="x" * 256)]},
            {"transforms": [{"type": "", "object_id": str(uuid4())}]},
            {"effects": [{"kind": "run_shell"}]},
        ],
    )
    def test_malformed_results_do_not_parse(self, change):
        assert codes(staged(**change)) == {ViolationCode.MALFORMED}


class TestEffects:
    @pytest.mark.parametrize("suffix", ["..", ".", "a/b", "a\\b", "", "x\x00y"])
    def test_derived_file_names_are_one_component(self, suffix):
        with pytest.raises(ValidationError):
            DerivedFileEffect(object_id=uuid4(), path_suffix=suffix)

    def test_lsass_plaintext_masterkey(self):
        effect = DpapiMasterkeyEffect(
            guid=uuid4(), masterkey_type="unknown", plaintext_key="ab" * 64, plaintext_source="lsass"
        )
        assert effect.kind == "dpapi_masterkey"

    @pytest.mark.parametrize(
        "fields",
        [
            # A worker can't claim a verified plaintext
            {"plaintext_key": "ab" * 64, "plaintext_source": "credential"},
            {"plaintext_key": "ab" * 64},
            {"encrypted_key_usercred": "ab" * 8, "plaintext_source": "lsass"},
            {},
            {"encrypted_key_usercred": "AB" * 8},
            {"plaintext_key_sha1": "ab" * 19, "plaintext_source": "lsass"},
        ],
    )
    def test_bad_masterkeys_are_refused(self, fields):
        with pytest.raises(ValidationError):
            DpapiMasterkeyEffect(guid=uuid4(), masterkey_type="user", **fields)

    def test_supported_and_unsupported_do_not_overlap(self):
        assert not set(EFFECTS_BY_MODULE) & set(NOT_SUPPORTED_UNDER_BOUNDARY)


# --- cleanup ---


class TestCleanup:
    def test_after_commit_keeps_only_referenced_outputs(self):
        entries = [
            succeeded("pe_analyzer", [1], output_slots_used=3, transform_count=1),
            entry("dotnet_analyzer", ModuleOutcome.INTERRUPTED, error=INTERRUPTED_ERROR),
            entry("lnk_parser"),
        ]
        ids = staged_objects_after_commit(JOB, manifest(entries))
        assert progress_object_id(JOB_ID) in ids
        assert module_result_object_id(JOB_ID, "pe_analyzer") in ids
        assert {out("pe_analyzer", 0), out("pe_analyzer", 2)} <= set(ids)
        assert out("pe_analyzer", 1) not in ids
        # The interrupted module may have written any slot
        assert {out("dotnet_analyzer", s) for s in range(MAX_OUTPUT_OBJECTS_PER_MODULE)} <= set(ids)
        # A module that never ran wrote nothing
        assert module_result_object_id(JOB_ID, "lnk_parser") not in ids
        assert len(ids) == len(set(ids)) == 1 + 1 + 2 + 1 + MAX_OUTPUT_OBJECTS_PER_MODULE

    def test_discarded_job_drops_everything_it_may_have_written(self):
        ids = staged_objects_of_discarded_job(JOB)
        assert len(ids) == len(set(ids)) == 1 + len(MODULES) * (1 + MAX_OUTPUT_OBJECTS_PER_MODULE)
        assert out("lnk_parser", MAX_OUTPUT_OBJECTS_PER_MODULE - 1) in ids
