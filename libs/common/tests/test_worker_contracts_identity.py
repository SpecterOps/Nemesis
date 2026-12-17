"""worker_contracts: deterministic IDs, the job envelope and log-safe contract errors."""

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from common.worker_contracts.base import (
    ContractViolation,
    StrictModel,
    Violation,
    ViolationCode,
    parse_output,
    parse_staged_json,
)
from common.worker_contracts.identity import (
    ACTIVITY_APP_IDS,
    ARCHIVE_WORKER_APP_ID,
    ENRICHMENT_WORKER_APP_ID,
    StagedKind,
    WorkerActivity,
    archive_member_object_id,
    archive_submission_id,
    derive_job_id,
    module_output_object_id,
    module_result_object_id,
    plaintext_object_id,
    progress_object_id,
    staged_object_id,
    yara_rules_object_id,
)
from common.worker_contracts.jobs import JobEnvelope, check_job_binding
from common.worker_contracts.limits import MAX_REPORTED_VIOLATIONS
from pydantic import Field, ValidationError

PROJECT = UUID("11111111-1111-1111-1111-111111111111")
OBJECT = UUID("22222222-2222-2222-2222-222222222222")
DEADLINE = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)


def make_job(**overrides: Any) -> JobEnvelope:
    fields: dict[str, Any] = {
        "workflow_id": "enrichment.wf-1",
        "activity": WorkerActivity.RUN_MODULES,
        "project_id": PROJECT,
        "object_id": OBJECT,
        "deadline": DEADLINE,
    }
    fields.update(overrides)
    return JobEnvelope.create(**fields)


class TestJobId:
    def test_same_dispatch_same_id(self):
        first = derive_job_id("wf", WorkerActivity.RUN_MODULES, PROJECT, OBJECT, 3)
        assert first == derive_job_id("wf", WorkerActivity.RUN_MODULES, PROJECT, OBJECT, 3)

    @pytest.mark.parametrize(
        "other",
        [
            ("wf2", WorkerActivity.RUN_MODULES, PROJECT, OBJECT, 0),
            ("wf", WorkerActivity.BASIC_ANALYSIS, PROJECT, OBJECT, 0),
            ("wf", WorkerActivity.RUN_MODULES, uuid4(), OBJECT, 0),
            ("wf", WorkerActivity.RUN_MODULES, PROJECT, uuid4(), 0),
            ("wf", WorkerActivity.RUN_MODULES, PROJECT, None, 0),
            ("wf", WorkerActivity.RUN_MODULES, PROJECT, OBJECT, 1),
        ],
    )
    def test_every_part_counts(self, other):
        assert derive_job_id("wf", WorkerActivity.RUN_MODULES, PROJECT, OBJECT, 0) != derive_job_id(*other)

    def test_negative_sequence_is_refused(self):
        with pytest.raises(ValueError, match="sequence"):
            derive_job_id("wf", WorkerActivity.RUN_MODULES, PROJECT, OBJECT, -1)

    def test_parts_do_not_run_together(self):
        # A separator inside a part must not make two different jobs collide
        a = derive_job_id("a:b", WorkerActivity.RUN_MODULES, PROJECT, OBJECT)
        b = derive_job_id("a", WorkerActivity.RUN_MODULES, PROJECT, OBJECT)
        assert a != b
        assert module_result_object_id(UUID(int=1), 'x","y') != module_result_object_id(UUID(int=1), "x")


class TestStagedIds:
    def test_deterministic_and_distinct(self):
        job_id = UUID(int=7)
        ids = {
            progress_object_id(job_id),
            module_result_object_id(job_id, "pe_analyzer"),
            module_result_object_id(job_id, "lnk_parser"),
            module_output_object_id(job_id, "pe_analyzer", 0),
            module_output_object_id(job_id, "pe_analyzer", 1),
            module_output_object_id(job_id, "lnk_parser", 0),
            plaintext_object_id(job_id),
            archive_member_object_id(job_id, 0),
            module_output_object_id(UUID(int=8), "pe_analyzer", 0),
        }
        assert len(ids) == 9
        assert module_output_object_id(job_id, "pe_analyzer", 1) == staged_object_id(
            job_id, StagedKind.MODULE_OUTPUT, "pe_analyzer", 1
        )

    def test_negative_slot_is_refused(self):
        with pytest.raises(ValueError, match="slot"):
            archive_member_object_id(UUID(int=7), -1)

    def test_yara_rules_object_per_version(self):
        assert yara_rules_object_id(PROJECT, 3) == yara_rules_object_id(PROJECT, 3)
        assert yara_rules_object_id(PROJECT, 3) != yara_rules_object_id(PROJECT, 4)
        assert yara_rules_object_id(PROJECT, 3) != yara_rules_object_id(uuid4(), 3)


class TestSubmissionId:
    def test_stable_for_the_same_member(self):
        import_id = uuid4()
        assert archive_submission_id(import_id, "zip:4:1024") == archive_submission_id(import_id, "zip:4:1024")

    def test_members_sharing_a_name_differ(self):
        # Two members called a.txt: told apart by their identity in the archive, not their name
        import_id = uuid4()
        assert archive_submission_id(import_id, "zip:4:1024") != archive_submission_id(import_id, "zip:5:2048")

    def test_other_import_differs(self):
        assert archive_submission_id(uuid4(), "zip:4:1024") != archive_submission_id(uuid4(), "zip:4:1024")

    def test_empty_key_is_refused(self):
        with pytest.raises(ValueError, match="member_key"):
            archive_submission_id(uuid4(), "")


def test_every_activity_has_an_app():
    assert set(ACTIVITY_APP_IDS) == set(WorkerActivity)
    assert ACTIVITY_APP_IDS[WorkerActivity.RUN_MODULES] == ENRICHMENT_WORKER_APP_ID
    assert ACTIVITY_APP_IDS[WorkerActivity.EXTRACT_ARCHIVE_BATCH] == ARCHIVE_WORKER_APP_ID


class TestJobEnvelope:
    def test_create_derives_the_id(self):
        job = make_job(sequence=2)
        assert job.job_id == derive_job_id("enrichment.wf-1", WorkerActivity.RUN_MODULES, PROJECT, OBJECT, 2)

    def test_round_trips_through_a_dapr_payload(self):
        job = make_job()
        assert JobEnvelope.model_validate(job.model_dump()) == job

    def test_tampered_id_is_refused(self):
        payload = make_job().model_dump() | {"job_id": str(uuid4())}
        with pytest.raises(ValidationError, match="job_id"):
            JobEnvelope.model_validate(payload)

    def test_naive_deadline_is_refused(self):
        with pytest.raises(ValidationError):
            make_job(deadline=datetime(2026, 12, 16, 12, 0))  # noqa: DTZ001  # naive on purpose

    def test_deadline_is_kept_in_utc(self):
        job = make_job(deadline=DEADLINE.astimezone(UTC) + timedelta(hours=1))
        assert job.deadline.tzinfo == UTC

    @pytest.mark.parametrize("workflow_id", ["", "x" * 257, "a\x00b"])
    def test_bad_workflow_ids_are_refused(self, workflow_id):
        with pytest.raises(ValidationError):
            make_job(workflow_id=workflow_id)

    def test_unknown_fields_are_refused(self):
        with pytest.raises(ValidationError, match="extra"):
            JobEnvelope.model_validate(make_job().model_dump() | {"attempt": 2})

    def test_binding_checks_job_project_and_object(self):
        job = make_job()
        assert check_job_binding(job, job_id=job.job_id, project_id=PROJECT, object_id=OBJECT) == []
        violations = check_job_binding(job, job_id=uuid4(), project_id=uuid4(), object_id=None)
        assert [v.where for v in violations] == ["<root>.job_id", "<root>.project_id", "<root>.object_id"]
        assert {v.code for v in violations} == {ViolationCode.WRONG_JOB}


class _Sample(StrictModel):
    name: str
    count: int
    scores: dict[str, int] = Field(default_factory=dict)


class TestLogSafeErrors:
    def test_validation_errors_do_not_echo_the_input(self):
        with pytest.raises(ContractViolation) as caught:
            parse_output(_Sample, {"name": "x", "count": "password=letmein42", "stolen": "secret-token"}, "out")
        message = str(caught.value)
        assert "letmein42" not in message and "secret-token" not in message
        assert "out.count" in message and "out.stolen" in message
        assert caught.value.codes == {ViolationCode.MALFORMED}

    def test_dict_keys_from_the_data_are_masked(self):
        with pytest.raises(ContractViolation) as caught:
            parse_output(_Sample, {"name": "x", "count": 1, "scores": {"C:/Users/alice/secret.txt": "x"}})
        assert "alice" not in str(caught.value)
        assert "scores.<key>" in str(caught.value)

    def test_staged_json_over_the_limit_is_refused_unparsed(self):
        with pytest.raises(ContractViolation) as caught:
            parse_staged_json(_Sample, b"{" + b" " * 100 + b"}", max_bytes=10, where="result")
        assert caught.value.codes == {ViolationCode.LIMIT_EXCEEDED}

    def test_malformed_json_is_a_violation(self):
        with pytest.raises(ContractViolation) as caught:
            parse_staged_json(_Sample, b'{"name": "secret-name", "count": ', max_bytes=1000)
        assert "secret-name" not in str(caught.value)
        assert caught.value.codes == {ViolationCode.MALFORMED}

    def test_staged_json_parses(self):
        assert parse_staged_json(_Sample, b'{"name": "a", "count": 2}', max_bytes=1000) == _Sample(name="a", count=2)

    def test_many_violations_are_summarised(self):
        error = ContractViolation([Violation(ViolationCode.INCONSISTENT, f"e[{i}]") for i in range(30)])
        assert f"and {30 - MAX_REPORTED_VIOLATIONS} more" in str(error)
        assert len(error.violations) == 30

    def test_a_violation_is_needed(self):
        with pytest.raises(ValueError, match="at least one"):
            ContractViolation([])
