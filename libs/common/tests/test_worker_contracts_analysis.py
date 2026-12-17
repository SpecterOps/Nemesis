"""worker_contracts: basic analysis and plaintext preparation."""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
from common.worker_contracts.analysis import (
    BasicAnalysisInput,
    BasicAnalysisOutput,
    PlaintextInput,
    PlaintextOutput,
    parse_staged_plaintext,
    split_plaintext,
    validate_basic_analysis,
)
from common.worker_contracts.base import ContractViolation, ViolationCode, parse_output
from common.worker_contracts.identity import WorkerActivity
from common.worker_contracts.jobs import JobEnvelope
from pydantic import ValidationError

PROJECT = UUID("11111111-1111-1111-1111-111111111111")
OBJECT = UUID("22222222-2222-2222-2222-222222222222")


def make_job(activity: WorkerActivity, object_id: UUID | None = OBJECT) -> JobEnvelope:
    return JobEnvelope.create(
        workflow_id="wf",
        activity=activity,
        project_id=PROJECT,
        object_id=object_id,
        deadline=datetime(2026, 12, 16, tzinfo=UTC),
    )


BASIC = BasicAnalysisInput(job=make_job(WorkerActivity.BASIC_ANALYSIS))
PLAINTEXT = PlaintextInput(job=make_job(WorkerActivity.PREPARE_PLAINTEXT))


def basic_output(**overrides: Any) -> dict[str, Any]:
    output = {
        "job_id": str(BASIC.job.job_id),
        "project_id": str(PROJECT),
        "object_id": str(OBJECT),
        "size": 12,
        "hashes": {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64},
        "magic_type": "ASCII text",
        "mime_type": "text/plain",
        "is_plaintext": True,
    }
    return output | overrides


class TestBasicAnalysis:
    def test_input_is_for_a_basic_analysis_of_an_object(self):
        with pytest.raises(ValidationError, match="not a worker_basic_analysis job"):
            BasicAnalysisInput(job=make_job(WorkerActivity.RUN_MODULES))
        with pytest.raises(ValidationError, match="no object"):
            BasicAnalysisInput(job=make_job(WorkerActivity.BASIC_ANALYSIS, object_id=None))

    def test_valid_output_is_accepted(self):
        output = parse_output(BasicAnalysisOutput, basic_output())
        validate_basic_analysis(BASIC, output, stored_size=12)
        validate_basic_analysis(BASIC, output, stored_size=None)

    @pytest.mark.parametrize(
        "overrides",
        [
            {"hashes": {"md5": "A" * 32, "sha1": "b" * 40, "sha256": "c" * 64}},
            {"hashes": {"md5": "a" * 31, "sha1": "b" * 40, "sha256": "c" * 64}},
            {"mime_type": "text/plain; charset=us-ascii"},
            {"mime_type": "nonsense"},
            {"magic_type": "ASCII\x00text"},
            {"magic_type": "x" * 5000},
            {"size": -1},
            {"is_container": True},
        ],
    )
    def test_malformed_output_is_refused(self, overrides):
        with pytest.raises(ContractViolation) as caught:
            parse_output(BasicAnalysisOutput, basic_output(**overrides))
        assert caught.value.codes == {ViolationCode.MALFORMED}

    def test_output_for_another_object_is_refused(self):
        output = parse_output(BasicAnalysisOutput, basic_output(object_id=str(uuid4())))
        with pytest.raises(ContractViolation) as caught:
            validate_basic_analysis(BASIC, output, stored_size=12)
        assert caught.value.codes == {ViolationCode.WRONG_JOB}

    def test_size_must_match_the_stored_object(self):
        output = parse_output(BasicAnalysisOutput, basic_output())
        with pytest.raises(ContractViolation) as caught:
            validate_basic_analysis(BASIC, output, stored_size=13)
        assert caught.value.codes == {ViolationCode.INCONSISTENT}


def plaintext_output(text_bytes: int, **overrides: Any) -> PlaintextOutput:
    fields: dict[str, Any] = {
        "job_id": PLAINTEXT.job.job_id,
        "project_id": PROJECT,
        "object_id": OBJECT,
        "text_bytes": text_bytes,
    }
    return PlaintextOutput(**(fields | overrides))


class TestPlaintext:
    def test_staged_text_becomes_chunks(self):
        data = "héllo wörld".encode()
        assert parse_staged_plaintext(PLAINTEXT, plaintext_output(len(data)), data) == ["héllo wörld"]

    def test_empty_text_has_no_chunks(self):
        assert parse_staged_plaintext(PLAINTEXT, plaintext_output(0), b"") == []

    def test_size_must_match(self):
        with pytest.raises(ContractViolation) as caught:
            parse_staged_plaintext(PLAINTEXT, plaintext_output(3), b"abcd")
        assert caught.value.codes == {ViolationCode.INCONSISTENT}

    @pytest.mark.parametrize(
        "data",
        [
            b"\xff\xfe broken",
            b"\xed\xa0\x80",  # an encoded lone surrogate: PostgreSQL refuses it
            b"a\x00b",
        ],
    )
    def test_text_postgres_cannot_store_is_refused(self, data):
        with pytest.raises(ContractViolation) as caught:
            parse_staged_plaintext(PLAINTEXT, plaintext_output(len(data)), data)
        assert caught.value.codes == {ViolationCode.MALFORMED}
        assert "broken" not in str(caught.value)

    def test_output_for_another_job_is_refused(self):
        with pytest.raises(ContractViolation) as caught:
            parse_staged_plaintext(PLAINTEXT, plaintext_output(1, job_id=uuid4()), b"a")
        assert caught.value.codes == {ViolationCode.WRONG_JOB}

    def test_input_is_for_plaintext_preparation(self):
        with pytest.raises(ValidationError):
            PlaintextInput(job=make_job(WorkerActivity.BASIC_ANALYSIS))


class TestSplitPlaintext:
    def test_chunks_fit_and_lose_nothing(self):
        text = "aé€😀" * 1000
        chunks = split_plaintext(text, max_chunk_bytes=37)
        assert "".join(chunks) == text
        assert all(0 < len(chunk.encode()) <= 37 for chunk in chunks)

    def test_a_short_text_is_one_chunk(self):
        assert split_plaintext("abc") == ["abc"]

    def test_empty_text(self):
        assert split_plaintext("") == []

    def test_chunk_must_hold_a_character(self):
        with pytest.raises(ValueError, match="at least one character"):
            split_plaintext("😀", max_chunk_bytes=3)
