"""enrichment-worker: basic analysis and plaintext preparation.

Basic analysis returns its few bounded fields inline. Plaintext preparation stages the file's decoded text as one
UTF-8 object (plaintext_object_id) and returns its size; the coordinator checks the text, splits it into
plaintext_content rows with ``split_plaintext`` and submits the Titus scan itself (it reads the project's secret
validation switch, which a worker can't).
"""

from typing import Annotated, Self
from uuid import UUID

from pydantic import AfterValidator, Field, model_validator

from .base import ContractViolation, NonNegativeInt, StrictModel, Violation, ViolationCode, no_nul, raise_if_any
from .identity import WorkerActivity
from .jobs import JobEnvelope, check_job_binding
from .limits import MAX_MAGIC_TYPE_CHARS, MAX_MIME_TYPE_CHARS, MAX_STAGED_PLAINTEXT_BYTES, PLAINTEXT_CHUNK_MAX_BYTES


def _require_file_job(job: JobEnvelope, activity: WorkerActivity) -> None:
    if job.activity != activity:
        raise ValueError(f"the job is not a {activity.value} job")
    if job.object_id is None:
        raise ValueError("the job has no object to read")


# --- basic analysis ---


class BasicAnalysisInput(StrictModel):
    """Hash the job's object and identify its type (libmagic). The coordinator derives the file name, extension and
    is_container from the path and MIME type it already has."""

    job: JobEnvelope

    @model_validator(mode="after")
    def _file_job(self) -> Self:
        _require_file_job(self.job, WorkerActivity.BASIC_ANALYSIS)
        return self


class Hashes(StrictModel):
    md5: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    sha1: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class BasicAnalysisOutput(StrictModel):
    job_id: UUID
    project_id: UUID
    object_id: UUID
    size: NonNegativeInt
    hashes: Hashes
    magic_type: Annotated[str, Field(max_length=MAX_MAGIC_TYPE_CHARS), AfterValidator(no_nul)]
    # type/subtype, as libmagic's MIME mode prints it (no parameters)
    mime_type: Annotated[
        str,
        Field(
            max_length=MAX_MIME_TYPE_CHARS,
            pattern=r"^[A-Za-z0-9][A-Za-z0-9_.+!#$&^-]*/[A-Za-z0-9][A-Za-z0-9_.+!#$&^-]*$",
        ),
    ]
    is_plaintext: bool


def validate_basic_analysis(job: BasicAnalysisInput, output: BasicAnalysisOutput, *, stored_size: int | None) -> None:
    """Raises ContractViolation unless OUTPUT answers JOB. STORED_SIZE: the object's size as the store reports it,
    when the coordinator has it."""
    violations = check_job_binding(
        job.job, job_id=output.job_id, project_id=output.project_id, object_id=output.object_id
    )
    if stored_size is not None and output.size != stored_size:
        violations.append(Violation(ViolationCode.INCONSISTENT, "size", "differs from the stored object's size"))
    raise_if_any(violations)


# --- plaintext preparation ---


class PlaintextInput(StrictModel):
    """Decode the job's object as text (BOM-aware), drop NUL characters and stage it as UTF-8. The coordinator only
    asks for files basic analysis found to be plaintext."""

    job: JobEnvelope

    @model_validator(mode="after")
    def _file_job(self) -> Self:
        _require_file_job(self.job, WorkerActivity.PREPARE_PLAINTEXT)
        return self


class PlaintextOutput(StrictModel):
    """``text_bytes``: the size of the staged text; 0 when the file has no text (nothing is staged)."""

    job_id: UUID
    project_id: UUID
    object_id: UUID
    text_bytes: Annotated[int, Field(ge=0, le=MAX_STAGED_PLAINTEXT_BYTES)]


def validate_plaintext_output(job: PlaintextInput, output: PlaintextOutput) -> None:
    raise_if_any(
        check_job_binding(job.job, job_id=output.job_id, project_id=output.project_id, object_id=output.object_id)
    )


def parse_staged_plaintext(job: PlaintextInput, output: PlaintextOutput, data: bytes) -> list[str]:
    """The plaintext_content chunks of the text staged for JOB (DATA: the object's bytes), or ContractViolation."""
    validate_plaintext_output(job, output)
    if len(data) != output.text_bytes:
        raise ContractViolation([Violation(ViolationCode.INCONSISTENT, "text", "size differs from text_bytes")])
    try:
        # Strict: invalid UTF-8 (including encoded surrogates, which PostgreSQL refuses) is the worker's error
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ContractViolation([Violation(ViolationCode.MALFORMED, "text", "not valid UTF-8")]) from None
    if "\x00" in text:
        raise ContractViolation([Violation(ViolationCode.MALFORMED, "text", "contains NUL")])
    return split_plaintext(text)


def split_plaintext(text: str, max_chunk_bytes: int = PLAINTEXT_CHUNK_MAX_BYTES) -> list[str]:
    """TEXT in chunks of at most MAX_CHUNK_BYTES UTF-8 bytes, cut on character boundaries."""
    if max_chunk_bytes < 4:
        raise ValueError("a chunk must hold at least one character (4 bytes)")
    chunks = []
    i = 0
    while i < len(text):
        # A character is at most 4 bytes, so max_chunk_bytes characters always reach the byte limit
        encoded = text[i : i + max_chunk_bytes].encode("utf-8")[:max_chunk_bytes]
        # Cutting the bytes can split the last character; "ignore" drops only that partial character
        chunk = encoded.decode("utf-8", errors="ignore")
        chunks.append(chunk)
        i += len(chunk)
    return chunks
