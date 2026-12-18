"""The base model, bounded field types and the error the coordinator raises for output it refuses.

Worker output is parsed from a process that may be running attacker-controlled code, so parsing must not let that
output into logs: pydantic's ValidationError quotes the offending input, and dict keys in an error location come from
the data. ``parse_output`` and ``parse_staged_json`` turn validation failures into a ContractViolation whose text holds
only field names, list positions and pydantic's error type. Every check in this package builds its messages from the
job (trusted) and from numbers, never from text the worker supplied.
"""

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated

from pydantic import AfterValidator, ConfigDict, Field, ValidationError

from ..models2.base import NemesisModel
from .limits import MAX_ERROR_CHARS, MAX_REPORTED_VIOLATIONS, MODULE_NAME_PATTERN


class StrictModel(NemesisModel):
    """Unknown fields are refused and instances are immutable: these models parse untrusted output."""

    model_config = ConfigDict(extra="forbid", frozen=True)


def no_nul(value: str) -> str:
    """Refuses NUL: PostgreSQL text can't hold it, and nothing legitimate here needs one."""
    if "\x00" in value:
        raise ValueError("must not contain NUL characters")
    return value


ModuleName = Annotated[str, Field(pattern=MODULE_NAME_PATTERN)]
ShortError = Annotated[str, Field(max_length=MAX_ERROR_CHARS), AfterValidator(no_nul)]
NonNegativeInt = Annotated[int, Field(ge=0)]


class ViolationCode(StrEnum):
    """Why the coordinator refused worker output."""

    MALFORMED = "malformed"  # not the contract's shape
    WRONG_JOB = "wrong_job"  # answers another job, project or object
    UNEXPECTED_ENTRY = "unexpected_entry"  # a module or member the job did not ask for
    DUPLICATE_ENTRY = "duplicate_entry"
    MISSING_ENTRY = "missing_entry"  # a requested module without an outcome
    UNDECLARED_OBJECT = "undeclared_object"  # refers to an object the job may not write or the manifest didn't declare
    FOREIGN_FINDING = "foreign_finding"  # a finding about another file, or made in another module's name
    EFFECT_NOT_ALLOWED = "effect_not_allowed"  # an effect the module does not produce
    LIMIT_EXCEEDED = "limit_exceeded"
    INCONSISTENT = "inconsistent"  # counts, sizes or IDs that disagree with each other


@dataclass(frozen=True)
class Violation:
    """One refusal. ``where`` is a location built from field names and positions, ``detail`` from trusted values only:
    both are safe to log."""

    code: ViolationCode
    where: str
    detail: str = ""

    def __str__(self) -> str:
        return f"{self.where}: {self.code}" + (f" ({self.detail})" if self.detail else "")


class ContractViolation(ValueError):
    """Worker output the coordinator must not commit. Its message is safe to log."""

    def __init__(self, violations: list[Violation]) -> None:
        if not violations:
            raise ValueError("a ContractViolation needs at least one violation")
        self.violations = tuple(violations)
        shown = "; ".join(str(v) for v in self.violations[:MAX_REPORTED_VIOLATIONS])
        hidden = len(self.violations) - MAX_REPORTED_VIOLATIONS
        super().__init__(shown + (f"; and {hidden} more" if hidden > 0 else ""))

    @property
    def codes(self) -> set[ViolationCode]:
        return {v.code for v in self.violations}


def raise_if_any(violations: list[Violation]) -> None:
    if violations:
        raise ContractViolation(violations)


# A location part that looks like a field name is kept; anything else (a dict key from the data) is not
_FIELD_NAME = re.compile(r"^[a-z_][a-z0-9_]{0,40}$")


def _safe_location(loc: tuple[int | str, ...]) -> str:
    parts = []
    for part in loc:
        if isinstance(part, int):
            parts.append(f"[{part}]")
        elif _FIELD_NAME.match(part):
            parts.append(f".{part}")
        else:
            parts.append(".<key>")
    return "".join(parts).lstrip(".") or "<root>"


def violations_from(error: ValidationError, prefix: str = "") -> list[Violation]:
    """ERROR's failures as violations: location and error type only, never the input or pydantic's message."""
    return [
        Violation(ViolationCode.MALFORMED, (prefix + "." if prefix else "") + _safe_location(e["loc"]), e["type"])
        for e in error.errors(include_url=False, include_input=False, include_context=False)
    ]


def parse_output[M: StrictModel](model: type[M], value: object, where: str = "") -> M:
    """VALUE (an activity's output as Dapr delivered it) as MODEL, or a ContractViolation."""
    try:
        return model.model_validate(value)
    except ValidationError as e:
        raise ContractViolation(violations_from(e, where)) from None


def parse_staged_json[M: StrictModel](model: type[M], data: bytes, *, max_bytes: int, where: str = "") -> M:
    """A staged JSON object's bytes as MODEL, refusing it unparsed when it is larger than MAX_BYTES."""
    if len(data) > max_bytes:
        raise ContractViolation([Violation(ViolationCode.LIMIT_EXCEEDED, where or "<root>", f"over {max_bytes} bytes")])
    try:
        return model.model_validate_json(data)
    except ValidationError as e:
        raise ContractViolation(violations_from(e, where)) from None
