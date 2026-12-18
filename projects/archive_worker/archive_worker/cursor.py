"""The resume position an extraction batch returns and the next one starts from.

Opaque to the coordinator, compact JSON to the worker: the format (decided once, by the first batch), the
format's position (formats/*.py: what "resume here" means and costs for each), and the import's running totals
(members and bytes extracted so far), which ExtractionLimits' import totals are checked against.

A cursor comes back through the coordinator, so it is parsed strictly; a malformed one fails the batch.
"""

import json
from typing import Any

from common.worker_contracts.archive import ArchiveFormat
from common.worker_contracts.limits import MAX_CURSOR_CHARS
from pydantic import BaseModel, ConfigDict, Field, ValidationError


class CursorError(ValueError):
    """A cursor this worker did not write (or a format position its format does not accept)."""


class CursorState(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    v: int = Field(1, ge=1, le=1)
    f: ArchiveFormat
    p: Any  # the format's position, checked by the format
    m: int = Field(0, ge=0)  # members extracted so far in the import
    b: int = Field(0, ge=0)  # bytes extracted so far

    def encode(self) -> str:
        text = json.dumps(self.model_dump(mode="json"), separators=(",", ":"))
        if len(text) > MAX_CURSOR_CHARS:
            raise CursorError("cursor too long")
        return text


def decode_cursor(text: str) -> CursorState:
    if len(text) > MAX_CURSOR_CHARS:
        raise CursorError("cursor too long")
    try:
        return CursorState.model_validate_json(text)
    except ValidationError:
        raise CursorError("not a cursor of this worker") from None
