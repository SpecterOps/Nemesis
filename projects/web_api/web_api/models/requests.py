from common.models2.api import ensure_utc_datetime
from pydantic import BaseModel, field_validator

CLEANUP_ALL = "all"


class CleanupRequest(BaseModel):
    """Cleanup parameters: delete files that expired before ``expiration`` (an ISO datetime with a timezone),
    everything (``"all"``), or, when omitted, files that have expired as of now."""

    expiration: str | None = None

    @field_validator("expiration")
    @classmethod
    def validate_expiration(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if value.strip().lower() == CLEANUP_ALL:
            return CLEANUP_ALL
        ensure_utc_datetime(value)  # raises ValueError (422) for a non-ISO or naive datetime
        return value.strip()

    @property
    def is_full_wipe(self) -> bool:
        return self.expiration == CLEANUP_ALL


class ChatbotMessage(BaseModel):
    """A single chat message."""

    role: str  # "user" or "assistant"
    content: str


class ChatbotRequest(BaseModel):
    """Request model for chatbot queries."""

    message: str
    history: list[ChatbotMessage] = []
    use_history: bool = True
    temperature: float = 0.7
