from enum import StrEnum
from typing import Literal

from common.models import TRIAGE_TEXT_MAX_LENGTH
from pydantic import BaseModel, Field

# TRIAGE_TEXT_MAX_LENGTH: findings_triage_history.explanation / true_positive_context are VARCHAR(5000). LLM output is
# not rejected for exceeding it (that would lose the triage); insert_triage_result truncates and logs instead.


class TriageCategory(StrEnum):
    """Triage decision categories"""

    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    NEEDS_REVIEW = "needs_review"
    NOT_TRIAGED = "not_triaged"
    ERROR = "error"


class TriageDecision(BaseModel):
    """Schema for LLM triage decision response"""

    decision: str = Field(..., description="Triage decision: true_positive, false_positive, or needs_review")
    explanation: str = Field(..., description="One sentence explaining the reasoning for this decision")


class TitusLocation(BaseModel):
    """Schema for location information in Titus findings"""

    line: int = Field(..., description="Line number where the match was found")
    column: int = Field(..., description="Column number where the match was found")


class TitusMatch(BaseModel):
    """Schema for a Titus match"""

    snippet: str = Field(..., description="Portion of text around where the match was found")
    location: TitusLocation = Field(..., description="Location of the match in the file")
    file_path: str | None = Field(None, description="Path to the file containing the match")
    rule_name: str = Field(..., description="Name of the detection rule that triggered")
    rule_type: str = Field(..., description="Type/category of the detection rule")
    git_commit: str | None = Field(None, description="Git commit hash where this was found")
    matched_content: str = Field(..., description="The actual content that matched the rule")


class TitusData(BaseModel):
    """Schema for Titus finding data"""

    match: TitusMatch = Field(..., description="Match information from Titus")


class ValidateRequest(BaseModel):
    """Request for validation agent"""

    file_path: str = Field(..., description="Path of the file being analyzed")
    summary: str = Field(..., description="Security finding summary to validate")


class ValidateResponse(BaseModel):
    """Response from validation agent with strict decision values."""

    decision: Literal["true_positive", "false_positive", "needs_review"] = Field(
        ..., description="Triage decision - MUST be exactly one of: true_positive, false_positive, needs_review"
    )
    explanation: str = Field(
        ...,
        description=f"Accurate but concise 1 sentence explanation for the decision (under {TRIAGE_TEXT_MAX_LENGTH} characters)",
    )
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Confidence score 0-1.0")
    true_positive_context: str | None = Field(
        None,
        description=(
            "Context/risk for true_positive decisions. Only required for true_positive findings "
            f"(under {TRIAGE_TEXT_MAX_LENGTH} characters)."
        ),
    )


class CredentialWithContext(BaseModel):
    """A credential with its surrounding textual context."""

    credential: str = Field(..., description="The extracted credential/password")
    context: str = Field(..., description="Surrounding textual context for the credential")


class CredentialAnalysisResponse(BaseModel):
    """Response from credential analysis agent."""

    credentials: list[CredentialWithContext] = Field(
        default_factory=list, description="List of extracted credentials with their surrounding context"
    )


class SummaryResponse(BaseModel):
    """Response from text summarization agent."""

    summary: str = Field(..., description="Generated summary of the text content")


class TranslationResponse(BaseModel):
    """Response from text translation agent."""

    translated_text: str = Field(..., description="Translated text content in the target language")


class ReportSynthesisResponse(BaseModel):
    """Response from reporting agent for risk assessment synthesis."""

    risk_level: Literal["high", "medium", "low"] = Field(
        ..., description="Overall risk level assessment - MUST be exactly one of: high, medium, low"
    )
    executive_summary: str = Field(..., description="Executive summary of the risk assessment (2-3 paragraphs)")
    critical_findings: list[str] = Field(
        default_factory=list, description="List of the most critical findings requiring immediate attention"
    )
    credential_exposure: str = Field(..., description="Analysis of credential exposure risk")
    sensitive_data_exposure: str = Field(..., description="Analysis of sensitive data exposure")
    attack_surface: str = Field(..., description="Analysis of attack surface based on file types and applications")
    full_report_markdown: str = Field(..., description="Full markdown-formatted report combining all sections")
