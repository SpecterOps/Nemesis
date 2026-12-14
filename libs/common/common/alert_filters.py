"""Which of a project's findings are alerted on (the project's Tools tab): web-api validates and stores them
(auth.project_alert_settings), the alerting service applies them to each of the project's alerts."""

import re
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

TriageValue = Literal["true_positive", "needs_review", "false_positive"]
Category = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=128)]
Pattern = Annotated[str, StringConstraints(min_length=1, max_length=1000)]


class AlertFilters(BaseModel):
    """A project's alert filters; a project that never saved any has these defaults."""

    model_config = ConfigDict(extra="forbid")

    minimum_severity: int = Field(4, ge=0, le=10, description="Alert only on findings at least this severe (0-10)")
    category_included: list[Category] = Field(
        default_factory=list, max_length=100, description="Alert only on these categories; empty: every category"
    )
    category_excluded: list[Category] = Field(
        default_factory=list, max_length=100, description="Never alert on these categories"
    )
    file_path_included_regex: list[Pattern] = Field(
        default_factory=list,
        max_length=50,
        description="Alert only on files whose path one of these regular expressions matches; empty: every path",
    )
    file_path_excluded_regex: list[Pattern] = Field(
        default_factory=list,
        max_length=50,
        description="Never alert on files whose path one of these regular expressions matches",
    )
    llm_triage_values_to_alert: list[TriageValue] = Field(
        default_factory=lambda: list[TriageValue](["true_positive"]),
        description="With LLM triage: alert only on findings it decided are one of these",
    )

    @field_validator("category_included", "category_excluded", "llm_triage_values_to_alert")
    @classmethod
    def _unique(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(values))

    @field_validator("file_path_included_regex", "file_path_excluded_regex")
    @classmethod
    def _compiles(cls, patterns: list[str]) -> list[str]:
        for pattern in patterns:
            try:
                re.compile(pattern)
            except re.error as e:
                raise ValueError(f"Invalid regular expression {pattern!r}: {e}") from None
        return list(dict.fromkeys(patterns))
