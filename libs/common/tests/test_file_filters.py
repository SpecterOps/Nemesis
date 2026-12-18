"""FileFilters: regex patterns are checked whatever order the fields arrive in, and the filters are bounded."""

import pytest
from common.models2.api import MAX_FILTER_PATTERN_CHARS, MAX_FILTER_PATTERNS, FileFilters
from pydantic import ValidationError


@pytest.mark.parametrize("field", ["include", "exclude"])
def test_an_invalid_regex_is_refused(field):
    with pytest.raises(ValidationError, match=rf"{field}\[1\] is not a valid regular expression"):
        FileFilters.model_validate({field: [r"\.txt$", "(unclosed"], "pattern_type": "regex"})


def test_an_invalid_regex_is_refused_when_pattern_type_comes_first_too():
    with pytest.raises(ValidationError, match="not a valid regular expression"):
        FileFilters.model_validate({"pattern_type": "regex", "include": ["[a-"]})


def test_valid_regexes_and_globs_are_kept():
    regex = FileFilters(include=[r"(?i)users/.*\.kdbx$"], exclude=[r"\.tmp$"], pattern_type="regex")
    assert regex.include == [r"(?i)users/.*\.kdbx$"]
    # A glob that is not a valid regex is fine as a glob
    glob = FileFilters(include=["[a-"], pattern_type="glob")
    assert glob.include == ["[a-"]


def test_filters_are_bounded():
    with pytest.raises(ValidationError):
        FileFilters(include=["*"] * (MAX_FILTER_PATTERNS + 1))
    with pytest.raises(ValidationError):
        FileFilters(exclude=["a" * (MAX_FILTER_PATTERN_CHARS + 1)])
    with pytest.raises(ValidationError):
        FileFilters(include=[""])
    assert FileFilters(include=["*"] * MAX_FILTER_PATTERNS).include is not None
