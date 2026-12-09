"""TRIAGE_TEXT_MAX_LENGTH, the most triage text a writer may store, is the size of the columns it goes into (both
copies of the schema), so a writer that checks it never meets the database's own refusal."""

import re
from pathlib import Path

import pytest
from common.models import TRIAGE_TEXT_MAX_LENGTH

REPO = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("schema", ["infra/postgres/01-schema.sql", "k8s/helm/nemesis/files/01-schema.sql"])
@pytest.mark.parametrize("column", ["explanation", "true_positive_context"])
def test_the_limit_is_the_triage_columns_size(schema, column):
    text = (REPO / schema).read_text()
    table = re.search(r"CREATE TABLE IF NOT EXISTS findings_triage_history \((.*?)\n\);", text, re.S)
    assert table, schema
    size = re.search(rf"^\s+{column} VARCHAR\((\d+)\)", table.group(1), re.M)
    assert size, column
    assert int(size.group(1)) == TRIAGE_TEXT_MAX_LENGTH
