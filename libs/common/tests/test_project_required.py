"""Every stored row belongs to a project: the schema and the upload models both refuse a missing or blank one."""

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from common.models import File
from common.models2.api import FileMetadata
from pydantic import ValidationError

REPO = Path(__file__).resolve().parents[3]
SCHEMAS = [REPO / "infra/postgres/01-schema.sql", REPO / "k8s/helm/nemesis/files/01-schema.sql"]


def project_columns(schema: str) -> list[str]:
    return [line.strip() for line in schema.splitlines() if re.match(r"\s+project\s+(VARCHAR|TEXT)", line)]


# The one project column that may be NULL: an agent run over text or report input works in no project (a run about a
# file or finding must have one: a table CHECK in agent_runs)
NULLABLE_PROJECT = "project VARCHAR(255) CHECK (btrim(project) <> ''),  -- the project it works in; NULL only for text"


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.parent.name)
def test_every_project_column_is_required_and_non_blank(path):
    columns = project_columns(path.read_text())
    assert len(columns) >= 12
    nullable = [column for column in columns if column.startswith(NULLABLE_PROJECT)]
    assert len(nullable) == 1
    for column in columns:
        if column not in nullable:
            assert "NOT NULL" in column, column
        assert "CHECK (btrim(project) <> '')" in column, column
    assert "CHECK (project IS NOT NULL OR (object_id IS NULL AND finding_id IS NULL))" in path.read_text()


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.parent.name)
def test_no_null_tolerant_project_uniqueness(path):
    # project is NOT NULL everywhere; NULLS NOT DISTINCT is only on the Chromium data-row keys, whose other key
    # columns (username, url, ...) can be NULL and must still collide on re-ingest (audit #120)
    lines = [
        line
        for line in path.read_text().splitlines()
        if "NULLS NOT DISTINCT" in line and not line.lstrip().startswith("--")
    ]
    assert len(lines) == 4
    assert all("WHERE source <> 'unknown://unknown'" in line for line in lines)


def test_schema_copies_match():
    assert SCHEMAS[0].read_text() == SCHEMAS[1].read_text()


def file_fields(**overrides):
    now = datetime.now(UTC)
    return {
        "object_id": "00000000-0000-0000-0000-000000000001",
        "agent_id": "a",
        "source": "host://ws01",
        "project": "op",
        "timestamp": now,
        "expiration": now + timedelta(days=1),
        "path": "/x",
    } | overrides


@pytest.mark.parametrize("model", [FileMetadata, File])
def test_valid_project_accepted(model):
    assert model(**file_fields(project="engagement-1")).project == "engagement-1"


@pytest.mark.parametrize("model", [FileMetadata, File])
@pytest.mark.parametrize("value", [None, "", "   ", "\t", "x" * 256])
def test_missing_blank_or_oversized_project_rejected(model, value):
    with pytest.raises(ValidationError):
        model(**file_fields(project=value))


@pytest.mark.parametrize("model", [FileMetadata, File])
def test_project_field_required(model):
    fields = file_fields()
    del fields["project"]
    with pytest.raises(ValidationError):
        model(**fields)
