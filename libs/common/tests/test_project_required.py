"""Every stored row belongs to a project: the schema and the upload models both refuse a missing or malformed project
id."""

import re
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from common.models import File
from common.models2.api import FileMetadata
from common.projects import EXAMPLE_PROJECT_ID
from pydantic import ValidationError

REPO = Path(__file__).resolve().parents[3]
SCHEMAS = [REPO / "infra/postgres/01-schema.sql", REPO / "k8s/helm/nemesis/files/01-schema.sql"]


# Access grants name their project, or none for a global access grant (every project) or a system grant (no project):
# they hold no project data
NO_PROJECT = "-- NULL: a global access grant or a system grant"


def project_columns(schema: str) -> list[str]:
    return [
        line.strip()
        for line in schema.splitlines()
        if re.match(r"\s+project_id UUID ", line) and not line.endswith(NO_PROJECT)
    ]


def test_only_grants_and_their_history_may_name_no_project():
    schema = SCHEMAS[0].read_text()
    no_project = [line for line in schema.splitlines() if line.endswith(NO_PROJECT)]
    assert len(no_project) == 2
    assert all(line.strip().startswith("project_id UUID REFERENCES projects(id)") for line in no_project)


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.parent.name)
def test_every_project_column_is_a_required_project_id(path):
    columns = project_columns(path.read_text())
    assert len(columns) >= 14  # the agents' runs and batches included: every run works in a project
    for column in columns:
        assert column.startswith("project_id UUID NOT NULL "), column
        assert "REFERENCES projects(id)" in column, column


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.parent.name)
def test_no_null_tolerant_project_uniqueness(path):
    # project_id is NOT NULL everywhere; NULLS NOT DISTINCT is only on the Chromium keys, whose other key columns
    # (username, url, ...) can be NULL and must still collide on re-ingest (audit #120): the four data-row keys and the
    # state keys (keyed by their Local State's path when the user is unknown)
    lines = [
        line
        for line in path.read_text().splitlines()
        if "NULLS NOT DISTINCT" in line and not line.lstrip().startswith("--")
    ]
    assert len(lines) == 5
    assert all("WHERE source <> 'unknown://unknown'" in line for line in lines)


def test_schema_copies_match():
    assert SCHEMAS[0].read_text() == SCHEMAS[1].read_text()


def file_fields(**overrides):
    now = datetime.now(UTC)
    return {
        "object_id": "00000000-0000-0000-0000-000000000001",
        "agent_id": "a",
        "source": "host://ws01",
        "project_id": str(EXAMPLE_PROJECT_ID),
        "timestamp": now,
        "path": "/x",
    } | overrides


@pytest.mark.parametrize("model", [FileMetadata, File])
def test_valid_project_id_accepted(model):
    project_id = uuid4()
    assert model(**file_fields(project_id=str(project_id))).project_id == project_id


@pytest.mark.parametrize("model", [FileMetadata, File])
@pytest.mark.parametrize("value", [None, "", "   ", "engagement-1", "x" * 256])
def test_missing_blank_or_malformed_project_id_rejected(model, value):
    with pytest.raises(ValidationError):
        model(**file_fields(project_id=value))


@pytest.mark.parametrize("model", [FileMetadata, File])
def test_project_id_field_required(model):
    fields = file_fields()
    del fields["project_id"]
    with pytest.raises(ValidationError):
        model(**fields)
