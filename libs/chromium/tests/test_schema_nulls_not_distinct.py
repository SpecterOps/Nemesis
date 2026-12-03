"""Chromium data-row unique keys treat NULLs as equal; state keys stay keyed by user (audit #120)."""

import re
from pathlib import Path

import pytest

SCHEMAS = [
    Path(__file__).resolve().parents[3] / "infra/postgres/01-schema.sql",
    Path(__file__).resolve().parents[3] / "k8s/helm/nemesis/files/01-schema.sql",
]


def index_definition(schema: str, name: str) -> str:
    match = re.search(rf"CREATE UNIQUE INDEX IF NOT EXISTS {name} .*?;", schema, re.DOTALL)
    assert match, name
    return match.group(0)


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.parent.name)
@pytest.mark.parametrize(
    "index",
    [
        "chromium_history_source_key",
        "chromium_downloads_source_key",
        "chromium_logins_source_key",
        "chromium_cookies_source_key",
    ],
)
def test_data_row_keys_are_nulls_not_distinct(path, index):
    assert "NULLS NOT DISTINCT" in index_definition(path.read_text(), index)


@pytest.mark.parametrize("path", SCHEMAS, ids=lambda p: p.parent.name)
def test_state_keys_are_not_merged_across_unknown_users(path):
    assert "NULLS NOT DISTINCT" not in index_definition(path.read_text(), "chromium_state_keys_source_key")


def test_schema_copies_are_identical():
    assert SCHEMAS[0].read_text() == SCHEMAS[1].read_text()
