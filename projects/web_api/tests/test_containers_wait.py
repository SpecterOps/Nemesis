"""POST /containers waits on the import's row: how often it reads it."""

import uuid

import pytest
import web_api.containers as containers


def _row(status: str) -> containers.ImportRow:
    return containers.ImportRow(status, None, None, 0, 0, 0)


@pytest.mark.asyncio
async def test_the_row_is_read_at_least_once_a_second_until_the_extraction_ends(monkeypatch):
    rows = iter([_row("submitted"), *[_row("extracting")] * 6, _row("extracted")])
    sleeps: list[float] = []

    async def sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(containers, "read_import", lambda _id: next(rows))
    monkeypatch.setattr(containers.asyncio, "sleep", sleep)
    row = await containers.wait_for_extraction(uuid.uuid4())
    assert row is not None and row.status == "extracted"
    assert len(sleeps) == 7
    assert sleeps[0] < 0.5
    # A small archive is done within a second: the answer should not wait seconds for the next read
    assert max(sleeps) <= 1.0


@pytest.mark.asyncio
async def test_a_deleted_row_ends_the_wait(monkeypatch):
    monkeypatch.setattr(containers, "read_import", lambda _id: None)
    assert await containers.wait_for_extraction(uuid.uuid4()) is None
