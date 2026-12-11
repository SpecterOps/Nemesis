"""Untriaged findings are read from the database each round (agents.main.triage_pending_findings): each one looked at
is left alone for TRIAGE_RECHECK_SECONDS, whatever came of it, so one that stays untriaged isn't run every round."""

import asyncio
from unittest.mock import AsyncMock
from uuid import UUID

import agents.main as service
import pytest

OBJECT_ID = UUID("1d6a3f4e-0000-4000-8000-000000000001")
DETAILS = {
    "finding_name": "aws_key",
    "category": "credential",
    "severity": 8,
    "object_id": OBJECT_ID,
    "origin_type": "enrichment_module",
    "origin_name": "noseyparker",
    "data": None,
    "raw_data": {},
    "file_path": "/share/keys.txt",
}


@pytest.fixture
def round_(monkeypatch):
    pending = AsyncMock(return_value=[1, 2, 3])
    details = AsyncMock(side_effect=lambda _conninfo, finding_id: None if finding_id == 2 else DETAILS)
    run = AsyncMock(side_effect=[True, OSError("dapr down")])
    monkeypatch.setattr(service, "pending_finding_ids", pending)
    monkeypatch.setattr(service, "finding_details", details)
    monkeypatch.setattr(service, "run_triage_workflow", run)
    return pending, run


@pytest.mark.asyncio
async def test_every_finding_looked_at_waits_before_the_next_look(round_):
    pending, run = round_
    recent: dict[int, float] = {}
    await service.triage_pending_findings("dsn", recent)
    assert run.await_count == 2  # finding 2 is gone
    request = run.await_args_list[0].args[0]
    assert (request.finding_id, request.file_path, request.data) == (1, "/share/keys.txt", [])
    assert set(recent) == {1, 2, 3}

    pending.return_value = []
    await service.triage_pending_findings("dsn", recent)
    assert sorted(pending.await_args.args[1]) == [1, 2, 3]  # not listed again


@pytest.mark.asyncio
async def test_the_wait_ends(round_):
    pending, _ = round_
    pending.return_value = []
    recent = {7: asyncio.get_running_loop().time() - 1}
    await service.triage_pending_findings("dsn", recent)
    assert recent == {} and pending.await_args.args[1] == []
