"""progress.Heartbeat: the run's placeholder transform is marked running and kept current (a fake pool)."""

import asyncio
import json
from uuid import UUID

import asyncpg
import pytest
from common.models import DecompilationProgress, DecompileRequest, decompilation_placeholder_id
from decompiler_service.progress import Heartbeat

OID = UUID("00000000-0000-0000-0000-0000000000cc")
REQUEST = DecompileRequest(object_id=OID, project_id=UUID("00000000-0000-0000-0000-0000000000bb"), decompiler="kuna")


class RecordingPool:
    def __init__(self, fail=False):
        self.fail = fail
        self.writes: list[tuple[str, tuple]] = []

    async def execute(self, query, *args):
        if self.fail:
            raise asyncpg.PostgresConnectionError("gone")
        self.writes.append((query, args))

    @property
    def patches(self):
        return [json.loads(args[2]) for _, args in self.writes]


@pytest.mark.asyncio
async def test_marks_the_placeholder_running_on_entry():
    pool = RecordingPool()
    async with Heartbeat(pool, REQUEST, DecompilationProgress(phase="symbols"), interval=60):
        pass
    ((query, args),) = pool.writes
    assert args[:2] == (OID, decompilation_placeholder_id(OID, "kuna"))
    # Merged into the metadata, and only while the run is in progress (a finished run's row is never touched)
    assert "metadata || $3::jsonb" in query and "IN ('queued', 'running')" in query
    assert pool.patches[0]["status"] == "running" and pool.patches[0]["progress"] == {"phase": "symbols"}


@pytest.mark.asyncio
async def test_beats_with_the_latest_progress():
    pool = RecordingPool()
    async with Heartbeat(pool, REQUEST, DecompilationProgress(phase="decompiling"), interval=0.05) as hb:
        hb.update(DecompilationProgress(phase="decompiling", functions_done=5, functions_total=9))
        await asyncio.sleep(0.2)
    assert len(pool.writes) >= 3
    assert pool.patches[-1]["progress"] == {"phase": "decompiling", "functions_done": 5, "functions_total": 9}
    stamps = [p["updated_at"] for p in pool.patches]
    assert stamps == sorted(stamps) and all(s.endswith("Z") for s in stamps)


@pytest.mark.asyncio
async def test_a_phase_change_is_written_at_once():
    pool = RecordingPool()
    async with Heartbeat(pool, REQUEST, DecompilationProgress(phase="symbols"), interval=60) as hb:
        hb.update(DecompilationProgress(phase="decompiling"))
        await asyncio.sleep(0.05)
        assert [p["progress"]["phase"] for p in pool.patches] == ["symbols", "decompiling"]
        hb.update(DecompilationProgress(phase="decompiling", functions_done=1))  # same phase: waits for the beat
        await asyncio.sleep(0.05)
        assert len(pool.writes) == 2


@pytest.mark.asyncio
async def test_stops_beating_on_exit_even_on_error():
    pool = RecordingPool()
    with pytest.raises(RuntimeError):
        async with Heartbeat(pool, REQUEST, DecompilationProgress(phase="decompiling"), interval=0.02):
            raise RuntimeError("backend crashed")
    count = len(pool.writes)
    await asyncio.sleep(0.1)
    assert len(pool.writes) == count


@pytest.mark.asyncio
async def test_database_errors_are_not_fatal():
    pool = RecordingPool(fail=True)
    async with Heartbeat(pool, REQUEST, DecompilationProgress(phase="decompiling"), interval=0.02):
        await asyncio.sleep(0.08)  # the beat task survives failed writes
