"""Shadow detection scans a bounded prefix, so a large text file is never loaded whole."""

import tracemalloc

import pytest
from file_enrichment_modules.shadow.analyzer import ShadowParser

from tests.harness import FileEnrichedFactory, ModuleTestHarness

SHADOW = (
    "root:$6$salt$hash:19000:0:99999:7:::\n"
    "daemon:*:19000:0:99999:7:::\n"
    "bin:*:19000:0:99999:7:::\n"
    "sys:*:19000:0:99999:7:::\n"
    "sync:*:19000:0:99999:7:::\n"
    "alice:$6$salt$hash2:19000:0:99999:7:::\n"
)


def register(harness, object_id, path):
    harness.register_file(
        object_id=object_id,
        local_path=str(path),
        file_enriched=FileEnrichedFactory.create_plaintext_file(
            object_id=object_id, file_name="shadow", size=path.stat().st_size
        ),
    )


@pytest.mark.asyncio
async def test_shadow_file_is_detected(tmp_path):
    harness = ModuleTestHarness()
    path = tmp_path / "shadow"
    path.write_text(SHADOW)
    register(harness, "shadow", path)
    async with harness.create_module(ShadowParser) as module:
        assert await module.should_process("shadow", str(path)) is True
        assert await module.should_process("shadow") is True


@pytest.mark.asyncio
async def test_other_text_is_not_detected(tmp_path):
    harness = ModuleTestHarness()
    path = tmp_path / "notes.txt"
    path.write_text("root and daemon and bin walked into a bar\n")
    register(harness, "notes", path)
    async with harness.create_module(ShadowParser) as module:
        assert await module.should_process("notes", str(path)) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("pass_path", [True, False])
async def test_large_text_file_is_read_only_up_to_the_scan_limit(tmp_path, pass_path):
    harness = ModuleTestHarness()
    path = tmp_path / "big.txt"
    # Shadow lines past the scan limit are not looked at
    path.write_bytes(b"x" * 30_000_000 + b"\n" + SHADOW.encode())
    register(harness, "big", path)
    async with harness.create_module(ShadowParser) as module:
        tracemalloc.start()
        try:
            assert await module.should_process("big", str(path) if pass_path else None) is False
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    assert peak < 2 * module.scan_limit + 1_000_000
