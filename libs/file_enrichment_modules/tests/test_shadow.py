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


# --- password field markers (#60) ----------------------------------------------------------------


@pytest.mark.parametrize(
    "field", ["", "x", "*", "!", "!!", "!*", "*LK*", "NP", "*NP*", "LK", "LOCKED", "*LOCKED*", "!!$", "$"]
)
def test_markers_are_not_hashes(field):
    parser = ShadowParser.__new__(ShadowParser)
    assert parser._parse_shadow_file(f"svc:{field}:19000:0:99999:7:::\n") == []


@pytest.mark.parametrize(
    ("field", "expected", "locked"),
    [
        ("$6$salt$abcdef", "$6$salt$abcdef", False),
        ("$y$j9T$salt$hash", "$y$j9T$salt$hash", False),
        ("$2b$12$abcdefghijklmnopqrstuv", "$2b$12$abcdefghijklmnopqrstuv", False),
        ("abJnggxhB/yWI", "abJnggxhB/yWI", False),  # traditional DES
        ("_J9..rasmBYk8r9AiWNc", "_J9..rasmBYk8r9AiWNc", False),  # BSDi extended DES
        ("!$6$salt$abcdef", "$6$salt$abcdef", True),  # passwd -l
        ("!!$1$salt$abc", "$1$salt$abc", True),
    ],
)
def test_hashes_reported(field, expected, locked):
    parser = ShadowParser.__new__(ShadowParser)
    [cred] = parser._parse_shadow_file(f"alice:{field}:19000:0:99999:7:::\n")
    assert (cred["password_hash"], cred["locked"]) == (expected, locked)


def test_only_real_hashes_in_mixed_file():
    parser = ShadowParser.__new__(ShadowParser)
    content = SHADOW + "nobody:!!:19000::::::\nsolaris:*LK*:::::::\nnp:NP:::::::\nold:x:1::::::\n"
    assert [c["username"] for c in parser._parse_shadow_file(content)] == ["root", "alice"]
