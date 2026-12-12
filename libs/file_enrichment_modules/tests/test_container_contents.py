"""Security-focused tests for archive content extraction."""

import contextlib
import hashlib
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import py7zr
import pytest
from common import helpers
from common.models import FileEnriched
from file_enrichment_modules.container_contents import containers

from tests.harness import TEST_PROJECT_ID

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "containers"
MALICIOUS_SYMLINK_CHAIN_FIXTURE = FIXTURES_DIR / "malicious_symlink_chain.7z"


def test_extracts_regular_7z_archive(tmp_path):
    archive_path = tmp_path / "regular.7z"
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    with py7zr.SevenZipFile(archive_path, "w") as archive:
        archive.writestr(b"expected contents", "nested/file.txt")

    assert containers.safe_extract_archive(str(archive_path), str(extract_dir))
    assert (extract_dir / "nested" / "file.txt").read_bytes() == b"expected contents"


def test_blocks_symlink_chain_fixture_before_extraction(tmp_path, monkeypatch):
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    extract_called = False

    with py7zr.SevenZipFile(MALICIOUS_SYMLINK_CHAIN_FIXTURE) as archive:
        assert any(member.is_symlink for member in archive.list())

    def track_extract_call(*args, **kwargs):
        nonlocal extract_called
        extract_called = True

    monkeypatch.setattr(py7zr.SevenZipFile, "extract", track_extract_call)

    assert not containers.safe_extract_archive(str(MALICIOUS_SYMLINK_CHAIN_FIXTURE), str(extract_dir))
    assert not extract_called
    assert list(extract_dir.iterdir()) == []


def test_blocks_7z_archive_over_extraction_size_limit(tmp_path, monkeypatch):
    archive_path = tmp_path / "oversized.7z"
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()

    with py7zr.SevenZipFile(archive_path, "w") as archive:
        archive.writestr(b"too large", "file.txt")

    monkeypatch.setattr(containers, "MAX_EXTRACTED_ARCHIVE_SIZE", 4)

    assert not containers.safe_extract_archive(str(archive_path), str(extract_dir))
    assert list(extract_dir.iterdir()) == []


@pytest.mark.parametrize(
    "filename",
    [
        "../escape.txt",
        "nested/../../escape.txt",
        "/absolute/path.txt",
        "C:\\absolute\\path.txt",
        "\\\\server\\share\\path.txt",
        "nested/\x00name.txt",
    ],
)
def test_rejects_unsafe_archive_member_names(filename):
    assert not containers.is_safe_archive_member_name(filename)


def test_path_containment_does_not_accept_sibling_prefix(tmp_path):
    base_path = tmp_path / "base"
    sibling_path = tmp_path / "base-sibling" / "file.txt"

    assert not containers.is_safe_path(str(base_path), str(sibling_path))


# --- Extraction size budget (decompression bombs) ---


def _make_tar(path, members: dict[str, bytes], mode: str = "w") -> None:
    import io
    import tarfile

    with tarfile.open(path, mode) as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


@pytest.mark.parametrize("mode,suffix", [("w", "tar"), ("w:gz", "tar.gz")])
def test_extracts_tar_within_limit(tmp_path, mode, suffix):
    archive_path = tmp_path / f"ok.{suffix}"
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    _make_tar(archive_path, {"dir/a.txt": b"alpha", "b.txt": b"bravo"}, mode)

    assert containers.safe_extract_archive(str(archive_path), str(extract_dir), max_size=10)
    assert (extract_dir / "dir" / "a.txt").read_bytes() == b"alpha"
    assert (extract_dir / "b.txt").read_bytes() == b"bravo"


def test_blocks_single_tar_gz_member_over_limit(tmp_path):
    """One member bigger than the whole budget must be refused, not extracted before the check."""
    archive_path = tmp_path / "bomb.tar.gz"
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    _make_tar(archive_path, {"zeros.bin": b"\x00" * 100_000}, "w:gz")

    assert not containers.safe_extract_archive(str(archive_path), str(extract_dir), max_size=50_000)
    assert not (extract_dir / "zeros.bin").exists()


def test_blocks_tar_when_last_member_overflows_total(tmp_path):
    archive_path = tmp_path / "overflow.tar"
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    _make_tar(archive_path, {"a.txt": b"a" * 6, "b.txt": b"b" * 6})

    assert not containers.safe_extract_archive(str(archive_path), str(extract_dir), max_size=10)
    assert not (extract_dir / "b.txt").exists()


def test_tar_uses_module_limit_by_default(tmp_path, monkeypatch):
    archive_path = tmp_path / "default.tar"
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    _make_tar(archive_path, {"a.txt": b"too large"})
    monkeypatch.setattr(containers, "MAX_EXTRACTED_ARCHIVE_SIZE", 4)

    assert not containers.safe_extract_archive(str(archive_path), str(extract_dir))


def test_tar_skips_links_and_traversal(tmp_path):
    import io
    import tarfile

    archive_path = tmp_path / "links.tar"
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    with tarfile.open(archive_path, "w") as tf:
        link = tarfile.TarInfo("link")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tf.addfile(link)
        evil = tarfile.TarInfo("../evil.txt")
        evil.size = 4
        tf.addfile(evil, io.BytesIO(b"evil"))
        good = tarfile.TarInfo("good.txt")
        good.size = 4
        tf.addfile(good, io.BytesIO(b"good"))

    assert containers.safe_extract_archive(str(archive_path), str(extract_dir))
    assert [p.name for p in extract_dir.iterdir()] == ["good.txt"]
    assert not (tmp_path / "evil.txt").exists()


def test_copy_limited_aborts_when_real_size_exceeds_budget(tmp_path):
    """The byte counter, not the declared size, is what stops a lying member."""
    import io

    with pytest.raises(containers.ExtractionLimitExceeded):
        containers._copy_limited(io.BytesIO(b"x" * 100), str(tmp_path / "out"), budget=10)
    assert containers._copy_limited(io.BytesIO(b"x" * 10), str(tmp_path / "ok"), budget=10) == 10


def test_zip_within_limit_and_over_limit(tmp_path):
    archive_path = tmp_path / "t.zip"
    with zipfile.ZipFile(archive_path, "w") as zf:
        zf.writestr("dir/a.txt", b"a" * 6)
        zf.writestr("b.txt", b"b" * 6)

    ok_dir = tmp_path / "ok"
    ok_dir.mkdir()
    assert containers.safe_extract_archive(str(archive_path), str(ok_dir), max_size=12)
    assert (ok_dir / "dir" / "a.txt").read_bytes() == b"a" * 6

    over_dir = tmp_path / "over"
    over_dir.mkdir()
    assert not containers.safe_extract_archive(str(archive_path), str(over_dir), max_size=11)
    assert not (over_dir / "b.txt").exists()


def test_zip_skips_traversal_member(tmp_path):
    archive_path = tmp_path / "trav.zip"
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    with zipfile.ZipFile(archive_path, "w") as zf:
        zf.writestr("../evil.txt", b"evil")
        zf.writestr("good.txt", b"good")

    assert containers.safe_extract_archive(str(archive_path), str(extract_dir))
    assert [p.name for p in extract_dir.iterdir()] == ["good.txt"]


def test_7z_budget_passed_to_py7zr(tmp_path):
    archive_path = tmp_path / "t.7z"
    with py7zr.SevenZipFile(archive_path, "w") as archive:
        archive.writestr(b"0123456789", "file.txt")

    ok_dir = tmp_path / "ok"
    ok_dir.mkdir()
    assert containers.safe_extract_archive(str(archive_path), str(ok_dir), max_size=10)
    over_dir = tmp_path / "over"
    over_dir.mkdir()
    assert not containers.safe_extract_archive(str(archive_path), str(over_dir), max_size=9)


def test_tar_gz_estimate_ignores_isize_trailer(tmp_path):
    """A forged gzip ISIZE trailer must not shrink the estimate; the tar headers are summed instead."""
    archive_path = tmp_path / "forged.tar.gz"
    _make_tar(archive_path, {"zeros.bin": b"\x00" * 100_000}, "w:gz")
    data = bytearray(archive_path.read_bytes())
    data[-4:] = (10).to_bytes(4, "little")  # claim 10 uncompressed bytes
    archive_path.write_bytes(bytes(data))

    assert containers.estimate_container_size(str(archive_path), limit=10**9) == 100_000


def test_tar_estimate_stops_reading_once_over_limit(tmp_path):
    archive_path = tmp_path / "big.tar"
    _make_tar(archive_path, {"a.bin": b"a" * 1000, "b.bin": b"b" * 1000, "c.bin": b"c" * 1000})

    assert containers.estimate_container_size(str(archive_path), limit=1500) == 2000


# --- Recursion limits (archives nested in, or containing, themselves) ---


class _FakeStorage:
    def __init__(self, archive):
        self.archive = archive
        self.uploaded = []

    @contextlib.asynccontextmanager
    async def download(self, _object_id, *, project_id):
        with open(self.archive, "rb") as handle:
            yield handle

    async def upload_file(self, path, *, project_id):
        self.uploaded.append(path)
        return UUID(int=len(self.uploaded))


def _file_enriched(archive: Path, nesting_level: int | None) -> FileEnriched:
    now = datetime.now(UTC)
    return FileEnriched(
        object_id=uuid4(),
        agent_id="a",
        source="host://ws01",
        project_id=TEST_PROJECT_ID,
        timestamp=now,
        path=f"/loot/{archive.name}",
        nesting_level=nesting_level,
        file_name=archive.name,
        size=archive.stat().st_size,
        hashes={"md5": "m", "sha1": "s", "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()},
        magic_type="archive",
        mime_type="application/zip",
        is_plaintext=False,
        is_container=True,
    )


def _published(dapr) -> list[dict]:
    return [json.loads(call.kwargs["data"]) for call in dapr.publish_event.await_args_list]


@pytest.fixture
def nested_zip(tmp_path):
    archive = tmp_path / "outer.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("inner.txt", b"inner")
    return archive


@pytest.mark.asyncio
async def test_extracted_children_get_next_nesting_level(nested_zip):
    dapr = AsyncMock()
    extractor = containers.ContainerExtractor(_FakeStorage(nested_zip), dapr)
    await extractor.extract(_file_enriched(nested_zip, nesting_level=2))

    [message] = _published(dapr)
    assert message["path"] == "/loot/inner.txt"
    assert message["nesting_level"] == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("nesting_level", [3, 4, 50])
async def test_container_at_nesting_limit_is_not_extracted(nested_zip, monkeypatch, nesting_level):
    monkeypatch.setattr(helpers, "MAX_EXTRACTION_NESTING_LEVEL", 3)
    dapr = AsyncMock()
    storage = _FakeStorage(nested_zip)
    extractor = containers.ContainerExtractor(storage, dapr)
    await extractor.extract(_file_enriched(nested_zip, nesting_level=nesting_level))

    dapr.publish_event.assert_not_awaited()
    assert storage.uploaded == []


@pytest.mark.asyncio
async def test_container_just_below_nesting_limit_is_extracted(nested_zip, monkeypatch):
    monkeypatch.setattr(helpers, "MAX_EXTRACTION_NESTING_LEVEL", 3)
    dapr = AsyncMock()
    extractor = containers.ContainerExtractor(_FakeStorage(nested_zip), dapr)
    await extractor.extract(_file_enriched(nested_zip, nesting_level=2))

    assert [m["nesting_level"] for m in _published(dapr)] == [3]


@pytest.mark.asyncio
async def test_archive_containing_itself_is_not_republished(tmp_path):
    """A member identical to the archive (a zip quine) would loop forever; siblings still go through."""
    inner = tmp_path / "inner.zip"
    with zipfile.ZipFile(inner, "w") as zf:
        zf.writestr("x.txt", b"x")
    outer = tmp_path / "quine.zip"
    with zipfile.ZipFile(outer, "w") as zf:
        zf.writestr("copy_of_me.zip", inner.read_bytes())
        zf.writestr("other.txt", b"other")

    # Treat the inner bytes as "the archive itself" by giving the parent the inner hash.
    parent = _file_enriched(outer, nesting_level=1)
    parent.hashes.sha256 = hashlib.sha256(inner.read_bytes()).hexdigest()

    dapr = AsyncMock()
    await containers.ContainerExtractor(_FakeStorage(outer), dapr).extract(parent)

    assert [m["path"] for m in _published(dapr)] == ["/loot/other.txt"]


@pytest.mark.asyncio
async def test_oversized_container_is_not_extracted(tmp_path):
    archive = tmp_path / "big.tar"
    _make_tar(archive, {"a.bin": b"a" * 1000})

    dapr = AsyncMock()
    extractor = containers.ContainerExtractor(_FakeStorage(archive), dapr, extracted_archive_size_limit=500)
    await extractor.extract(_file_enriched(archive, nesting_level=None))

    dapr.publish_event.assert_not_awaited()


@pytest.mark.parametrize("nesting_level,expected", [(None, False), (0, False), (7, False), (8, True), (9, True)])
def test_nesting_limit_reached_default(monkeypatch, nesting_level, expected):
    monkeypatch.setattr(helpers, "MAX_EXTRACTION_NESTING_LEVEL", 8)
    assert helpers.nesting_limit_reached(nesting_level) is expected


def _write_zip(path: Path, members: dict[str, bytes], encrypted: set[str]) -> None:
    """Write a zip and set the "encrypted" flag bit on the named members, as ZipCrypto/AES writers do.

    zipfile can't write encrypted members, but reading a flagged member without a password fails the
    same way (RuntimeError) as reading a real encrypted one.
    """
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    data = bytearray(path.read_bytes())
    with zipfile.ZipFile(path) as zf:
        infos = {info.filename: info for info in zf.infolist()}
    for name in encrypted:
        data[infos[name].header_offset + 6] |= containers.ZIP_FLAG_ENCRYPTED  # local file header flags
    pos = data.find(b"PK\x01\x02")
    while pos != -1:  # central directory entries: flags at +8, name length at +28, name at +46
        name_len = int.from_bytes(data[pos + 28 : pos + 30], "little")
        if data[pos + 46 : pos + 46 + name_len].decode() in encrypted:
            data[pos + 8] |= containers.ZIP_FLAG_ENCRYPTED
        pos = data.find(b"PK\x01\x02", pos + 46 + name_len)
    path.write_bytes(bytes(data))


def test_zip_encrypted_member_skipped_rest_extracted(tmp_path):
    archive_path = tmp_path / "mixed.zip"
    _write_zip(archive_path, {"a.txt": b"a", "secret.txt": b"s", "dir/b.txt": b"b"}, encrypted={"secret.txt"})
    with zipfile.ZipFile(archive_path) as zf, pytest.raises(RuntimeError, match="encrypted"):
        zf.read("secret.txt")  # the fixture really is unreadable without a password

    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    skipped: list[str] = []
    assert containers.safe_extract_archive(str(archive_path), str(extract_dir), skipped_encrypted=skipped)
    assert (extract_dir / "a.txt").read_bytes() == b"a"
    assert (extract_dir / "dir" / "b.txt").read_bytes() == b"b"
    assert not (extract_dir / "secret.txt").exists()
    assert skipped == ["secret.txt"]


def test_all_encrypted_zip_extracts_nothing(tmp_path):
    archive_path = tmp_path / "enc.zip"
    _write_zip(archive_path, {"a.txt": b"a", "b.txt": b"b"}, encrypted={"a.txt", "b.txt"})

    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    skipped: list[str] = []
    assert containers.safe_extract_archive(str(archive_path), str(extract_dir), skipped_encrypted=skipped)
    assert list(extract_dir.iterdir()) == []
    assert sorted(skipped) == ["a.txt", "b.txt"]


def test_zip_size_limit_still_applies_with_encrypted_members(tmp_path):
    archive_path = tmp_path / "mixed.zip"
    _write_zip(archive_path, {"secret.txt": b"s", "big.txt": b"x" * 100}, encrypted={"secret.txt"})
    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    assert not containers.safe_extract_archive(str(archive_path), str(extract_dir), max_size=50)


def test_7z_encrypted_folder_skipped_rest_extracted(tmp_path):
    archive_path = tmp_path / "mixed.7z"
    with py7zr.SevenZipFile(archive_path, "w") as archive:
        archive.writestr(b"plain", "plain.txt")
    with py7zr.SevenZipFile(archive_path, "a", password="pw") as archive:
        archive.writestr(b"secret", "secret.txt")

    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    skipped: list[str] = []
    assert containers.safe_extract_archive(str(archive_path), str(extract_dir), skipped_encrypted=skipped)
    assert [p.name for p in extract_dir.iterdir()] == ["plain.txt"]
    assert skipped == ["secret.txt"]


def test_all_encrypted_7z_extracts_nothing(tmp_path):
    archive_path = tmp_path / "enc.7z"
    with py7zr.SevenZipFile(archive_path, "w", password="pw") as archive:
        archive.writestr(b"secret", "secret.txt")

    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    skipped: list[str] = []
    assert containers.safe_extract_archive(str(archive_path), str(extract_dir), skipped_encrypted=skipped)
    assert list(extract_dir.iterdir()) == []
    assert skipped == ["secret.txt"]


def test_7z_with_encrypted_headers_fails_cleanly(tmp_path):
    archive_path = tmp_path / "henc.7z"
    with py7zr.SevenZipFile(archive_path, "w", password="pw", header_encryption=True) as archive:
        archive.writestr(b"secret", "secret.txt")

    extract_dir = tmp_path / "extracted"
    extract_dir.mkdir()
    assert not containers.safe_extract_archive(str(archive_path), str(extract_dir))
    assert list(extract_dir.iterdir()) == []


@pytest.mark.asyncio
async def test_container_with_encrypted_member_publishes_the_rest(tmp_path):
    archive = tmp_path / "mixed.zip"
    _write_zip(archive, {"a.txt": b"a", "secret.txt": b"s", "b.txt": b"b"}, encrypted={"secret.txt"})

    dapr = AsyncMock()
    await containers.ContainerExtractor(_FakeStorage(archive), dapr).extract(_file_enriched(archive, None))

    assert sorted(m["path"] for m in _published(dapr)) == ["/loot/a.txt", "/loot/b.txt"]


@pytest.mark.asyncio
async def test_all_encrypted_container_publishes_nothing(tmp_path):
    archive = tmp_path / "enc.zip"
    _write_zip(archive, {"a.txt": b"a", "b.txt": b"b"}, encrypted={"a.txt", "b.txt"})

    dapr = AsyncMock()
    await containers.ContainerExtractor(_FakeStorage(archive), dapr).extract(_file_enriched(archive, None))

    dapr.publish_event.assert_not_awaited()
