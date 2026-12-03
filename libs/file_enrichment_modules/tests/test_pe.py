# pyright: reportAttributeAccessIssue=false
import asyncio
import json
import os
import struct
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import lief
import pytest
from file_enrichment_modules.pe import analyzer as pe_analyzer
from file_enrichment_modules.pe.analyzer import PEAnalyzer, parse_pe_file, run_pydecipher

# Get the path to the fixtures directory
FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "test_files")

# Test fixture: pyinstaller_packed.exe
# Source: https://github.com/pyinstxtractor/pyinstxtractor-test-binaries
# Binary: python2.7-pyinstaller2.1.exe
# This is a PyInstaller-packed Python 2.7 executable used for testing detection and unpacking.


class TestParsePeFile:
    """Tests for PE file parsing."""

    def test_parse_pe_file_pyinstaller(self):
        """Test parsing a PyInstaller-packed PE file."""
        test_file = os.path.join(FIXTURES_DIR, "pyinstaller_packed.exe")
        assert os.path.exists(test_file), f"Test file not found: {test_file}"

        result = parse_pe_file(test_file)

        assert result is not None
        assert isinstance(result, dict)
        assert "error" not in result, f"Unexpected error: {result.get('error')}"

        # Check general info
        assert result["general_info"]["is_32"] is True
        assert result["general_info"]["is_64"] is False
        assert result["general_info"]["has_imports"] is True
        assert result["general_info"]["has_resources"] is True

        # Check sections exist
        assert len(result["sections"]) > 0

        # Check imports exist
        assert len(result["imports"]) > 0


class TestPEAnalyzerPythonPacked:
    """Tests for PyInstaller/py2exe detection and unpacking."""

    @patch("file_enrichment_modules.pe.analyzer.StorageMinio")
    def test_is_python_packed_detects_pyinstaller(self, mock_storage_class):
        """Test that _is_python_packed detects PyInstaller executables."""
        mock_storage_class.return_value = MagicMock()

        test_file = os.path.join(FIXTURES_DIR, "pyinstaller_packed.exe")
        assert os.path.exists(test_file), f"Test file not found: {test_file}"

        analyzer = PEAnalyzer()

        # Read file bytes for YARA scanning
        with open(test_file, "rb") as f:
            file_bytes = f.read(1024 * 1024)  # Read up to 1MB

        is_packed = analyzer._is_python_packed(file_bytes)
        assert is_packed is True, "Should detect PyInstaller-packed executable"

    @patch("file_enrichment_modules.pe.analyzer.StorageMinio")
    def test_is_python_packed_rejects_normal_pe(self, mock_storage_class):
        """Test that _is_python_packed returns False for normal PE files."""
        mock_storage_class.return_value = MagicMock()

        analyzer = PEAnalyzer()

        # Create minimal PE header bytes (MZ header)
        # This is just enough to pass the uint16(0) == 0x5A4D check
        # but won't have PyInstaller/py2exe indicators
        minimal_pe = b"MZ" + b"\x00" * 1000

        is_packed = analyzer._is_python_packed(minimal_pe)
        assert is_packed is False, "Should not detect normal PE as Python-packed"

    @pytest.mark.asyncio
    @patch("file_enrichment_modules.pe.analyzer.StorageMinio")
    async def test_unpack_python_pe_extracts_files(self, mock_storage_class):
        """Test that _unpack_python_pe extracts Python files from PyInstaller executable."""
        mock_storage_class.return_value = MagicMock()

        test_file = os.path.join(FIXTURES_DIR, "pyinstaller_packed.exe")
        assert os.path.exists(test_file), f"Test file not found: {test_file}"

        analyzer = PEAnalyzer()
        log_file, py_files, output_dir = await analyzer._unpack_python_pe(test_file)

        try:
            # Should have a log file
            assert log_file is not None, "Should produce a log file"
            assert os.path.exists(log_file), "Log file should exist"

            # Should have extracted .py files (decompilation may fail for old Python versions,
            # but .py stub files are still created)
            assert len(py_files) > 0, "Should extract at least one .py file"

            # Output dir should exist
            assert output_dir is not None
            assert os.path.isdir(output_dir)

        finally:
            # Cleanup
            if output_dir:
                import shutil

                shutil.rmtree(output_dir, ignore_errors=True)

    @patch("file_enrichment_modules.pe.analyzer.StorageMinio")
    def test_create_unpacked_zip_creates_valid_zip(self, mock_storage_class):
        """Test that _create_unpacked_zip creates a valid zip file."""
        import tempfile
        import zipfile

        mock_storage_class.return_value = MagicMock()

        analyzer = PEAnalyzer()

        # Create temporary test files
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as log_f:
            log_f.write("Test log content")
            log_file = log_f.name

        with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as py_f:
            py_f.write("print('hello')")
            py_file = py_f.name

        try:
            zip_path = analyzer._create_unpacked_zip(log_file, [py_file])

            assert zip_path is not None, "Should create zip file"
            assert os.path.exists(zip_path), "Zip file should exist"

            # Verify zip contents
            with zipfile.ZipFile(zip_path, "r") as zf:
                names = zf.namelist()
                assert len(names) == 2, "Zip should contain 2 files"
                assert os.path.basename(log_file) in names
                assert os.path.basename(py_file) in names

        finally:
            # Cleanup
            os.unlink(log_file)
            os.unlink(py_file)
            if zip_path and os.path.exists(zip_path):
                os.unlink(zip_path)

    @patch("file_enrichment_modules.pe.analyzer.StorageMinio")
    def test_create_unpacked_zip_returns_none_when_empty(self, mock_storage_class):
        """Test that _create_unpacked_zip returns None when no files provided."""
        mock_storage_class.return_value = MagicMock()

        analyzer = PEAnalyzer()

        zip_path = analyzer._create_unpacked_zip(None, [])
        assert zip_path is None, "Should return None when no files to zip"


class TestPEAnalyzerYaraRule:
    """Tests for the PE YARA detection rule."""

    @patch("file_enrichment_modules.pe.analyzer.StorageMinio")
    def test_yara_rule_detects_pe(self, mock_storage_class):
        """Test that the YARA rule detects valid PE files."""
        mock_storage_class.return_value = MagicMock()

        test_file = os.path.join(FIXTURES_DIR, "pyinstaller_packed.exe")
        assert os.path.exists(test_file), f"Test file not found: {test_file}"

        analyzer = PEAnalyzer()

        with open(test_file, "rb") as f:
            file_bytes = f.read(1000)

        matches = analyzer.yara_rule.scan(file_bytes).matching_rules
        assert len(matches) > 0, "Should detect as PE file"

    @patch("file_enrichment_modules.pe.analyzer.StorageMinio")
    def test_yara_rule_rejects_non_pe(self, mock_storage_class):
        """Test that the YARA rule rejects non-PE files."""
        mock_storage_class.return_value = MagicMock()

        analyzer = PEAnalyzer()

        # Plain text content
        non_pe_bytes = b"This is not a PE file, just plain text content."

        matches = analyzer.yara_rule.scan(non_pe_bytes).matching_rules
        assert len(matches) == 0, "Should not detect non-PE as PE file"


class TestPEFileLief:
    """Tests for LIEF PE parsing integration."""

    def test_lief_parses_pyinstaller_pe(self):
        """Test that LIEF can parse the PyInstaller PE file."""
        test_file = os.path.join(FIXTURES_DIR, "pyinstaller_packed.exe")
        assert os.path.exists(test_file), f"Test file not found: {test_file}"

        binary = lief.parse(test_file)

        assert binary is not None
        assert binary.header.machine == lief.PE.Header.MACHINE_TYPES.I386
        assert binary.has_imports
        assert binary.has_resources


# Stand-in for pydecipher: forks a worker (like its process pool) and both sleep; the worker writes its PID first
_HANGING_COMMAND = (
    "import os, sys, time\n"
    "pid = os.fork()\n"
    "if pid == 0:\n"
    "    open(sys.argv[3] + '/worker.pid', 'w').write(str(os.getpid()))\n"
    "time.sleep(60)\n"
)


def _wait_until_gone(pid: int, seconds: float = 5.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        try:  # reap if it is our child, otherwise it lingers as a zombie of init
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass
        time.sleep(0.05)
    return False


async def _worker_pid(output_dir, seconds: float = 5.0) -> int:
    path = output_dir / "worker.pid"
    for _ in range(int(seconds / 0.05)):
        if path.exists() and path.read_text():
            return int(path.read_text())
        await asyncio.sleep(0.05)
    raise AssertionError("worker never started")


class TestRunPydecipher:
    """pydecipher runs in its own process group so a hung unpack cannot block or outlive the caller."""

    @pytest.mark.asyncio
    async def test_timeout_kills_pydecipher_and_its_workers(self, tmp_path, monkeypatch):
        monkeypatch.setattr(pe_analyzer, "_PYDECIPHER_COMMAND", _HANGING_COMMAND)
        run = asyncio.create_task(run_pydecipher("in.exe", str(tmp_path), timeout=2))
        worker = await _worker_pid(tmp_path)

        with pytest.raises(TimeoutError):
            await run
        assert _wait_until_gone(worker), "pool worker survived the timeout"

    @pytest.mark.asyncio
    async def test_cancellation_kills_pydecipher_and_its_workers(self, tmp_path, monkeypatch):
        monkeypatch.setattr(pe_analyzer, "_PYDECIPHER_COMMAND", _HANGING_COMMAND)
        run = asyncio.create_task(run_pydecipher("in.exe", str(tmp_path), timeout=60))
        worker = await _worker_pid(tmp_path)

        run.cancel()
        with pytest.raises(asyncio.CancelledError):
            await run
        assert _wait_until_gone(worker), "pool worker survived cancellation"

    @pytest.mark.asyncio
    async def test_failure_raises_with_stderr(self, tmp_path, monkeypatch):
        monkeypatch.setattr(pe_analyzer, "_PYDECIPHER_COMMAND", "import sys; sys.exit('not a PE file')")
        with pytest.raises(RuntimeError, match="code 1: not a PE file"):
            await run_pydecipher("in.exe", str(tmp_path), timeout=10)

    @pytest.mark.asyncio
    async def test_does_not_block_the_event_loop(self, tmp_path, monkeypatch):
        monkeypatch.setattr(pe_analyzer, "_PYDECIPHER_COMMAND", "import time; time.sleep(1)")
        ticks = 0

        async def ticker():
            nonlocal ticks
            while True:
                await asyncio.sleep(0.05)
                ticks += 1

        tick_task = asyncio.create_task(ticker())
        await run_pydecipher("in.exe", str(tmp_path), timeout=10)
        tick_task.cancel()
        assert ticks >= 10

    @pytest.mark.asyncio
    @patch("file_enrichment_modules.pe.analyzer.StorageMinio")
    async def test_unpack_failure_returns_nothing_and_cleans_up(self, mock_storage_class, monkeypatch):
        mock_storage_class.return_value = MagicMock()
        made = []
        real_mkdtemp = pe_analyzer.tempfile.mkdtemp
        monkeypatch.setattr(pe_analyzer.tempfile, "mkdtemp", lambda **kw: made.append(real_mkdtemp(**kw)) or made[-1])

        async def failing(file_path, output_dir):
            raise TimeoutError

        monkeypatch.setattr(pe_analyzer, "run_pydecipher", failing)
        assert await PEAnalyzer()._unpack_python_pe("in.exe") == (None, [], None)
        assert not os.path.exists(made[0])


# --- lief-based field extraction (.NET, signatures, TLS, exports) ---

PYINSTALLER_FIXTURE = os.path.join(FIXTURES_DIR, "pyinstaller_packed.exe")


def _write_dotnet_variant(dest: str) -> None:
    """Write a copy of the native fixture with a CLR runtime header (COR20 + metadata root) in a new section.

    No .NET binary is shipped as a fixture, so this is the smallest PE that a loader would treat as managed.
    """
    binary = lief.parse(PYINSTALLER_FIXTURE)
    section = lief.PE.Section(".clr")
    section.content = list(b"\x00" * 0x200)
    section.characteristics = 0x40000040  # initialized data, readable
    section = binary.add_section(section)
    rva = section.virtual_address

    version = b"v4.0.30319\x00\x00"  # padded to a multiple of 4
    metadata_root = b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + version
    cor20 = struct.pack("<IHHIIII", 72, 2, 5, rva + 72, len(metadata_root), 1, 0x06000001).ljust(72, b"\x00")
    section.content = list((cor20 + metadata_root).ljust(0x200, b"\x00"))

    clr_dir = binary.data_directory(lief.PE.DataDirectory.TYPES.CLR_RUNTIME_HEADER)
    clr_dir.rva = rva
    clr_dir.size = 72
    binary.write(dest)


class _BinaryProxy:
    """Real lief binary with selected attributes overridden, for fields the fixture doesn't have."""

    def __init__(self, binary, **overrides):
        self._binary = binary
        self._overrides = overrides

    def __getattr__(self, name):
        if name in self._overrides:
            value = self._overrides[name]
            if isinstance(value, Exception):
                raise value
            return value
        return getattr(self._binary, name)


def _parse_with(**overrides) -> dict:
    real_parse = lief.parse
    with patch.object(pe_analyzer.lief, "parse", lambda path: _BinaryProxy(real_parse(path), **overrides)):
        return parse_pe_file(PYINSTALLER_FIXTURE)


def _fake_signature(serial=b"\x33\x00\x00\x02\x52", digest=b"\x91\xf0\xe5\xfe"):
    cert = SimpleNamespace(
        version=3,
        serial_number=serial,
        issuer="CN=Test Code Signing CA",
        subject="CN=Test Publisher",
        valid_from=[2021, 9, 2, 18, 32, 59],
        valid_to=[2022, 9, 1, 18, 32, 59],
        signature_algorithm="1.2.840.113549.1.1.11",
    )
    signer = SimpleNamespace(
        version=1,
        issuer="CN=Test Code Signing CA",
        serial_number=serial,
        cert=cert,
        digest_algorithm="ALGORITHMS.SHA_256",
        encryption_algorithm="ALGORITHMS.RSA",
    )
    return SimpleNamespace(
        version=1,
        digest_algorithm="ALGORITHMS.SHA_256",
        content_info=SimpleNamespace(digest=digest),
        check=lambda: "VERIFICATION_FLAGS.OK",
        signers=[signer],
        certificates=[cert],
    )


class TestDotNetDetection:
    def test_native_pe_is_not_dotnet(self):
        result = parse_pe_file(PYINSTALLER_FIXTURE)
        assert result["general_info"]["is_dotnet"] is False
        assert result["dotnet"] == {}

    def test_dotnet_assembly_is_detected(self, tmp_path):
        path = str(tmp_path / "managed.exe")
        _write_dotnet_variant(path)

        result = parse_pe_file(path)

        assert "error" not in result
        assert result["general_info"]["is_dotnet"] is True
        dotnet = result["dotnet"]
        assert dotnet["header_size"] == 72
        assert dotnet["runtime_version"] == "2.5"
        assert dotnet["flags"] == 1
        assert dotnet["entry_point_token"] == 0x06000001
        assert dotnet["metadata_version"] == "v4.0.30319"
        json.dumps(result)

    def test_unreadable_clr_header_keeps_detection(self):
        """A CLR directory pointing at unmapped memory still marks the PE as .NET, without details."""
        clr_dir = SimpleNamespace(rva=0x7FFF0000, size=72)
        result = _parse_with(data_directory=lambda _type: clr_dir)
        assert "error" not in result
        assert result["general_info"]["is_dotnet"] is True
        assert result["dotnet"] == {"header_size": 72, "virtual_address": 0x7FFF0000}

    def test_data_directory_error_means_not_dotnet(self):
        result = _parse_with(data_directory=RuntimeError("bad directory"))
        assert "error" not in result
        assert result["general_info"]["is_dotnet"] is False


class TestSignatures:
    def test_unsigned_pe_has_no_signatures(self):
        result = parse_pe_file(PYINSTALLER_FIXTURE)
        assert result["general_info"]["has_signature"] is False
        assert result["signatures"] == []
        assert "signature_verification" not in result["general_info"]

    def test_signed_pe_yields_json_safe_signer_and_certificates(self):
        result = _parse_with(
            has_signatures=True,
            signatures=[_fake_signature()],
            verify_signature=lambda: "VERIFICATION_FLAGS.OK",
        )

        json.dumps(result)  # bytes or lists would make the result unstorable
        assert result["general_info"]["signature_verification"] == "VERIFICATION_FLAGS.OK"
        [signature] = result["signatures"]
        assert signature["digest"] == "91f0e5fe"
        assert signature["verification"] == "VERIFICATION_FLAGS.OK"
        [signer] = signature["signers"]
        assert signer["subject"] == "CN=Test Publisher"
        assert signer["serial_number"] == "3300000252"
        [cert] = signature["certificates"]
        assert cert["serial_number"] == "3300000252"
        assert cert["valid_from"] == "2021-09-02T18:32:59Z"
        assert cert["valid_to"] == "2022-09-01T18:32:59Z"

    def test_bad_signature_is_skipped_and_others_kept(self):
        broken = _fake_signature()
        broken.content_info = None  # .digest raises AttributeError
        result = _parse_with(
            has_signatures=True,
            signatures=[broken, _fake_signature()],
            verify_signature=RuntimeError("verification failed"),
        )
        assert "error" not in result
        assert len(result["signatures"]) == 1
        assert "signature_verification" not in result["general_info"]
        assert len(result["sections"]) > 0

    def test_signer_without_certificate(self):
        signature = _fake_signature()
        signature.signers[0].cert = None
        data = pe_analyzer._parse_signature(signature)
        assert data["signers"][0]["subject"] is None
        json.dumps(data)


class TestTls:
    def test_tls_addresses_from_tuple(self):
        tls = SimpleNamespace(
            callbacks=[0x401000, 0x401010],
            addressof_raw_data=(0x405000, 0x405008),
            addressof_index=0x404000,
            addressof_callbacks=0x403000,
            sizeof_zero_fill=0,
            characteristics=0,
        )
        result = _parse_with(has_tls=True, tls=tls)
        assert result["tls"]["addressof_raw_data"] == {"start": 0x405000, "end": 0x405008}
        assert result["tls"]["callbacks"] == [0x401000, 0x401010]
        json.dumps(result)

    def test_tls_without_raw_data(self):
        tls = SimpleNamespace(
            callbacks=[],
            addressof_raw_data=(),
            addressof_index=0,
            addressof_callbacks=0,
            sizeof_zero_fill=0,
            characteristics=0,
        )
        result = _parse_with(has_tls=True, tls=tls)
        assert result["tls"]["addressof_raw_data"] == {"start": None, "end": None}

    def test_tls_error_keeps_rest_of_result(self):
        result = _parse_with(has_tls=True, tls=RuntimeError("bad tls"))
        assert "error" not in result
        assert result["tls"] == {}
        assert len(result["imports"]) > 0


class TestExports:
    def test_export_error_keeps_rest_of_result(self):
        result = _parse_with(has_exports=True, get_export=RuntimeError("corrupt export directory"))
        assert "error" not in result
        assert result["exports"] == []
        assert len(result["sections"]) > 0
        assert len(result["imports"]) > 0

    def test_exports_parsed(self):
        exports = SimpleNamespace(
            name="test.dll",
            export_flags=0,
            timestamp=0,
            major_version=0,
            minor_version=0,
            ordinal_base=1,
            entries=[SimpleNamespace(name="DllMain", ordinal=1, address=0x1000, is_extern=False)],
        )
        result = _parse_with(has_exports=True, get_export=lambda: exports)
        assert result["exports"]["name"] == "test.dll"
        assert result["exports"]["entries"] == [
            {"name": "DllMain", "ordinal": 1, "address": 0x1000, "is_extern": False}
        ]
