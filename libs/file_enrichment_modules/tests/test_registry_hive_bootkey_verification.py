"""Bootkey verification for SAM and SECURITY hives.

pypykatz decrypts the LSA key (and AES SAM keys) without any check, so a SYSTEM hive from another machine yields
garbage LSA secrets / hashes. parsing.verify_lsa_key and parsing.verify_sam_key detect that from the structure of
the decrypted keys; the hive processors then report an error instead of garbage, and no DPAPI_SYSTEM credential is
registered.

Real-hive cases use the committed NIST CFReDS fixtures; the AES SAM and LSA key-list layouts are also covered with
synthetic values.
"""

import hashlib
import os
import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from Crypto.Cipher import AES
from file_enrichment_modules.registry_hive import parsing
from file_enrichment_modules.registry_hive.analyzer import RegistryHiveAnalyzer
from pypykatz.registry.offline_parser import OffineRegistry

from tests.harness import TEST_PROJECT_ID

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "registry_hives")
SAM_HIVE = os.path.join(FIXTURES_DIR, "SAM")
SYSTEM_HIVE = os.path.join(FIXTURES_DIR, "SYSTEM")
SECURITY_HIVE = os.path.join(FIXTURES_DIR, "SECURITY")

WRONG_BOOTKEY = bytes(range(16))


@pytest.fixture(scope="module")
def fixture_bootkey() -> bytes:
    return OffineRegistry.from_files(system_path=SYSTEM_HIVE).system.bootkey


def _sha256_rounds(key: bytes, value: bytes) -> bytes:
    ctx = hashlib.sha256(key)
    for _ in range(1000):
        ctx.update(value)
    return ctx.digest()


def make_pol_ek_list(
    bootkey: bytes,
    *,
    key_size: int = 32,
    first_key_is_current: bool = True,
    key_count: int = 1,
    length: int | None = None,
) -> bytes:
    """A Vista+ Policy\\PolEKList value holding one LSA key, encrypted under ``bootkey``."""
    current = b"\x11" * 16
    first = current if first_key_is_current else b"\x22" * 16
    key_list = (
        struct.pack("<I16sII", 3, current, 3, key_count) + struct.pack("<16sII", first, 3, key_size) + b"\x33" * 32
    )
    blob = struct.pack("<I", len(key_list) if length is None else length) + bytes(12) + key_list
    blob += bytes(-len(blob) % 16)
    salt = b"\x44" * 32
    ciphertext = AES.new(_sha256_rounds(bootkey, salt), AES.MODE_ECB).encrypt(blob)
    return struct.pack("<I16sII", 0x01000000, b"\x55" * 16, 3, 0) + salt + ciphertext


def make_aes_sam_f(bootkey: bytes, *, padding: bytes = bytes([16]) * 16, data_length: int = 32) -> bytes:
    """A SAM\\Domains\\Account\\F value with an AES (revision 2) SAM key encrypted under ``bootkey``."""
    salt = b"\x66" * 16
    data = AES.new(bootkey, AES.MODE_CBC, salt).encrypt(b"\x77" * 16 + padding)
    return bytes(104) + struct.pack("<IIII", 2, 112, 48, data_length) + salt + data + bytes(48)


# ---------------------------------------------------------------------------
# verify_lsa_key
# ---------------------------------------------------------------------------


class TestVerifyLsaKey:
    def test_fixture_hive_with_its_bootkey_verifies(self, fixture_bootkey):
        assert parsing.verify_lsa_key(SECURITY_HIVE, fixture_bootkey) is True

    def test_fixture_hive_with_wrong_bootkey_fails(self):
        assert parsing.verify_lsa_key(SECURITY_HIVE, WRONG_BOOTKEY) is False

    def test_hive_without_pol_ek_list_is_unverifiable(self):
        # The SAM hive has no Policy\PolEKList (like a pre-Vista SECURITY hive)
        assert parsing.verify_lsa_key(SAM_HIVE, WRONG_BOOTKEY) is None

    def test_unreadable_hive_is_unverifiable(self, tmp_path):
        bogus = tmp_path / "SECURITY"
        bogus.write_bytes(b"not a hive")
        assert parsing.verify_lsa_key(str(bogus), WRONG_BOOTKEY) is None

    def test_synthetic_key_list_verifies(self):
        bootkey = b"\x01" * 16
        with patch.object(parsing, "_read_hive_value", return_value=make_pol_ek_list(bootkey)):
            assert parsing.verify_lsa_key("SECURITY", bootkey) is True
            assert parsing.verify_lsa_key("SECURITY", b"\x02" * 16) is False

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"key_size": 16},
            {"first_key_is_current": False},
            {"key_count": 0},
            {"length": 4096},
            {"length": 40},
        ],
    )
    def test_malformed_key_list_fails(self, kwargs):
        bootkey = b"\x01" * 16
        with patch.object(parsing, "_read_hive_value", return_value=make_pol_ek_list(bootkey, **kwargs)):
            assert parsing.verify_lsa_key("SECURITY", bootkey) is False

    def test_truncated_value_fails(self):
        with patch.object(parsing, "_read_hive_value", return_value=b"\x00" * 40):
            assert parsing.verify_lsa_key("SECURITY", WRONG_BOOTKEY) is False


# ---------------------------------------------------------------------------
# verify_sam_key
# ---------------------------------------------------------------------------


class TestVerifySamKey:
    def test_fixture_rc4_sam_key_verifies(self, fixture_bootkey):
        assert parsing.verify_sam_key(SAM_HIVE, fixture_bootkey) is True

    def test_fixture_rc4_sam_key_with_wrong_bootkey_fails(self):
        assert parsing.verify_sam_key(SAM_HIVE, WRONG_BOOTKEY) is False

    def test_aes_sam_key_verifies(self):
        bootkey = b"\x01" * 16
        with patch.object(parsing, "_read_hive_value", return_value=make_aes_sam_f(bootkey)):
            assert parsing.verify_sam_key("SAM", bootkey) is True

    def test_aes_sam_key_with_wrong_bootkey_fails(self):
        with patch.object(parsing, "_read_hive_value", return_value=make_aes_sam_f(b"\x01" * 16)):
            assert parsing.verify_sam_key("SAM", b"\x02" * 16) is False

    def test_aes_sam_key_with_bad_padding_fails(self):
        bootkey = b"\x01" * 16
        f_value = make_aes_sam_f(bootkey, padding=bytes([16]) * 15 + b"\x01")
        with patch.object(parsing, "_read_hive_value", return_value=f_value):
            assert parsing.verify_sam_key("SAM", bootkey) is False

    def test_aes_sam_key_with_unexpected_length_fails(self):
        bootkey = b"\x01" * 16
        with patch.object(parsing, "_read_hive_value", return_value=make_aes_sam_f(bootkey, data_length=16)):
            assert parsing.verify_sam_key("SAM", bootkey) is False

    def test_missing_f_value_is_unverifiable(self):
        with patch.object(parsing, "_read_hive_value", return_value=None):
            assert parsing.verify_sam_key("SAM", WRONG_BOOTKEY) is None

    def test_unknown_key_layout_is_unverifiable(self):
        with patch.object(parsing, "_read_hive_value", return_value=bytes(104) + b"\x03" + bytes(63)):
            assert parsing.verify_sam_key("SAM", WRONG_BOOTKEY) is None


# ---------------------------------------------------------------------------
# Hive processors
# ---------------------------------------------------------------------------


class TestProcessorsRejectMismatchedBootkey:
    def test_security_hive_reports_secrets_when_verified(self):
        results = parsing.process_security_hive(SECURITY_HIVE, SYSTEM_HIVE)
        assert results["lsa_key_verified"] is True
        assert "error" not in results
        assert any(s.get("secret_type") == "dpapi_system" for s in results["lsa_secrets"])

    def test_security_hive_with_wrong_bootkey_reports_no_secrets(self):
        with patch.object(parsing, "verify_lsa_key", return_value=False):
            results = parsing.process_security_hive(SECURITY_HIVE, SYSTEM_HIVE)
        assert results["lsa_key_verified"] is False
        assert results["lsa_secrets"] == []
        assert results["cached_credentials"] == []
        assert "LSA key verification failed" in results["error"]

    def test_sam_hive_reports_hashes_when_verified(self):
        results = parsing.process_sam_hive(SAM_HIVE, SYSTEM_HIVE)
        assert results["sam_key_verified"] is True
        assert results["accounts"]

    def test_sam_hive_with_wrong_bootkey_reports_no_hashes(self):
        with patch.object(parsing, "verify_sam_key", return_value=False):
            results = parsing.process_sam_hive(SAM_HIVE, SYSTEM_HIVE)
        assert results["sam_key_verified"] is False
        assert results["accounts"] == []
        assert "bootkey verification failed" in results["error"]

    def test_dpapi_system_secret_with_wrong_key_lengths_is_not_a_credential(self):
        """A DPAPI_SYSTEM secret must be two 20-byte keys; anything else is not registered as a credential."""
        security = MagicMock()
        security.to_dict.return_value = {
            "cached_secrets": [
                {"key_name": "DPAPI_SYSTEM", "machine_key": b"\x01" * 20, "user_key": b"\x02" * 20},
                {"key_name": "DPAPI_SYSTEM_OLD", "machine_key": b"\x01" * 5, "user_key": b"\x02" * 20},
            ]
        }
        security.cached_creds = []
        registry = SimpleNamespace(system=SimpleNamespace(bootkey=b"\x09" * 16), security=security)
        with (
            patch.object(parsing.OfflineRegistry, "from_files", return_value=registry),
            patch.object(parsing, "verify_lsa_key", return_value=True),
        ):
            results = parsing.process_security_hive(SECURITY_HIVE, SYSTEM_HIVE)
        dpapi = [s for s in results["lsa_secrets"] if s.get("secret_type") == "dpapi_system"]
        assert [s["name"] for s in dpapi] == ["DPAPI_SYSTEM"]


@pytest.mark.asyncio
async def test_analyzer_registers_no_dpapi_system_credential_for_mismatched_hives():
    with patch("file_enrichment_modules.registry_hive.analyzer.StorageMinio"):
        analyzer = RegistryHiveAnalyzer()
    analyzer.dpapi_manager = MagicMock()
    analyzer.dpapi_manager.upsert_system_credential = AsyncMock()
    mismatched = {
        "lsa_secrets": [],
        "cached_credentials": [],
        "bootkey_available": True,
        "lsa_key_verified": False,
        "error": "SECURITY hive does not match the SYSTEM hive (LSA key verification failed)",
    }
    with patch.object(analyzer, "_run_parser", AsyncMock(return_value=mismatched)):
        results = await analyzer._process_security_hive(SECURITY_HIVE, SYSTEM_HIVE, project_id=TEST_PROJECT_ID)
    assert results["lsa_key_verified"] is False
    analyzer.dpapi_manager.upsert_system_credential.assert_not_called()
