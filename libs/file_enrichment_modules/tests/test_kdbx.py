"""KeePass database detection and header parsing for both KeePass 1.x (KDB) and 2.x (KDBX 3/4) files."""

import base64
import hashlib
import struct
import uuid
from unittest.mock import patch

import pytest
from file_enrichment_modules.kdbx import analyzer
from file_enrichment_modules.kdbx.analyzer import KDBXAnalyzer, keepass_format, parse_kdbx_file

from tests.harness import FileEnrichedFactory, ModuleTestHarness

SIG1 = struct.pack("<I", 0x9AA2D903)
AES_UUID = uuid.UUID("31c1f2e6-bf71-4350-be58-05216afc5aff").bytes
ARGON2D_UUID = uuid.UUID("ef636ddf-8c29-444b-91f7-a9a403e30a0c").bytes


def build_kdb(flags: int = 0x2, rounds: int = 50_000, payload: bytes = b"\x11" * 32) -> bytes:
    """A KeePass 1.x file: signatures, then the fixed 116-byte header, then the encrypted payload."""
    header = struct.pack("<II", flags, 0x00030004)
    header += b"\x01" * 16  # final random seed
    header += b"\x02" * 16  # encryption IV
    header += struct.pack("<II", 1, 2)  # groups, entries
    header += b"\x03" * 32  # contents hash
    header += b"\x04" * 32  # transform seed
    header += struct.pack("<I", rounds)
    return SIG1 + struct.pack("<I", 0xB54BFB65) + header + payload


def _kdbx3_field(field_id: int, data: bytes) -> bytes:
    return struct.pack("<BH", field_id, len(data)) + data


def build_kdbx3(rounds: int = 60_000) -> bytes:
    fields = [
        _kdbx3_field(2, AES_UUID),
        _kdbx3_field(3, struct.pack("<I", 1)),
        _kdbx3_field(4, b"\x05" * 32),
        _kdbx3_field(5, b"\x06" * 32),
        _kdbx3_field(6, struct.pack("<Q", rounds)),
        _kdbx3_field(7, b"\x07" * 16),
        _kdbx3_field(8, b"\x08" * 32),
        _kdbx3_field(9, b"\x09" * 32),
        _kdbx3_field(10, struct.pack("<I", 2)),
        _kdbx3_field(0, b"\r\n\r\n"),
    ]
    return SIG1 + struct.pack("<II", 0xB54BFB67, 0x00030001) + b"".join(fields) + b"\x0a" * 32


def _vardict_entry(value_type: int, name: str, value: bytes) -> bytes:
    encoded = name.encode()
    return struct.pack("<BI", value_type, len(encoded)) + encoded + struct.pack("<I", len(value)) + value


def build_kdbx4(
    iterations: tuple[int, bytes] = (0x05, struct.pack("<Q", 10)),
    memory: tuple[int, bytes] = (0x05, struct.pack("<Q", 64 * 1024 * 1024)),
    parallelism: tuple[int, bytes] = (0x04, struct.pack("<I", 2)),
) -> bytes:
    kdf = struct.pack("<H", 0x0100)
    kdf += _vardict_entry(0x42, "$UUID", ARGON2D_UUID)
    kdf += _vardict_entry(iterations[0], "I", iterations[1])
    kdf += _vardict_entry(memory[0], "M", memory[1])
    kdf += _vardict_entry(parallelism[0], "P", parallelism[1])
    kdf += _vardict_entry(0x04, "V", struct.pack("<I", 0x13))
    kdf += _vardict_entry(0x42, "S", b"\x0b" * 32)
    kdf += b"\x00"
    fields = b"".join(
        struct.pack("<BI", fid, len(data)) + data
        for fid, data in [
            (2, AES_UUID),
            (3, struct.pack("<I", 1)),
            (4, b"\x05" * 32),
            (7, b"\x07" * 16),
            (11, kdf),
            (0, b"\r\n\r\n"),
        ]
    )
    return SIG1 + struct.pack("<II", 0xB54BFB67, 0x00040000) + fields + b"\x0c" * 64


def write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


class TestKeepassFormat:
    def test_kdb_signature(self, tmp_path):
        assert keepass_format(write(tmp_path, "a.kdb", build_kdb())) == "kdb"

    def test_kdbx_signature(self, tmp_path):
        assert keepass_format(write(tmp_path, "a.kdbx", build_kdbx3())) == "kdbx"

    @pytest.mark.parametrize(
        "data",
        [b"", b"\x03\xd9\xa2\x9a", SIG1 + struct.pack("<I", 0xDEADBEEF), b"PK\x03\x04" + b"\0" * 100],
    )
    def test_other_files_rejected(self, tmp_path, data):
        assert keepass_format(write(tmp_path, "x.bin", data)) is None

    def test_missing_file(self, tmp_path):
        assert keepass_format(str(tmp_path / "missing")) is None


class TestParseKdb:
    def test_keepass1_header_and_hash(self, tmp_path):
        path = write(tmp_path, "vault.kdb", build_kdb())
        result = parse_kdbx_file(path)
        assert "error" not in result
        assert result["format"] == "KeePass 1.x (KDB)"
        assert (result["major_version"], result["minor_version"]) == (3, 4)
        assert result["encryption_algorithm"] == "AES-256"
        assert result["kdf_rounds"] == 50_000
        assert result["transform_seed"] == "04" * 32
        assert result["master_seed"] == "01" * 16
        # the 1.x branch of keepass2john produced the hash
        assert result["encryption_hash"].startswith("$keepass$*1*50000*0*")  # bare hash, no "<name>:" prefix (#139)

    def test_keepass1_twofish(self, tmp_path):
        result = parse_kdbx_file(write(tmp_path, "tf.kdb", build_kdb(flags=0x8)))
        assert result["encryption_algorithm"] == "Twofish"
        assert result["encryption_hash"].startswith("$keepass$*1*50000*1*")  # bare hash, no "<name>:" prefix (#139)

    def test_truncated_keepass1_header(self, tmp_path):
        result = parse_kdbx_file(write(tmp_path, "short.kdb", build_kdb()[:40]))
        assert "Truncated" in result["error"]
        assert result["encryption_hash"] is None

    def test_invalid_signature(self, tmp_path):
        result = parse_kdbx_file(write(tmp_path, "x.kdbx", b"not a keepass database"))
        assert result["error"] == "Invalid KDBX file signatures"


class TestParseKdbx:
    def test_kdbx3_header_and_hash(self, tmp_path):
        result = parse_kdbx_file(write(tmp_path, "v3.kdbx", build_kdbx3()))
        assert "error" not in result
        assert result["format"] == "KeePass 2.x (KDBX)"
        assert (result["major_version"], result["minor_version"]) == (3, 1)
        assert result["encryption_algorithm"] == "AES-256"
        assert result["compression_algorithm"] == "GZip"
        assert result["kdf_rounds"] == 60_000
        assert result["master_seed"] == "05" * 32
        assert result["encryption_hash"].startswith("$keepass$*2*60000*0*")  # bare hash, no "<name>:" prefix (#139)

    def test_kdbx4_argon2_header_and_hash(self, tmp_path):
        result = parse_kdbx_file(write(tmp_path, "v4.kdbx", build_kdbx4()))
        assert "error" not in result
        assert result["major_version"] == 4
        assert result["kdf_algorithm"] == "Argon2d"
        assert result["kdf_rounds"] == 10
        assert result["kdf_memory"] == 64 * 1024 * 1024
        assert result["kdf_parallelism"] == 2
        assert result["encryption_hash"].startswith("$keepass$*4*10*ef636ddf*")  # bare hash, no "<name>:" prefix (#139)


async def _should_process(tmp_path, data: bytes, magic_type: str, pass_path: bool) -> bool:
    harness = ModuleTestHarness()
    path = write(tmp_path, "db.bin", data)
    harness.register_file("kp", path, FileEnrichedFactory.create(file_name="db.bin", magic_type=magic_type))
    async with harness.create_module(KDBXAnalyzer) as module:
        return await module.should_process("kp", path if pass_path else None)


class TestKdbxAnalyzer:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("pass_path", [True, False])
    async def test_keepass1_selected(self, tmp_path, pass_path):
        magic = "Keepass password database 1.x KDB, 1 groups, 2 entries, 50000 key transformation rounds"
        assert await _should_process(tmp_path, build_kdb(), magic, pass_path) is True

    @pytest.mark.asyncio
    async def test_keepass1_selected_by_signature_despite_generic_magic(self, tmp_path):
        assert await _should_process(tmp_path, build_kdb(), "data", pass_path=True) is True

    @pytest.mark.asyncio
    @pytest.mark.parametrize("pass_path", [True, False])
    async def test_kdbx_selected(self, tmp_path, pass_path):
        assert await _should_process(tmp_path, build_kdbx4(), "Keepass password database 2.x KDBX", pass_path)

    @pytest.mark.asyncio
    @pytest.mark.parametrize("pass_path", [True, False])
    async def test_other_file_not_selected(self, tmp_path, pass_path):
        assert await _should_process(tmp_path, b"hello world", "ASCII text", pass_path) is False

    @pytest.mark.asyncio
    async def test_keepass_magic_with_wrong_signature_not_selected(self, tmp_path):
        magic = "Keepass password database 2.x KDBX"
        assert await _should_process(tmp_path, b"\0" * 64, magic, pass_path=True) is False

    @pytest.mark.asyncio
    async def test_keepass1_processed_into_finding(self, tmp_path):
        harness = ModuleTestHarness()
        path = write(tmp_path, "vault.kdb", build_kdb())
        harness.register_file("kp", path, FileEnrichedFactory.create(file_name="vault.kdb", magic_type="data"))
        async with harness.create_module(KDBXAnalyzer) as module:
            result = await module.process("kp", path)
        assert result is not None
        assert result.results["format"] == "KeePass 1.x (KDB)"
        [finding] = result.findings
        assert finding.finding_name == "encrypted_kdbx"
        assert finding.raw_data["encryption_hash"].startswith("$keepass$*1*")  # bare hash, no "<name>:" prefix (#139)
        assert "KeePass 1.x (KDB)" in finding.data[0].metadata["summary"]
        assert finding.raw_data["database_name"] == "vault"
        assert result.results["database_name"] == "vault"
        assert "**Database:** vault" in finding.data[0].metadata["summary"]


@pytest.mark.parametrize("build", [build_kdb, build_kdbx3, build_kdbx4])
def test_keepass2john_hashes_have_no_name_prefix(tmp_path, build):
    from file_enrichment_modules.kdbx import keepass2john

    hash_value = keepass2john.process_database(write(tmp_path, "My Vault.kdbx", build()))
    assert hash_value.startswith("$keepass$*")
    assert "My Vault" not in hash_value and "dbname" not in hash_value


def test_keepass2john_rejects_non_keepass(tmp_path):
    from file_enrichment_modules.kdbx import keepass2john

    assert keepass2john.process_database(write(tmp_path, "x.kdbx", b"\0" * 64)) is None


def test_signature_constants_match_keepass2john():
    from file_enrichment_modules.kdbx import keepass2john

    assert analyzer.KEEPASS_SIGNATURE_1 == keepass2john.FILE_SIGNATURE_OLD_1 == keepass2john.FILE_SIGNATURE_1
    assert analyzer.KDB_SIGNATURE_2 == keepass2john.FILE_SIGNATURE_OLD_2
    assert analyzer.KDBX_SIGNATURE_2 == keepass2john.FILE_SIGNATURE_2


KEY = bytes(range(32))


def _xml_keyfile(version: str, data: str) -> bytes:
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n<KeyFile>\n'
        f"\t<Meta><Version>{version}</Version></Meta>\n"
        f'\t<Key><Data Hash="0D6EB8C3">{data}</Data></Key>\n</KeyFile>\n'
    ).encode()


class TestXmlKeyfile:
    def test_version_1_base64_key(self, tmp_path):
        from file_enrichment_modules.kdbx import keepass2john

        path = tmp_path / "v1.keyx"
        path.write_bytes(_xml_keyfile("1.00", base64.b64encode(KEY).decode()))
        assert keepass2john.process_keyfile_v2(path) == "*1*64*" + KEY.hex()

    def test_version_2_hex_key_with_whitespace(self, tmp_path):
        from file_enrichment_modules.kdbx import keepass2john

        upper = KEY.hex().upper()
        spaced = "\n\t\t\t" + " ".join(upper[i : i + 8] for i in range(0, 64, 8)) + "\n\t\t"
        path = tmp_path / "v2.keyx"
        path.write_bytes(_xml_keyfile("2.0", spaced))
        assert keepass2john.process_keyfile_v2(path) == "*1*64*" + KEY.hex()

    @pytest.mark.parametrize(
        ("version", "data"),
        [("2.0", "ABCD"), ("2.0", "zz" * 32), ("1.00", base64.b64encode(b"short").decode()), ("1.00", "!!!")],
    )
    def test_broken_key_returns_none(self, tmp_path, version, data):
        from file_enrichment_modules.kdbx import keepass2john

        path = tmp_path / "broken.keyx"
        path.write_bytes(_xml_keyfile(version, data))
        assert keepass2john.process_keyfile_v2(path) is None

    @pytest.mark.parametrize(
        "content",
        [
            b'<?xml version="1.0"?><Other/>',
            b'<?xml version="1.0"?><KeyFile><Meta><Version>3.0</Version></Meta></KeyFile>',
            b'<?xml version="1.0"?><KeyFile><unclosed>',
        ],
    )
    def test_unrecognized_xml_is_hashed(self, tmp_path, content):
        from file_enrichment_modules.kdbx import keepass2john

        path = tmp_path / "other.xml"
        path.write_bytes(content)
        assert keepass2john.process_keyfile_v2(path) == "*1*64*" + hashlib.sha256(content).hexdigest()

    def test_entity_declarations_are_refused_not_expanded(self, tmp_path):
        """A keyfile from a target that declares entities (billion laughs) is not parsed: it is hashed like any other."""
        from file_enrichment_modules.kdbx import keepass2john

        content = (
            b'<?xml version="1.0"?><!DOCTYPE KeyFile [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>'
            b"<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data>&b;</Data></Key></KeyFile>"
        )
        path = tmp_path / "entities.keyx"
        path.write_bytes(content)
        assert keepass2john.process_keyfile_v2(path) == "*1*64*" + hashlib.sha256(content).hexdigest()


class TestKdfParameterTypes:
    """#68: KDF parameters with String/ByteArray variant types must not lose the encrypted_kdbx finding."""

    def test_non_integer_kdf_values_are_text(self, tmp_path):
        data = build_kdbx4(iterations=(0x18, b"ten"), memory=(0x42, b"\x01\x02"), parallelism=(0x08, b"\x01"))
        result = parse_kdbx_file(write(tmp_path, "odd.kdbx", data))
        assert result["kdf_rounds"] == b"ten".hex()  # unknown type 0x18: raw bytes, shown as hex
        assert result["kdf_memory"] == "0102"
        assert result["kdf_parallelism"] == "True"

    def test_string_variant_kdf_value(self, tmp_path):
        result = parse_kdbx_file(write(tmp_path, "s.kdbx", build_kdbx4(iterations=(0x0C, b"1000"))))
        assert result["kdf_rounds"] == "1000"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("rounds", "memory", "expected_rounds", "expected_memory"),
        [
            ("many", "ffffffff", "**KDF Rounds:** many", "**KDF Memory:** ffffffff bytes"),
            (600_000, 67_108_864, "**KDF Rounds:** 600,000", "**KDF Memory:** 67,108,864 bytes"),
        ],
    )
    async def test_finding_kept_with_non_integer_kdf_values(
        self, tmp_path, rounds, memory, expected_rounds, expected_memory
    ):
        harness = ModuleTestHarness()
        path = write(tmp_path, "odd.kdbx", build_kdbx4())
        harness.register_file("kp", path, FileEnrichedFactory.create(file_name="odd.kdbx", magic_type="data"))
        parsed = {
            "is_encrypted": True,
            "encryption_hash": "$keepass$*4*10*ef636ddf*00",
            "format": "KeePass 2.x (KDBX)",
            "kdf_rounds": rounds,
            "kdf_memory": memory,
        }
        async with harness.create_module(KDBXAnalyzer) as module:
            with patch.object(analyzer, "parse_kdbx_file", return_value=parsed):
                result = await module.process("kp", path)
        assert result is not None
        [finding] = result.findings
        assert finding.finding_name == "encrypted_kdbx"
        summary = finding.data[0].metadata["summary"]
        assert expected_rounds in summary
        assert expected_memory in summary

    @pytest.mark.parametrize(
        ("value", "expected"),
        [(10, 10), (True, "True"), (b"\x01\x02", "0102"), ("x", "x"), (None, None), (1.5, "1.5")],
    )
    def test_kdf_value_normalisation(self, value, expected):
        assert analyzer._kdf_value(value) == expected
