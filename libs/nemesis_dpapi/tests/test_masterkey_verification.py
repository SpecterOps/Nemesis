"""Masterkey plaintexts carry their provenance; only HMAC-checked ones are verified (audit findings #46 / #28).

- The domain backup (BBK) section is unwrapped and checked as the DC's BackupKey server does (MS-BKRP 3.1.4.1.4),
  which rejects a wrong key and tampering, but cannot authenticate the key: anyone with the backup *public* key
  can build a section that passes. Its plaintext is stored unverified.
- A plaintext decrypted from the MASTERKEY structure with a credential key (HMAC checked) is verified and replaces a
  different unverified plaintext. Every other disagreement keeps the stored plaintext and is reported.
"""

import base64
import hashlib
import json
import logging
import os
import struct
from uuid import UUID, uuid4

import pytest
from Crypto.Cipher import AES, DES3, PKCS1_v1_5
from Crypto.PublicKey import RSA
from impacket.dpapi import PRIVATE_KEY_BLOB, PVK_FILE_HDR, privatekeyblob_to_pkcs1
from nemesis_dpapi import DomainBackupKey, DpapiManager, MasterKey, MasterKeyType
from nemesis_dpapi.core import (
    BackupKeyRecoveryBlob,
    Blob,
    MasterKeyFile,
    PlaintextSource,
    unwrap_backup_key_recovery_blob,
)
from nemesis_dpapi.eventing import NewPlaintextMasterKeyEvent
from nemesis_dpapi.exceptions import MasterKeyDecryptionError, WriteOnceViolationError
from nemesis_dpapi.keys import CredKey, CredKeyHashType, MasterKeyEncryptionKey, Password
from nemesis_dpapi.masterkey_decryptor import MasterKeyDecryptorService
from nemesis_dpapi.validation import merge_masterkey

from tests.test_masterkey_merge import MASTERKEY_BYTES, MASTERKEY_GUID, RecordingObserver

PROJECT_A = UUID("00000000-0000-0000-0000-00000000000a")

# Committed test vectors (see test_core.py): masterkey_domain.bin is this user's, with this password
USER_SID = "S-1-5-21-3821320868-1508310791-3575676346-1103"
USER_PASSWORD = "Qwerty12345"
OLD_FORMAT_MASTERKEY = "old_format/ab998260-e99d-4871-8f4b-d922b2848ce6"
PROJECT = PROJECT_A
CHOSEN_KEY = b"\x41" * 64


def load_backup_key(read_file_text, name: str = "backupkey.json") -> DomainBackupKey:
    data = json.loads(read_file_text(name))
    guid = data.get("backup_key_guid") or data.get("domain_backupkey_guid")
    key = data.get("key") or data.get("domain_backupkey_b64")
    return DomainBackupKey(guid=UUID(guid), key_data=base64.b64decode(key))


def public_key(backup_key: DomainBackupKey) -> RSA.RsaKey:
    return privatekeyblob_to_pkcs1(PRIVATE_KEY_BLOB(backup_key.key_data[len(PVK_FILE_HDR()) :])).publickey()


def rpc_sid(sid: str) -> bytes:
    parts = sid.split("-")
    subs = [int(p) for p in parts[3:]]
    return bytes([1, len(subs)]) + int(parts[2]).to_bytes(6, "big") + struct.pack(f"<{len(subs)}I", *subs)


def access_check(version: int, sid: str, *, corrupt_hash: bool = False) -> bytes:
    """An MS-BKRP 2.2.2.3 (v2) / 2.2.2.4 (v3) AccessCheck structure."""
    block, hash_fn = (8, hashlib.sha1) if version == 2 else (16, hashlib.sha512)
    hash_len = hash_fn().digest_size
    body = struct.pack("<II", 1, 32) + os.urandom(32) + rpc_sid(sid)
    body += os.urandom(-(len(body) + hash_len) % block)
    digest = hash_fn(body).digest()
    if corrupt_hash:
        digest = bytes([digest[0] ^ 1]) + digest[1:]
    return body + digest


def forge_bbk(
    backup_key: DomainBackupKey,
    secret: bytes,
    *,
    version: int = 3,
    sid: str = USER_SID,
    payload: bytes | None = None,
    corrupt_hash: bool = False,
    header: bytes | None = None,
) -> BackupKeyRecoveryBlob:
    """Build a domain backup section with only the backup key's PUBLIC half, as an attacker would."""
    if version == 2:
        payload_key = DES3.adjust_key_parity(os.urandom(24)) + os.urandom(8)
        enc_secret = (header or struct.pack("<II", len(secret), 0x20)) + secret + payload_key
        cipher = DES3.new(payload_key[:24], DES3.MODE_CBC, iv=payload_key[24:])
    else:
        payload_key = os.urandom(32) + os.urandom(16)
        enc_secret = (header or struct.pack("<IIII", len(secret), 0x30, 0x6610, 0x800E)) + secret + payload_key
        cipher = AES.new(payload_key[:32], AES.MODE_CBC, iv=payload_key[32:])
    encrypted_secret = PKCS1_v1_5.new(public_key(backup_key)).encrypt(enc_secret)[::-1]
    if payload is None:
        payload = cipher.encrypt(access_check(version, sid, corrupt_hash=corrupt_hash))
    raw = (
        struct.pack("<III", version, len(encrypted_secret), len(payload))
        + backup_key.guid.bytes_le
        + encrypted_secret
        + payload
    )
    return BackupKeyRecoveryBlob.from_bytes(raw)


def domain_file(get_file_path, name: str = "masterkey_domain.bin") -> MasterKeyFile:
    return MasterKeyFile.from_file(get_file_path(name), masterkey_type=MasterKeyType.USER)


def with_bbk(masterkey_file: MasterKeyFile, bbk: BackupKeyRecoveryBlob) -> MasterKeyFile:
    return masterkey_file.model_copy(update={"domain_backup_key": bbk})


# --------------------------------------------------------------------------------------------------------------------
# MS-BKRP unwrapping
# --------------------------------------------------------------------------------------------------------------------


class TestGenuineBackupSections:
    def test_v3_section_unwraps_and_checks_out(self, get_file_path, read_file_text):
        masterkey_file = domain_file(get_file_path)
        recovered = unwrap_backup_key_recovery_blob(masterkey_file.domain_backup_key, load_backup_key(read_file_text))
        assert recovered.version == 3
        assert recovered.secret == MASTERKEY_BYTES
        assert recovered.sid == USER_SID

    def test_v2_section_unwraps_and_checks_out(self, get_file_path, read_file_text):
        masterkey_file = domain_file(get_file_path, OLD_FORMAT_MASTERKEY)
        backup_key = load_backup_key(read_file_text, "old_format/dpapi_domain_backupkey.json")
        recovered = unwrap_backup_key_recovery_blob(masterkey_file.domain_backup_key, backup_key)
        assert recovered.version == 2
        assert len(recovered.secret) == 64
        assert recovered.sid.startswith("S-1-5-21-")

    def test_decrypt_marks_the_plaintext_unverified(self, get_file_path, read_file_text):
        masterkey = domain_file(get_file_path).decrypt(load_backup_key(read_file_text))
        assert masterkey.plaintext_key == MASTERKEY_BYTES
        assert masterkey.plaintext_verified is False
        assert masterkey.plaintext_source == PlaintextSource.DOMAIN_BACKUP_KEY


class TestForgedOrTamperedBackupSections:
    @pytest.mark.parametrize("version", [2, 3])
    def test_garbage_access_check_is_rejected(self, read_file_text, version):
        backup_key = load_backup_key(read_file_text)
        bbk = forge_bbk(backup_key, CHOSEN_KEY, version=version, payload=os.urandom(144))
        with pytest.raises(MasterKeyDecryptionError):
            unwrap_backup_key_recovery_blob(bbk, backup_key)

    @pytest.mark.parametrize("version", [2, 3])
    def test_absent_access_check_is_rejected(self, read_file_text, version):
        backup_key = load_backup_key(read_file_text)
        bbk = forge_bbk(backup_key, CHOSEN_KEY, version=version, payload=b"")
        with pytest.raises(MasterKeyDecryptionError):
            unwrap_backup_key_recovery_blob(bbk, backup_key)

    @pytest.mark.parametrize("version", [2, 3])
    def test_access_check_hash_mismatch_is_rejected(self, read_file_text, version):
        backup_key = load_backup_key(read_file_text)
        bbk = forge_bbk(backup_key, CHOSEN_KEY, version=version, corrupt_hash=True)
        with pytest.raises(MasterKeyDecryptionError, match="hash mismatch"):
            unwrap_backup_key_recovery_blob(bbk, backup_key)

    def test_tampered_genuine_access_check_is_rejected(self, get_file_path, read_file_text):
        bbk = domain_file(get_file_path).domain_backup_key
        payload = bytearray(bbk.encrypted_payload)
        payload[-1] ^= 0x01
        tampered = BackupKeyRecoveryBlob.from_bytes(bbk.raw_bytes[: -len(payload)] + bytes(payload))
        with pytest.raises(MasterKeyDecryptionError):
            unwrap_backup_key_recovery_blob(tampered, load_backup_key(read_file_text))

    def test_tampered_genuine_encrypted_secret_is_rejected(self, get_file_path, read_file_text):
        bbk = domain_file(get_file_path).domain_backup_key
        raw = bytearray(bbk.raw_bytes)
        raw[28 + 10] ^= 0x01  # inside EncryptedSecret
        with pytest.raises(MasterKeyDecryptionError):
            unwrap_backup_key_recovery_blob(
                BackupKeyRecoveryBlob.from_bytes(bytes(raw)), load_backup_key(read_file_text)
            )

    def test_wrong_backup_key_is_rejected(self, get_file_path, read_file_text):
        # The old_format backup key is a different domain's key
        other_key = load_backup_key(read_file_text, "old_format/dpapi_domain_backupkey.json")
        with pytest.raises(MasterKeyDecryptionError):
            unwrap_backup_key_recovery_blob(domain_file(get_file_path).domain_backup_key, other_key)

    def test_wrong_secret_length_is_rejected(self, read_file_text):
        backup_key = load_backup_key(read_file_text)
        with pytest.raises(MasterKeyDecryptionError, match="secret length"):
            unwrap_backup_key_recovery_blob(forge_bbk(backup_key, b"\x41" * 32), backup_key)

    def test_v3_header_with_wrong_algorithms_is_rejected(self, read_file_text):
        backup_key = load_backup_key(read_file_text)
        header = struct.pack("<IIII", 64, 0x30, 0x6603, 0x800E)  # 3DES instead of AES-256
        with pytest.raises(MasterKeyDecryptionError, match="not a valid MS-BKRP structure"):
            unwrap_backup_key_recovery_blob(forge_bbk(backup_key, CHOSEN_KEY, header=header), backup_key)

    def test_legacy_serverwrap_version_is_rejected(self, get_file_path, read_file_text):
        bbk = domain_file(get_file_path).domain_backup_key
        legacy = BackupKeyRecoveryBlob.from_bytes(struct.pack("<I", 1) + bbk.raw_bytes[4:])
        with pytest.raises(MasterKeyDecryptionError, match="version 1"):
            unwrap_backup_key_recovery_blob(legacy, load_backup_key(read_file_text))

    def test_truncated_encrypted_secret_is_a_decryption_error(self, get_file_path, read_file_text):
        bbk = domain_file(get_file_path).domain_backup_key
        short = bbk.encrypted_master_key[:-1]
        raw = (
            struct.pack("<III", bbk.version, len(short), len(bbk.encrypted_payload))
            + bbk.raw_bytes[12:28]
            + short
            + bbk.encrypted_payload
        )
        with pytest.raises(MasterKeyDecryptionError):
            unwrap_backup_key_recovery_blob(BackupKeyRecoveryBlob.from_bytes(raw), load_backup_key(read_file_text))

    @pytest.mark.parametrize("version", [2, 3])
    def test_fully_forged_section_passes_but_stays_unverified(self, get_file_path, read_file_text, version):
        """The limitation: with a well-formed AccessCheck a forgery is indistinguishable, so it is never trusted."""
        backup_key = load_backup_key(read_file_text)
        forged_file = with_bbk(domain_file(get_file_path), forge_bbk(backup_key, CHOSEN_KEY, version=version))
        masterkey = forged_file.decrypt(backup_key)
        assert masterkey.plaintext_key == CHOSEN_KEY
        assert masterkey.plaintext_verified is False


# --------------------------------------------------------------------------------------------------------------------
# Provenance on the model
# --------------------------------------------------------------------------------------------------------------------


class TestPlaintextProvenance:
    def test_unverifiable_source_cannot_be_marked_verified(self):
        with pytest.raises(ValueError, match="cannot be marked verified"):
            MasterKey(
                guid=uuid4(),
                masterkey_type=MasterKeyType.UNKNOWN,
                plaintext_key=CHOSEN_KEY,
                plaintext_verified=True,
                plaintext_source=PlaintextSource.LSASS,
            )

    def test_provenance_requires_a_plaintext(self):
        with pytest.raises(ValueError, match="require a plaintext"):
            MasterKey(guid=uuid4(), masterkey_type=MasterKeyType.UNKNOWN, plaintext_source=PlaintextSource.LSASS)

    def test_credential_decryption_is_verified(self, get_file_path):
        masterkey_file = domain_file(get_file_path)
        encrypted = MasterKey(
            guid=masterkey_file.masterkey_guid,
            masterkey_type=MasterKeyType.USER,
            encrypted_key_usercred=masterkey_file.master_key,
        )
        decrypted = encrypted.decrypt(user_key())
        assert decrypted.plaintext_key == MASTERKEY_BYTES
        assert decrypted.plaintext_verified is True
        assert decrypted.plaintext_source == PlaintextSource.CREDENTIAL

    def test_wrong_credential_fails_instead_of_returning_garbage(self, get_file_path):
        masterkey_file = domain_file(get_file_path)
        encrypted = MasterKey(
            guid=masterkey_file.masterkey_guid,
            masterkey_type=MasterKeyType.USER,
            encrypted_key_usercred=masterkey_file.master_key,
        )
        wrong = MasterKeyEncryptionKey.from_cred_key(
            CredKey.from_password("not-the-password", CredKeyHashType.PBKDF2, USER_SID), USER_SID
        )
        with pytest.raises(MasterKeyDecryptionError):
            encrypted.decrypt(wrong)


def user_key() -> MasterKeyEncryptionKey:
    cred_key = CredKey.from_password(USER_PASSWORD, CredKeyHashType.PBKDF2, USER_SID)
    return MasterKeyEncryptionKey.from_cred_key(cred_key, USER_SID)


# --------------------------------------------------------------------------------------------------------------------
# Conflict resolution
# --------------------------------------------------------------------------------------------------------------------


def record(plaintext: bytes, source: PlaintextSource, verified: bool = False, **kwargs) -> MasterKey:
    return MasterKey(
        guid=MASTERKEY_GUID,
        masterkey_type=MasterKeyType.UNKNOWN,
        plaintext_key=plaintext,
        plaintext_source=source,
        plaintext_verified=verified,
        **kwargs,
    )


class TestResolvePlaintext:
    def test_verified_replaces_different_unverified(self):
        merged, conflicts, conflict = merge_masterkey(
            record(CHOSEN_KEY, PlaintextSource.DOMAIN_BACKUP_KEY),
            record(MASTERKEY_BYTES, PlaintextSource.CREDENTIAL, verified=True),
        )
        assert conflicts == []
        assert conflict is not None and conflict.replaced
        assert merged.plaintext_key == MASTERKEY_BYTES
        assert merged.plaintext_verified
        assert merged.plaintext_source == PlaintextSource.CREDENTIAL
        assert conflict.describe()["resolution"] == "replaced_with_verified"
        assert MASTERKEY_BYTES.hex() not in json.dumps(conflict.describe())

    def test_unverified_never_replaces_verified(self):
        merged, conflicts, conflict = merge_masterkey(
            record(MASTERKEY_BYTES, PlaintextSource.DPAPI_SYSTEM, verified=True),
            record(CHOSEN_KEY, PlaintextSource.LSASS),
        )
        assert conflicts == ["plaintext_key"]
        assert conflict is not None and not conflict.replaced
        assert merged.plaintext_key == MASTERKEY_BYTES

    def test_two_different_unverified_keep_the_first(self):
        merged, conflicts, conflict = merge_masterkey(
            record(CHOSEN_KEY, PlaintextSource.DOMAIN_BACKUP_KEY), record(MASTERKEY_BYTES, PlaintextSource.LSASS)
        )
        assert conflicts == ["plaintext_key"]
        assert conflict.existing_source == PlaintextSource.DOMAIN_BACKUP_KEY
        assert conflict.new_source == PlaintextSource.LSASS
        assert merged.plaintext_key == CHOSEN_KEY

    def test_two_different_verified_keep_the_first(self):
        _, conflicts, conflict = merge_masterkey(
            record(MASTERKEY_BYTES, PlaintextSource.CREDENTIAL, verified=True),
            record(CHOSEN_KEY, PlaintextSource.DPAPI_SYSTEM, verified=True),
        )
        assert conflicts == ["plaintext_key"]
        assert not conflict.replaced

    def test_same_key_verified_later_is_promoted(self):
        merged, conflicts, conflict = merge_masterkey(
            record(MASTERKEY_BYTES, PlaintextSource.LSASS),
            record(MASTERKEY_BYTES, PlaintextSource.CREDENTIAL, verified=True),
        )
        assert (conflicts, conflict) == ([], None)
        assert merged.plaintext_verified
        assert merged.plaintext_source == PlaintextSource.CREDENTIAL

    def test_same_key_unverified_later_keeps_verification(self):
        merged, conflicts, conflict = merge_masterkey(
            record(MASTERKEY_BYTES, PlaintextSource.CREDENTIAL, verified=True),
            record(MASTERKEY_BYTES, PlaintextSource.LSASS),
        )
        assert (conflicts, conflict) == ([], None)
        assert merged.plaintext_verified
        assert merged.plaintext_source == PlaintextSource.CREDENTIAL

    def test_sha1_only_submission_is_filled_by_matching_plaintext(self):
        sha1_only = MasterKey(
            guid=MASTERKEY_GUID,
            masterkey_type=MasterKeyType.UNKNOWN,
            plaintext_key_sha1=hashlib.sha1(MASTERKEY_BYTES).digest(),
            plaintext_source=PlaintextSource.SUBMITTED,
        )
        merged, conflicts, _ = merge_masterkey(sha1_only, record(MASTERKEY_BYTES, PlaintextSource.CREDENTIAL, True))
        assert conflicts == []
        assert merged.plaintext_key == MASTERKEY_BYTES
        assert merged.plaintext_verified


@pytest.mark.asyncio
async def test_manager_replaces_forged_plaintext_with_verified_one_and_logs_it(caplog, blob_without_entropy):
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        observer = RecordingObserver()
        await manager.subscribe(observer)
        await manager.upsert_masterkey(record(CHOSEN_KEY, PlaintextSource.DOMAIN_BACKUP_KEY), project_id=PROJECT)

        with caplog.at_level(logging.ERROR, logger="nemesis_dpapi.manager"):
            await manager.upsert_masterkey(
                record(MASTERKEY_BYTES, PlaintextSource.CREDENTIAL, verified=True), project_id=PROJECT
            )

        stored = (await manager.get_masterkeys(guid=MASTERKEY_GUID, project_id=PROJECT))[0]
        assert stored.plaintext_key == MASTERKEY_BYTES and stored.plaintext_verified
        assert await manager.decrypt_blob(Blob.from_bytes(blob_without_entropy), project_id=PROJECT)
        # The new key is announced again so data that failed with the forged key is retried
        assert [type(e) for e in observer.events] == [NewPlaintextMasterKeyEvent, NewPlaintextMasterKeyEvent]
        messages = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
        assert any("domain_backup_key" in m and "credential" in m and "replaced_with_verified" in m for m in messages)
        assert not any(MASTERKEY_BYTES.hex() in m or CHOSEN_KEY.hex() in m for m in messages)


@pytest.mark.asyncio
async def test_manager_keeps_verified_plaintext_and_reports_conflict(caplog):
    async with DpapiManager(storage_backend="memory", auto_decrypt=False) as manager:
        await manager.upsert_masterkey(
            record(MASTERKEY_BYTES, PlaintextSource.CREDENTIAL, verified=True), project_id=PROJECT
        )
        with caplog.at_level(logging.ERROR, logger="nemesis_dpapi.manager"):
            with pytest.raises(WriteOnceViolationError) as exc_info:
                await manager.upsert_masterkey(record(CHOSEN_KEY, PlaintextSource.LSASS), project_id=PROJECT)

        assert exc_info.value.plaintext_conflict.existing_verified is True
        assert exc_info.value.plaintext_conflict.new_source == PlaintextSource.LSASS
        assert any("kept_existing" in r.getMessage() for r in caplog.records)
        stored = (await manager.get_masterkeys(guid=MASTERKEY_GUID, project_id=PROJECT))[0]
        assert stored.plaintext_key == MASTERKEY_BYTES


@pytest.mark.asyncio
async def test_forged_backup_section_is_overridden_by_the_users_password(
    get_file_path, read_file_text, blob_without_entropy
):
    """End to end: a planted masterkey file (real MASTERKEY, forged BBK) is decrypted with the backup key first;
    the user's password then verifies the real key, which replaces the forged one."""
    backup_key = load_backup_key(read_file_text)
    planted = with_bbk(domain_file(get_file_path), forge_bbk(backup_key, CHOSEN_KEY))
    async with DpapiManager(storage_backend="memory", auto_decrypt=True) as manager:
        await manager.upsert_domain_backup_key(backup_key, project_id=PROJECT)
        await manager.upsert_masterkey(
            MasterKey(
                guid=planted.masterkey_guid,
                masterkey_type=MasterKeyType.USER,
                encrypted_key_usercred=planted.master_key,
                encrypted_key_backup=planted.domain_backup_key.raw_bytes,
                backup_key_guid=planted.domain_backup_key.guid_key,
            ),
            project_id=PROJECT,
        )
        stored = (await manager.get_masterkeys(guid=MASTERKEY_GUID, project_id=PROJECT))[0]
        assert stored.plaintext_key == CHOSEN_KEY and not stored.plaintext_verified

        service = MasterKeyDecryptorService(manager)
        mk_keys = service._generate_mk_encryption_keys(Password(value=USER_PASSWORD), USER_SID)
        await service._decrypt_masterkeys_background(mk_keys, Password, PROJECT)

        stored = (await manager.get_masterkeys(guid=MASTERKEY_GUID, project_id=PROJECT))[0]
        assert stored.plaintext_key == MASTERKEY_BYTES
        assert stored.plaintext_verified
        assert stored.plaintext_source == PlaintextSource.CREDENTIAL
        assert await manager.decrypt_blob(Blob.from_bytes(blob_without_entropy), project_id=PROJECT)
