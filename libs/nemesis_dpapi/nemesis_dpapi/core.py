"""Core data types used in the DPAPI library"""

from __future__ import annotations

import json
import re
import struct
from enum import IntFlag, StrEnum
from hmac import compare_digest as hmac_compare
from pathlib import Path
from typing import TYPE_CHECKING, Self
from uuid import UUID

from common.settings import cached_settings
from Cryptodome.Cipher import AES, DES3, PKCS1_v1_5
from Cryptodome.Hash import SHA1, SHA512
from dpapick3 import blob as dpapick3_blob
from impacket.dpapi import (
    DPAPI_BLOB,
    PRIVATE_KEY_BLOB,
    PVK_FILE_HDR,
    privatekeyblob_to_pkcs1,
)
from impacket.dpapi import MasterKey as ImpacketMasterKey
from pydantic import BaseModel as PydanticBaseModel
from pydantic import ConfigDict, model_validator

from nemesis_dpapi.settings import DpapiSettings

from .exceptions import (
    BlobDecryptionError,
    BlobParsingError,
    InvalidBackupKeyError,
    MasterKeyDecryptionError,
    MasterKeyIterationCountError,
)

if TYPE_CHECKING:
    from .keys import DomainBackupKey, MasterKeyEncryptionKey

DEFAULT_BLOB_PROVIDER_GUID = UUID("DF9D8CD0-1501-11D1-8C7A-00C04FC297EB")

# Windows derives the masterkey encryption key with 4000-17400 rounds (Windows 10/11 use 8000). The count is read
# from the (untrusted) masterkey file and impacket derives in pure Python, so a huge count pins a CPU for hours.
_settings = cached_settings(DpapiSettings)
MAX_MASTERKEY_ITERATIONS = _settings.dpapi_max_masterkey_iterations

# Domain backup keys are 2048-bit RSA. Larger keys only make RSA key construction/decryption slower.
MAX_BACKUP_KEY_BITS = 8192

# MASTERKEY header: Version (4 bytes), Salt (16 bytes), MasterKeyIterationCount (4 bytes, little-endian)
_MASTERKEY_ITERATION_COUNT_OFFSET = 20


def masterkey_iteration_count(encrypted_key_usercred: bytes) -> int:
    """Return the key-derivation round count stored in an encrypted MASTERKEY structure."""
    if len(encrypted_key_usercred) < _MASTERKEY_ITERATION_COUNT_OFFSET + 4:
        raise MasterKeyDecryptionError("Encrypted masterkey is too short")
    return struct.unpack_from("<I", encrypted_key_usercred, _MASTERKEY_ITERATION_COUNT_OFFSET)[0]


def check_masterkey_iteration_count(encrypted_key_usercred: bytes, max_iterations: int | None = None) -> None:
    """Raise MasterKeyIterationCountError if the masterkey asks for more rounds than max_iterations."""
    limit = MAX_MASTERKEY_ITERATIONS if max_iterations is None else max_iterations
    count = masterkey_iteration_count(encrypted_key_usercred)
    if count > limit:
        raise MasterKeyIterationCountError(f"Masterkey iteration count {count} exceeds the limit of {limit}")


def decrypt_masterkey_bytes(encrypted_key_usercred: bytes, key: bytes, max_iterations: int | None = None) -> bytes:
    """Decrypt an encrypted MASTERKEY structure with a 20-byte masterkey encryption key.

    CPU cost is proportional to the stored iteration count, which is checked against max_iterations
    (default MAX_MASTERKEY_ITERATIONS) before any derivation starts.

    Raises:
        MasterKeyIterationCountError: If the iteration count exceeds the limit
        MasterKeyDecryptionError: If the key is wrong or the structure is malformed
    """
    check_masterkey_iteration_count(encrypted_key_usercred, max_iterations)
    try:
        plaintext = ImpacketMasterKey(encrypted_key_usercred).decrypt(key)
    except Exception as e:  # unknown algorithm IDs, truncated data, ...
        raise MasterKeyDecryptionError(f"Malformed masterkey: {type(e).__name__}: {e}") from e
    if not plaintext:
        raise MasterKeyDecryptionError("Decryption failed")
    return plaintext


def check_backup_key_size(private_key_blob) -> None:
    """Raise ValueError if an impacket PRIVATE_KEY_BLOB is larger than MAX_BACKUP_KEY_BITS."""
    bitlen = private_key_blob["rsapubkey"]["bitlen"]
    if bitlen > MAX_BACKUP_KEY_BITS:
        raise ValueError(f"RSA key size {bitlen} bits exceeds the limit of {MAX_BACKUP_KEY_BITS}")


# Pre-compiled regex patterns for MasterKeyType path matching
_PATTERN_SYSTEM_USER = re.compile(r"/windows/system32/microsoft/protect/s-1-5-18/user/", re.IGNORECASE)
_PATTERN_SYSTEM = re.compile(r"/windows/system32/microsoft/protect/s-1-5-18/", re.IGNORECASE)
_PATTERN_SERVICE_PROFILES = re.compile(r"/windows/serviceprofiles/(localservice|networkservice)/", re.IGNORECASE)
_PATTERN_USER_FULL = re.compile(
    r"/users/.+/appdata/roaming/microsoft/protect/s-1-5-21-[\d-]+/[0-9a-f-]+", re.IGNORECASE
)
_PATTERN_USER_FALLBACK = re.compile(r"/users/.+/appdata/roaming/microsoft/protect/", re.IGNORECASE)


class BaseModel(PydanticBaseModel):
    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
    )

    def to_json(self, **kwargs) -> str:
        """Serialize model to JSON string."""
        return self.model_dump_json(**kwargs)

    @classmethod
    def from_json(cls, data: str, **kwargs):
        """
        Deserialize a JSON string into a model instance.
        kwargs are passed to `json.loads`.
        """
        parsed = json.loads(data, **kwargs)
        return cls.model_validate(parsed)


class FlagMixin:
    def has_any(self: Self, flags: Self) -> bool:
        """True if *any* bit in `flags` is set in `self`."""
        return bool(self & flags)  # pyright: ignore[reportOperatorIssue]

    def has_all(self: Self, flags: Self) -> bool:
        """True if *all* bits in `flags` are set in `self`."""
        return (self & flags) == flags  # pyright: ignore[reportOperatorIssue]

    def enable(self: Self, flags: Self) -> Self:
        """Return self | flags."""
        return self | flags  # pyright: ignore[reportOperatorIssue]

    def disable(self: Self, flags: Self) -> Self:
        """Return self with `flags` cleared."""
        return self & ~flags  # pyright: ignore[reportOperatorIssue]


class MasterKeyPolicy(FlagMixin, IntFlag):
    """Policy bits for DPAPI masterkey."""

    NONE = 0x0  # No special policy
    LOCAL_BACKUP = 0x1  # Policy bit for local only (no DC) backup
    NO_BACKUP = 0x2  # Policy bit for NO backup (Win95)
    DPAPI_OWF = 0x4  # Use the DPAPI One way function of the password (SHA_1(pw))


class MasterKeyType(StrEnum):
    """Type of DPAPI masterkey, which determines the decryption method.

    This classification is based on the account type that generated the masterkey
    and determines which credentials or keys are needed for decryption.
    """

    UNKNOWN = "unknown"  # Masterkey type could not be determined from the file path
    USER = "user"  # User-level masterkey (domain or local user account) - decrypted with user password and/or domain backup key
    SYSTEM = "system"  # System-level masterkey (SYSTEM, LocalService, or NetworkService) - decrypted with DPAPI_SYSTEM machine key
    SYSTEM_USER = "system_user"  # Machine's DPAPI SYSTEM user masterkey - decrypted with DPAPI_SYSTEM user key

    @classmethod
    def from_path(cls, path: str | None) -> MasterKeyType:
        """Determine the user account type from a masterkey file path.

        Args:
            path: The file path to the masterkey file

        Returns:
            MasterKeyType based on the path pattern

        Examples:
            - /C:/Users/username/AppData/Roaming/Microsoft/Protect/S-1-5-21-.../{GUID} -> USER
            - /C:/Windows/System32/Microsoft/Protect/S-1-5-18/... -> SYSTEM
            - /C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/... -> SYSTEM_USER
            - /C:/Windows/ServiceProfiles/LocalService/... -> SYSTEM
            - /C:/Windows/ServiceProfiles/NetworkService/... -> SYSTEM
        """
        if not path:
            return cls.UNKNOWN

        # Check for SYSTEM account with User subdirectory (SYSTEM_USER)
        # Pattern: .../Windows/System32/Microsoft/Protect/S-1-5-18/User/...
        if _PATTERN_SYSTEM_USER.search(path):
            return cls.SYSTEM_USER

        # Check for SYSTEM account patterns (SYSTEM, LocalService, NetworkService)
        # Pattern: .../Windows/System32/Microsoft/Protect/S-1-5-18/...
        if _PATTERN_SYSTEM.search(path):
            return cls.SYSTEM

        # Check for LocalService or NetworkService in ServiceProfiles
        # Pattern: .../Windows/ServiceProfiles/(LocalService|NetworkService)/...
        if _PATTERN_SERVICE_PROFILES.search(path):
            return cls.SYSTEM

        # Check for user profiles with DPAPI protect directory
        # Pattern: .../Users/.../AppData/Roaming/Microsoft/Protect/S-1-5-21-.../...
        if _PATTERN_USER_FULL.search(path):
            return cls.USER

        # Fallback: Check for any user profile with Microsoft Protect
        if _PATTERN_USER_FALLBACK.search(path):
            return cls.USER

        # Default to UNKNOWN if we can't determine the type
        return cls.UNKNOWN


class PlaintextSource(StrEnum):
    """Where a masterkey's plaintext came from.

    Only plaintexts recovered by decrypting the MASTERKEY structure (whose HMAC is keyed with the credential-derived
    key) are authenticated; see ``MasterKey.plaintext_verified``.
    """

    CREDENTIAL = "credential"  # MASTERKEY decrypted with a user password / NTLM / SHA1 / PBKDF2 credential key
    DPAPI_SYSTEM = "dpapi_system"  # MASTERKEY decrypted with the DPAPI_SYSTEM machine or user key
    DOMAIN_BACKUP_KEY = "domain_backup_key"  # domain backup (BBK) section decrypted with the domain backup key
    LSASS = "lsass"  # plaintext read from an LSASS dump
    SUBMITTED = "submitted"  # GUID:key pair submitted through the API


VERIFIED_PLAINTEXT_SOURCES = frozenset({PlaintextSource.CREDENTIAL, PlaintextSource.DPAPI_SYSTEM})


class MasterKey(BaseModel):
    """Represents a DPAPI masterkey.

    Attributes:
        guid: Unique identifier for this masterkey.
        encrypted_key_user: Masterkey encrypted with the user's password-derived key.
        encrypted_key_backup: Masterkey encrypted with the domain backup key.
        backup_key_guid: GUID of the domain backup key used to encrypt this masterkey.
        plaintext_key: Decrypted masterkey data.
        plaintext_key_sha1: SHA1 hash of the plaintext masterkey. AKA the Master Key (MK) Encryption Key.
        masterkey_type: Type of user account this masterkey belongs to.
        plaintext_verified: True only if the plaintext came out of the MASTERKEY structure with its HMAC checked
            under a credential-derived key (user credential or DPAPI_SYSTEM). Plaintexts from the domain backup
            section, LSASS dumps or API submissions cannot be authenticated: anyone holding the domain backup
            *public* key can build a backup section that decrypts to a key of their choice.
        plaintext_source: Where the plaintext came from (see PlaintextSource).
    """

    guid: UUID
    masterkey_type: MasterKeyType
    encrypted_key_usercred: bytes | None = None
    encrypted_key_backup: bytes | None = None
    plaintext_key: bytes | None = None
    plaintext_key_sha1: bytes | None = None
    backup_key_guid: UUID | None = None
    plaintext_verified: bool = False
    plaintext_source: PlaintextSource | None = None

    @model_validator(mode="after")
    def check_plaintext_provenance(self) -> MasterKey:
        """A verified flag or a source only makes sense with a plaintext, and only some sources are verifiable."""
        if self.plaintext_key_sha1 is None and (self.plaintext_verified or self.plaintext_source is not None):
            raise ValueError("plaintext_verified/plaintext_source require a plaintext key")
        if self.plaintext_verified and self.plaintext_source not in VERIFIED_PLAINTEXT_SOURCES:
            raise ValueError(f"A plaintext from {self.plaintext_source} cannot be marked verified")
        return self

    @model_validator(mode="before")
    @classmethod
    def compute_plaintext_key_sha1(cls, data: dict) -> dict:
        """Auto-calculate plaintext_key_sha1 from plaintext_key if not provided, or validate if both are provided."""
        # Handle both dict and model instance inputs
        if isinstance(data, dict):
            plaintext_key = data.get("plaintext_key")
            plaintext_key_sha1 = data.get("plaintext_key_sha1")

            if plaintext_key is not None:
                expected_sha1 = SHA1.new(plaintext_key).digest()

                if plaintext_key_sha1 is None:
                    # Auto-calculate if not provided
                    data["plaintext_key_sha1"] = expected_sha1
                elif plaintext_key_sha1 != expected_sha1:
                    # Validate if both are provided
                    raise ValueError(
                        f"plaintext_key_sha1 does not match the SHA1 hash of plaintext_key. "
                        f"Expected: {expected_sha1.hex()}, Got: {plaintext_key_sha1.hex()}"
                    )

        return data

    @property
    def is_decrypted(self) -> bool:
        """Check if masterkey has been decrypted."""

        # We only need to check if the sha1 is there because there's a constraint
        # that if plaintext_key is set, plaintext_key_sha1 must also be set
        return self.plaintext_key_sha1 is not None

    def __str__(self) -> str:
        """Return a string representation of the MasterKey with all properties."""
        lines = [
            f"MasterKey({self.guid})",
            f"  guid: {self.guid}",
            f"  encrypted_key_usercred: {self.encrypted_key_usercred.hex() if self.encrypted_key_usercred else None}",
            f"  encrypted_key_backup: {self.encrypted_key_backup.hex() if self.encrypted_key_backup else None}",
            f"  plaintext_key: {self.plaintext_key.hex() if self.plaintext_key else None}",
            f"  plaintext_key_sha1: {self.plaintext_key_sha1.hex() if self.plaintext_key_sha1 else None}",
            f"  backup_key_guid: {self.backup_key_guid}",
            f"  masterkey_type: {self.masterkey_type.value}",
            f"  plaintext_verified: {self.plaintext_verified}",
            f"  plaintext_source: {self.plaintext_source}",
        ]
        return "\r\n".join(lines)

    def decrypt(
        self,
        master_key_encryption_key: MasterKeyEncryptionKey,
        source: PlaintextSource = PlaintextSource.CREDENTIAL,
    ) -> MasterKey:
        """Decrypt the master key using the provided master key encryption key.

        The MASTERKEY structure's HMAC (keyed with the encryption key) is checked, so the result is verified.

        This is CPU-bound (thousands of HMAC rounds) and blocks the caller; async code should use
        nemesis_dpapi.decryption_pool instead.

        Args:
            master_key_encryption_key: The 20-byte SHA1 hash used to decrypt the master key
            source: CREDENTIAL (user credential key) or DPAPI_SYSTEM

        Returns:
            A new, verified MasterKey instance with decrypted plaintext_key and plaintext_key_sha1

        Raises:
            ValueError: If encrypted_key_usercred is None
            MasterKeyIterationCountError: If the masterkey's iteration count exceeds MAX_MASTERKEY_ITERATIONS
            MasterKeyDecryptionError: If decryption fails
        """
        if self.encrypted_key_usercred is None:
            raise ValueError("No encrypted user credential key available for decryption")

        plaintext_mk = decrypt_masterkey_bytes(self.encrypted_key_usercred, master_key_encryption_key.key.value)
        return self.with_plaintext_key(plaintext_mk, source=source)

    def with_plaintext_key(self, plaintext_mk: bytes, *, source: PlaintextSource) -> MasterKey:
        """Return a copy of this masterkey with the given plaintext key (and its SHA1) filled in.

        The copy is marked verified when ``source`` is a verifiable source (an HMAC-checked MASTERKEY decryption);
        callers must only pass CREDENTIAL / DPAPI_SYSTEM for plaintexts that came out of ``decrypt_masterkey_bytes``.
        """
        plaintext_key_sha1 = SHA1.new(plaintext_mk).digest()

        return self.model_validate(
            self.model_dump()
            | {
                "plaintext_key": plaintext_mk,
                "plaintext_key_sha1": plaintext_key_sha1,
                "plaintext_verified": source in VERIFIED_PLAINTEXT_SOURCES,
                "plaintext_source": source,
            }
        )


class Blob(BaseModel):
    """Represents a DPAPI encrypted blob.

    Structure representation comes from parsing in SPCryptProtect and SPCryptUnprotect in crypt32p.cpp.
    """

    model_config = {"frozen": True}

    outerVersion: int
    provider_guid: UUID

    version: int
    masterkey_guid: UUID
    prompt_flags: int
    description: str
    encryption_algorithm_id: int
    encryption_algorithm_key_size: int
    encryption_key: bytes
    encryption_salt: bytes
    mac_algorithm_id: int
    mac_algorithm_key_size: int
    mac_key: bytes
    encrypted_data: bytes
    mac: bytes  # MAC signature. Includes all data from the beginning of the structure through encrypted_data

    # Raw bytes of the entire blob
    raw_bytes: bytes

    @classmethod
    def from_file(cls, file_path: str | Path) -> Blob:
        """Parse a DPAPI blob from a file path.

        Args:
            file_path: Path to the blob file

        Returns:
            Blob instance with parsed data

        Raises:
            ValueError: If blob format is invalid
            FileNotFoundError: If file doesn't exist
        """
        file_path = Path(file_path)

        if not file_path.exists():
            raise FileNotFoundError(f"Blob file not found: {file_path}")

        with open(file_path, "rb") as f:
            data = f.read()

        return cls.from_bytes(data)

    @classmethod
    def from_bytes(cls, data: bytes) -> Blob:
        """Parse a DPAPI blob from raw bytes.

        Args:
            data: Raw blob bytes

        Returns:
            Blob instance with parsed data

        Raises:
            ValueError: If blob format is invalid
        """

        def _parse_guid(data: bytes) -> UUID:
            # '<' = little-endian for first 3 fields, '>' = big-endian for last field
            data1, data2, data3 = struct.unpack("<IHH", data[:8])
            data4 = data[8:16]  # Keep as bytes (big-endian)

            return UUID(f"{data1:08x}-{data2:04x}-{data3:04x}-{data4[0]:02x}{data4[1]:02x}-{data4[2:].hex()}")

        try:
            dpapi_blob = DPAPI_BLOB(data)
        except Exception as e:
            raise BlobParsingError(f"Failed to parse DPAPI blob: {e}") from e

        # Convert impacket DPAPI_BLOB fields to our Blob class fields
        # Parse Windows GUIDs from bytes to UUID
        masterkey_guid_bytes = dpapi_blob["GuidMasterKey"]
        masterkey_guid = _parse_guid(masterkey_guid_bytes)

        provider_guid_bytes = dpapi_blob["GuidCredential"]
        provider_guid = _parse_guid(provider_guid_bytes)

        # Validate versions are both 1
        if dpapi_blob["Version"] != 1:
            raise BlobParsingError(f"Invalid outer version: {dpapi_blob['Version']}")
        if dpapi_blob["MasterKeyVersion"] != 1:
            raise BlobParsingError(f"Invalid master key version: {dpapi_blob['MasterKeyVersion']}")

        # Validate the provider GUID is DF9D8CD0-1501-11D1-8C7A-00C04FC297EB
        if provider_guid != DEFAULT_BLOB_PROVIDER_GUID:
            raise BlobParsingError(f"Invalid provider GUID: {provider_guid}")

        description = ""
        if dpapi_blob["Description"]:
            description = dpapi_blob["Description"].decode("utf-16le", errors="ignore").rstrip("\x00")

        return cls(
            outerVersion=dpapi_blob["Version"],
            provider_guid=provider_guid,
            version=dpapi_blob["MasterKeyVersion"],
            masterkey_guid=masterkey_guid,
            prompt_flags=dpapi_blob["Flags"],
            description=description,
            encryption_algorithm_id=dpapi_blob["CryptAlgo"],
            encryption_algorithm_key_size=dpapi_blob["CryptAlgoLen"],
            # Yes, this is intended. Impacket incorrectly parses the salt
            # as the encryption key. The encryption key field comes first,
            # then the salt
            encryption_key=dpapi_blob["HMacKey"],
            encryption_salt=dpapi_blob["Salt"],
            mac_algorithm_id=dpapi_blob["HashAlgo"],
            mac_algorithm_key_size=dpapi_blob["HashAlgoLen"],
            mac_key=dpapi_blob["HMac"],
            encrypted_data=dpapi_blob["Data"],
            mac=dpapi_blob["Sign"],
            raw_bytes=data,
        )

    def decrypt(self, masterkey: MasterKey, entropy: bytes | None = None) -> bytes:
        """Decrypt the blob using the provided master key.

        Args:
            masterkey: The decrypted MasterKey instance to use for decryption
            entropy: Optional entropy data used during encryption/decryption

        Returns:
            Decrypted blob data as bytes

        Raises:
            ValueError: If masterkey is not decrypted or decryption fails
        """
        if not masterkey.is_decrypted:
            raise ValueError("Master key must be decrypted before use")

        blob_dpapick = dpapick3_blob.DPAPIBlob(self.raw_bytes)

        if not blob_dpapick.decrypt(masterkey.plaintext_key_sha1, entropy):
            raise BlobDecryptionError(f"Failed to decrypt blob with provided master key: {masterkey.guid}")

        if not blob_dpapick.cleartext:
            raise Exception("Decryption succeeded but no cleartext available")

        return blob_dpapick.cleartext


class BackupKeyRecoveryBlob(BaseModel):
    """Represents a BACKUPKEY_RECOVERY_BLOB structure.

    Used for domain backup key recovery operations in DPAPI.
    """

    model_config = {"frozen": True}

    raw_bytes: bytes

    version: int
    cb_encrypted_master_key: int
    cb_encrypted_payload: int
    guid_key: UUID
    encrypted_master_key: bytes
    encrypted_payload: bytes

    def __str__(self) -> str:
        """Return a string representation of the BackupKeyRecoveryBlob with all properties."""
        lines = [
            "BackupKeyRecoveryBlob()",
            f"  version: {self.version}",
            f"  cb_encrypted_master_key: {self.cb_encrypted_master_key}",
            f"  cb_encrypted_payload: {self.cb_encrypted_payload}",
            f"  guid_key: {self.guid_key}",
            f"  encrypted_master_key: {self.encrypted_master_key.hex()}",
            f"  encrypted_payload: {self.encrypted_payload.hex()}",
        ]
        return "\n".join(lines)

    @classmethod
    def from_file(cls, file_path: str | Path) -> BackupKeyRecoveryBlob:
        """Parse a BACKUPKEY_RECOVERY_BLOB from a file path.

        Args:
            file_path: Path to the BACKUPKEY_RECOVERY_BLOB file

        Returns:
            BackupKeyRecoveryBlob instance with parsed data

        Raises:
            ValueError: If format is invalid
            FileNotFoundError: If file doesn't exist
        """
        file_path = Path(file_path)

        if not file_path.exists():
            raise FileNotFoundError(f"Blob file not found: {file_path}")

        with open(file_path, "rb") as f:
            data = f.read()

        return cls.from_bytes(data)

    @classmethod
    def from_bytes(cls, data: bytes) -> BackupKeyRecoveryBlob:
        """Parse a BACKUPKEY_RECOVERY_BLOB from bytes.

        Args:
            data: Raw bytes containing the BACKUPKEY_RECOVERY_BLOB structure

        Returns:
            BackupKeyRecoveryBlob instance with parsed data

        Raises:
            ValueError: If the data format is not a valid BACKUPKEY_RECOVERY_BLOB structure
        """
        if len(data) < 28:  # Minimum size: 4 + 4 + 4 + 16
            raise ValueError(f"Data too short for BACKUPKEY_RECOVERY_BLOB: {len(data)} bytes")

        # Parse header: DWORD version, DWORD cbEncryptedMasterKey, DWORD cbEncryptedPayload
        blob_header = struct.unpack("<III", data[:12])
        version = blob_header[0]
        cb_encrypted_master_key = blob_header[1]
        cb_encrypted_payload = blob_header[2]

        # Validate version (typically 2 for BACKUPKEY_RECOVERY_BLOB)
        if version not in (1, 2, 3):
            raise ValueError(f"Unexpected BACKUPKEY_RECOVERY_BLOB version: {version}")

        # Validate data sizes are reasonable
        if cb_encrypted_master_key > len(data) or cb_encrypted_payload > len(data):
            raise ValueError(
                f"Invalid sizes: cb_encrypted_master_key={cb_encrypted_master_key}, "
                f"cb_encrypted_payload={cb_encrypted_payload}, data_len={len(data)}"
            )

        # Validate total size matches expected size
        expected_size = 28 + cb_encrypted_master_key + cb_encrypted_payload
        if len(data) < expected_size:
            raise ValueError(f"Data too short: expected {expected_size} bytes, got {len(data)} bytes")

        # Parse GUID (16 bytes starting at offset 12)
        guid_bytes = data[12:28]
        data1, data2, data3 = struct.unpack("<IHH", guid_bytes[:8])
        data4 = guid_bytes[8:16]
        guid_key = UUID(f"{data1:08x}-{data2:04x}-{data3:04x}-{data4[0]:02x}{data4[1]:02x}-{data4[2:].hex()}")

        # Extract encrypted master key and payload
        offset_emk = 28
        encrypted_master_key = data[offset_emk : offset_emk + cb_encrypted_master_key]
        offset_ep = offset_emk + cb_encrypted_master_key
        encrypted_payload = data[offset_ep : offset_ep + cb_encrypted_payload]

        # Validate we got the expected amount of data
        if len(encrypted_master_key) != cb_encrypted_master_key:
            raise ValueError(
                f"Encrypted master key size mismatch: expected {cb_encrypted_master_key}, "
                f"got {len(encrypted_master_key)}"
            )
        if len(encrypted_payload) != cb_encrypted_payload:
            raise ValueError(
                f"Encrypted payload size mismatch: expected {cb_encrypted_payload}, got {len(encrypted_payload)}"
            )

        return cls(
            raw_bytes=data,
            version=version,
            cb_encrypted_master_key=cb_encrypted_master_key,
            cb_encrypted_payload=cb_encrypted_payload,
            guid_key=guid_key,
            encrypted_master_key=encrypted_master_key,
            encrypted_payload=encrypted_payload,
        )


class MasterKeyFile(BaseModel):
    """Represents a DPAPI masterkey file structure.

    Based on the Windows MASTERKEY_STORED structure, this class can parse
    masterkey files from disk and extract the various key components.
    """

    version: int
    modified: bool
    file_path: None
    masterkey_guid: UUID
    policy: MasterKeyPolicy
    masterkey_type: MasterKeyType

    # Masterkey data (pbMK)
    master_key: bytes | None = None

    # Local key data (pbLK), a randomized key protected by a key derived from the user and system components of the DPAPI_SYSTEM secret
    local_key: bytes | None = None

    # Backup key data (pbBK), a structure protected by the Local Key that specifies the ID of the credential in CREDHIST needed to decrypt the masterkey.
    backup_key: bytes | None = None

    # Domain backup key ("DC recovery key" in MS parlance) protected masterkey data (pbBBK - backup backup key?).
    domain_backup_key: BackupKeyRecoveryBlob | None = None

    # Raw bytes of the entire master key file
    raw_bytes: bytes

    def __str__(self) -> str:
        """Return a string representation of the MasterKeyFile with all properties."""
        # Interpret policy flags
        policy_str = str(self.policy.name) if self.policy else "NONE"
        if self.policy and self.policy != MasterKeyPolicy.NONE:
            flags = []
            if self.policy.has_any(MasterKeyPolicy.LOCAL_BACKUP):
                flags.append("LOCAL_BACKUP")
            if self.policy.has_any(MasterKeyPolicy.NO_BACKUP):
                flags.append("NO_BACKUP")
            if self.policy.has_any(MasterKeyPolicy.DPAPI_OWF):
                flags.append("DPAPI_OWF")
            policy_str = " | ".join(flags) if flags else "NONE"

        lines = [
            "MasterKeyFile()",
            f"  version: {self.version}",
            f"  modified: {self.modified}",
            f"  file_path: {self.file_path}",
            f"  masterkey_guid: {self.masterkey_guid}",
            f"  policy: {self.policy} ({policy_str})\n",
            f"  masterkey_type: {self.masterkey_type.value}\n",
            f"master_key: {self.master_key.hex() if self.master_key else None}\n",
            f"local_key: {self.local_key.hex() if self.local_key else None}\n",
            f"backup_key: {self.backup_key.hex() if self.backup_key else None}\n",
            f"domain_backup_key: {self.domain_backup_key}",
        ]
        return "\n".join(lines)

    @classmethod
    def from_file(cls, file_path: str | Path, masterkey_type: MasterKeyType = MasterKeyType.UNKNOWN) -> MasterKeyFile:
        """Parse a masterkey file from disk.

        Args:
            file_path: Path to the masterkey file
            masterkey_type: Type of user account this masterkey belongs to (default: UNKNOWN)

        Returns:
            MasterKeyFile instance with parsed data

        Raises:
            ValueError: If file format is invalid
            FileNotFoundError: If file doesn't exist
        """
        file_path = Path(file_path)

        if not file_path.exists():
            raise FileNotFoundError(f"Masterkey file not found: {file_path}")

        with open(file_path, "rb") as f:
            data = f.read()

        return cls.from_bytes(data, masterkey_type=masterkey_type)

    @classmethod
    def from_bytes(cls, data: bytes, masterkey_type: MasterKeyType = MasterKeyType.UNKNOWN) -> MasterKeyFile:
        """Parse a masterkey from raw bytes.

        Args:
            data: Raw masterkey file bytes
            masterkey_type: Type of user account this masterkey belongs to (default: UNKNOWN)

        Returns:
            MasterKeyFile instance with parsed data

        Raises:
            ValueError: If file format is invalid
        """
        if len(data) < 44:  # Minimum size for MASTERKEY_STORED_ON_DISK header
            raise ValueError("File too small to contain valid masterkey data")

        # Parse the on-disk structure
        # struct format: DWORD dwVersion, BOOL fModified, DWORD szFilePath,
        #                WCHAR wszguidMasterKey[40], DWORD dwPolicy,
        #                DWORD cbMK, DWORD pbMK, DWORD cbLK, DWORD pbLK,
        #                DWORD cbBK, DWORD pbBK, DWORD cbBBK, DWORD pbBBK

        header_format = "<III80sIIIIIIIII"  # 80 bytes for WCHAR[40] (40 * 2)
        header_size = struct.calcsize(header_format)

        if len(data) < header_size:
            raise ValueError("File too small to contain complete header")

        header = struct.unpack(header_format, data[:header_size])

        version = header[0]
        if version != 2:
            raise ValueError(f"Unsupported masterkey file version: {version}")

        if header[1] not in (0, 1):
            raise ValueError(f"Invalid fModified value: {header[1]}")

        modified = bool(header[1])

        # Skip szFilePath (header[2]) - invalid on disk
        guid_bytes = header[3]
        policy = header[4]
        cb_mk = header[5]
        # Skip pbMK offset (header[6]) - invalid on disk
        cb_lk = header[7]
        # Skip pbLK offset (header[8]) - invalid on disk
        cb_bk = header[9]
        # Skip pbBK offset (header[10]) - invalid on disk
        cb_bbk = header[11]
        # Skip pbBBK offset (header[12]) - invalid on disk

        # Extract GUID string (null-terminated wide string) and convert to UUID
        guid_str = guid_bytes.decode("utf-16le").rstrip("\x00")
        guid = UUID(guid_str)

        # Validate total size
        total_key_size = cb_mk + cb_lk + cb_bk + cb_bbk
        if len(data) < header_size + total_key_size:
            raise ValueError("File size doesn't match expected key data size")

        # Extract key data sequentially after header
        offset = header_size

        master_key = None
        if cb_mk > 0:
            master_key = data[offset : offset + cb_mk]
            offset += cb_mk

        local_key = None
        if cb_lk > 0:
            local_key = data[offset : offset + cb_lk]
            offset += cb_lk

        backup_key = None
        if cb_bk > 0:
            backup_key = data[offset : offset + cb_bk]
            offset += cb_bk

        backup_dc_key = None
        if cb_bbk > 0:
            backup_dc_key_bytes = data[offset : offset + cb_bbk]
            backup_dc_key = BackupKeyRecoveryBlob.from_bytes(backup_dc_key_bytes)

        return cls(
            version=version,
            modified=modified,
            file_path=None,  # Invalid on disk, set to None
            masterkey_guid=guid,
            policy=MasterKeyPolicy(policy),
            masterkey_type=masterkey_type,
            master_key=master_key,
            local_key=local_key,
            backup_key=backup_key,
            domain_backup_key=backup_dc_key,
            raw_bytes=data,
        )

    def decrypt(self, backup_key: DomainBackupKey) -> MasterKey:
        """Decrypt this masterkey file's domain backup (BBK) section with a domain backup key.

        The section is unwrapped and checked exactly as the DC's BackupKey server does (see
        ``unwrap_backup_key_recovery_blob``). The result is NOT marked verified: those checks catch a wrong key and
        corrupted data, but anyone holding the domain backup public key can build a section that passes them.

        Args:
            backup_key: The domain backup key to use for decryption

        Returns:
            MasterKey instance with decrypted key data (plaintext_verified=False)

        Raises:
            ValueError: If masterkey file has no domain backup key
            InvalidBackupKeyError: If domain backup key is invalid or malformed
            MasterKeyDecryptionError: If decryption or any MS-BKRP check fails
        """
        if not self.domain_backup_key:
            raise ValueError("Masterkey file contains no domain backup key data")

        recovered = unwrap_backup_key_recovery_blob(self.domain_backup_key, backup_key)

        return MasterKey(
            guid=self.masterkey_guid,
            masterkey_type=self.masterkey_type,
            encrypted_key_usercred=self.master_key,
            encrypted_key_backup=self.domain_backup_key.raw_bytes,
            plaintext_key=recovered.secret,
            backup_key_guid=backup_key.guid,
            plaintext_verified=False,
            plaintext_source=PlaintextSource.DOMAIN_BACKUP_KEY,
        )


# MS-BKRP 2.2.2.1/2.2.2.2: EncryptedSecret v2 = cbSecret, cbPayloadKey (0x20), Secret, PayloadKey (3DES key + IV);
# v3 = cbSecret, cbPayloadKey (0x30), CALG_AES_256, CALG_SHA_512, Secret, PayloadKey (AES-256 key + IV).
_BKRP_V2_PAYLOAD_KEY_LEN = 0x20
_BKRP_V3_PAYLOAD_KEY_LEN = 0x30
_CALG_AES_256 = 0x6610
_CALG_SHA_512 = 0x800E
# A DPAPI masterkey is 64 bytes.
_DPAPI_MASTERKEY_LEN = 64


class RecoveredBackupSecret(BaseModel):
    """A secret unwrapped from a Client-Side-Wrapped Secret (MS-BKRP 2.2.2) and the SID it is bound to."""

    secret: bytes
    sid: str
    version: int


def _parse_rpc_sid(data: bytes, offset: int) -> tuple[str, int]:
    """Parse an RPC_SID ([MS-DTYP] 2.4.2.3) at offset; return (SID string, offset after it)."""
    if len(data) < offset + 8:
        raise MasterKeyDecryptionError("AccessCheck too short for a SID")
    revision, sub_count = data[offset], data[offset + 1]
    if revision != 1 or sub_count > 15:
        raise MasterKeyDecryptionError("AccessCheck SID is malformed")
    authority = int.from_bytes(data[offset + 2 : offset + 8], "big")
    end = offset + 8 + 4 * sub_count
    if len(data) < end:
        raise MasterKeyDecryptionError("AccessCheck too short for its SID")
    subs = struct.unpack_from(f"<{sub_count}I", data, offset + 8)
    return "S-1-" + "-".join([str(authority), *map(str, subs)]), end


def unwrap_backup_key_recovery_blob(
    blob: BackupKeyRecoveryBlob, backup_key: DomainBackupKey, expected_secret_len: int = _DPAPI_MASTERKEY_LEN
) -> RecoveredBackupSecret:
    """Unwrap a masterkey file's domain backup section the way the DC does for BACKUPKEY_RESTORE_GUID.

    Implements MS-BKRP 3.1.4.1.4 steps 3-7:

    1. RSA-decrypt the byte-reversed EncryptedSecret with the backup private key (PKCS#1 v1.5); a padding
       failure is a failure.
    2. Check the EncryptedSecret layout for the blob's version (2.2.2.1 v2 / 2.2.2.2 v3), with exact lengths.
    3. Decrypt the AccessCheck with the PayloadKey: 3DES-CBC (v2, key = first 24 bytes, IV = last 8) or
       AES-256-CBC (v3, key = first 32 bytes, IV = last 16).
    4. Check the AccessCheck layout (2.2.2.3 / 2.2.2.4: version 1, nonce, SID, 0-7 / 0-15 pad bytes to a multiple
       of 8 / 16) and that its Hash is the SHA-1 (v2) / SHA-512 (v3) of everything before it.

    These checks reject a wrong backup key and any corruption. They do NOT authenticate the secret: the
    PayloadKey travels inside the RSA ciphertext, so anyone with the backup *public* key can build a blob that
    passes (Windows relies on the DC comparing the SID with the authenticated caller, not on a MAC).

    Raises:
        InvalidBackupKeyError: If the backup key is malformed or too large
        MasterKeyDecryptionError: If any step fails
    """
    if blob.version not in (2, 3):
        # Version 1 is the legacy ServerWrap format, encrypted with the DC's symmetric key, not the RSA key
        raise MasterKeyDecryptionError(f"Unsupported domain backup blob version {blob.version}")

    try:
        key = PRIVATE_KEY_BLOB(backup_key.key_data[len(PVK_FILE_HDR()) :])
        check_backup_key_size(key)
        private = privatekeyblob_to_pkcs1(key)
        cipher = PKCS1_v1_5.new(private)
    except Exception as e:
        raise InvalidBackupKeyError(f"Invalid domain backup key: {e}") from e

    sentinel = object()
    try:
        enc_secret = cipher.decrypt(blob.encrypted_master_key[::-1], sentinel)
    except (ValueError, TypeError) as e:  # ciphertext length differs from the modulus length
        raise MasterKeyDecryptionError(f"Failed to decrypt masterkey with backup key: {e}") from e
    if enc_secret is sentinel or not enc_secret:
        raise MasterKeyDecryptionError("Failed to decrypt masterkey with backup key")
    assert isinstance(enc_secret, bytes)

    if blob.version == 2:
        header_len, payload_key_len = 8, _BKRP_V2_PAYLOAD_KEY_LEN
        if len(enc_secret) < header_len:
            raise MasterKeyDecryptionError("EncryptedSecret too short")
        cb_secret, cb_payload_key = struct.unpack_from("<II", enc_secret)
        header_ok = cb_payload_key == payload_key_len
    else:
        header_len, payload_key_len = 16, _BKRP_V3_PAYLOAD_KEY_LEN
        if len(enc_secret) < header_len:
            raise MasterKeyDecryptionError("EncryptedSecret too short")
        cb_secret, cb_payload_key, alg_crypt, alg_hash = struct.unpack_from("<IIII", enc_secret)
        header_ok = cb_payload_key == payload_key_len and alg_crypt == _CALG_AES_256 and alg_hash == _CALG_SHA_512
    if not header_ok or len(enc_secret) != header_len + cb_secret + payload_key_len:
        raise MasterKeyDecryptionError("Decrypted EncryptedSecret is not a valid MS-BKRP structure")
    if cb_secret != expected_secret_len:
        raise MasterKeyDecryptionError(f"Unexpected secret length {cb_secret}")
    secret = enc_secret[header_len : header_len + cb_secret]
    payload_key = enc_secret[header_len + cb_secret :]

    access_check = blob.encrypted_payload
    try:
        if blob.version == 2:
            block, hash_len, hash_new = 8, 20, SHA1.new
            ac_cipher = DES3.new(payload_key[:24], DES3.MODE_CBC, iv=payload_key[24:32])
        else:
            block, hash_len, hash_new = 16, 64, SHA512.new
            ac_cipher = AES.new(payload_key[:32], AES.MODE_CBC, iv=payload_key[32:48])
        if not access_check or len(access_check) % block:
            raise ValueError("AccessCheck length is not a multiple of the cipher block size")
        access_check = ac_cipher.decrypt(access_check)
    except ValueError as e:  # degenerate 3DES key, bad length
        raise MasterKeyDecryptionError(f"Failed to decrypt AccessCheck: {e}") from e

    if len(access_check) < 8 + hash_len:
        raise MasterKeyDecryptionError("AccessCheck too short")
    ac_version, cb_nonce = struct.unpack_from("<II", access_check)
    if ac_version != 1 or 8 + cb_nonce > len(access_check):
        raise MasterKeyDecryptionError("AccessCheck is malformed")
    sid, sid_end = _parse_rpc_sid(access_check, 8 + cb_nonce)
    pad_len = len(access_check) - hash_len - sid_end
    if not 0 <= pad_len < block:
        raise MasterKeyDecryptionError("AccessCheck padding is malformed")
    if not hmac_compare(hash_new(access_check[:-hash_len]).digest(), access_check[-hash_len:]):
        raise MasterKeyDecryptionError("AccessCheck hash mismatch")

    return RecoveredBackupSecret(secret=secret, sid=sid, version=blob.version)
