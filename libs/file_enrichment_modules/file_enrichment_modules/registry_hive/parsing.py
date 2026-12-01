"""Parsing of untrusted registry hives with pypykatz and regipy.

Everything here runs in a resource-limited child process (see RegistryHiveAnalyzer._run_parser), so this module
must stay importable without the storage/database/DPAPI stack and must return JSON-serializable data.
"""

import hashlib
import os
import shutil
import struct
import tempfile
from datetime import UTC, datetime

from aiowinreg.hive import AIOWinRegHive
from common.logger import get_logger
from Cryptodome.Cipher import AES, ARC4
from pypykatz.registry.offline_parser import OffineRegistry as OfflineRegistry
from pypykatz.registry.sam.structures import DOMAIN_ACCOUNT_F, SAM_KEY_DATA, SAM_KEY_DATA_AES, USER_ACCOUNT_V
from regipy.registry import RegistryHive

logger = get_logger(__name__)

# Well-known hash values for empty/blank passwords
EMPTY_LM_HASH = "aad3b435b51404eeaad3b435b51404ee"
EMPTY_NT_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"

# SAM per-user F value Account Control Bits (ACB flags)
# Reference: ReactOS SAM_USER_FIXED_DATA structure
ACB_DISABLED = 0x0001
ACB_PWNOEXP = 0x0200


def _regipy_value_to_bytes(value: object) -> bytes | None:
    """Convert a regipy registry value to raw bytes.

    regipy returns REG_BINARY values as hex strings rather than raw bytes.
    This helper normalizes the value to bytes for struct parsing.
    """
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        try:
            return bytes.fromhex(value)
        except ValueError:
            return None
    return None


def _filetime_to_str(filetime: int) -> str | None:
    """Convert a Windows FILETIME value (unsigned 64-bit) to a readable UTC string.

    Returns None for values representing 'never' or 'not set'.
    """
    if filetime == 0 or filetime >= 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        # FILETIME: 100-nanosecond intervals since 1601-01-01
        EPOCH_DIFF = 116444736000000000  # 100ns intervals between 1601-01-01 and 1970-01-01
        if filetime <= EPOCH_DIFF:
            return None
        timestamp = (filetime - EPOCH_DIFF) / 10_000_000
        dt = datetime.fromtimestamp(timestamp, tz=UTC)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OSError, ValueError, OverflowError):
        return None


def identify_hive_type(file_path: str) -> str | None:
    """Identify the type of registry hive based regipy"""

    try:
        hive_type = RegistryHive(file_path).hive_type
        return hive_type.upper() if hive_type else None
    except Exception:
        logger.exception("Error parsing using regipy")

    return None


def extract_bootkey(registry: OfflineRegistry) -> str | None:
    """Extract bootkey from SYSTEM hive using pypykatz."""
    try:
        # pypykatz OfflineRegistry already extracts the bootkey when parsing SYSTEM
        if hasattr(registry, "system") and registry.system:
            # The bootkey is available in the system object
            if hasattr(registry.system, "bootkey"):
                return (
                    registry.system.bootkey.hex()  # pyright: ignore[reportOptionalMemberAccess]
                    if hasattr(registry.system.bootkey, "hex")
                    else str(registry.system.bootkey)
                )
        return None
    except Exception as e:
        logger.error(f"Failed to extract bootkey: {e}")
        return None


def _sha256_rounds(key: bytes, value: bytes, rounds: int = 1000) -> bytes:
    """The LSA secret key derivation pypykatz/impacket use: SHA-256(key || value * rounds)."""
    ctx = hashlib.sha256(key)
    for _ in range(rounds):
        ctx.update(value)
    return ctx.digest()


def _read_hive_value(hive_path: str, value_path: str) -> bytes | None:
    """Read one raw registry value with aiowinreg (the reader pypykatz uses), or None if it is missing."""
    with open(hive_path, "rb") as f:
        value = AIOWinRegHive(f).get_value(value_path, False)
    if not value or not isinstance(value[1], bytes):
        return None
    return value[1]


def verify_lsa_key(security_file: str, bootkey: bytes) -> bool | None:
    """Check that ``bootkey`` really decrypts this SECURITY hive's LSA key (pypykatz does not check).

    pypykatz decrypts Policy\\PolEKList with AES-ECB under a bootkey-derived key and takes 32 bytes at a fixed
    offset, so a SYSTEM hive from another machine silently yields a garbage LSA key and garbage LSA secrets
    (DPAPI_SYSTEM, NL$KM, cached domain credentials). The decrypted LSA_SECRET_BLOB has a length field and holds an
    LSA key list (unknown(4) | current key GUID(16) | unknown(4) | key count(4) | keys: GUID(16) | type(4) | size(4)
    | key): the length must fit the decrypted data, there must be a key, the first key (the one pypykatz uses) must
    be the current key, and it must be 32 bytes. A wrong bootkey passes these checks with negligible probability.

    Returns:
        True if the LSA key list decrypts correctly, False if it does not (wrong bootkey or corrupt hive), None if
        the hive has no Vista+ PolEKList (pre-Vista PolSecretEncryptionKey has no structure to check) or it
        cannot be read.
    """
    try:
        data = _read_hive_value(security_file, "Policy\\PolEKList\\default")
    except Exception as e:
        logger.warning(f"Could not read PolEKList to verify the LSA key: {e}")
        return None
    if data is None:
        return None

    # LSA_SECRET: version(4) | key id(16) | algorithm(4) | flags(4) | data; data = salt(32) | AES-ECB ciphertext
    encrypted = data[28:]
    if len(encrypted) < 32 + 16:
        return False
    ciphertext = encrypted[32:]
    ciphertext += b"\x00" * (-len(ciphertext) % 16)
    plaintext = AES.new(_sha256_rounds(bootkey, encrypted[:32]), AES.MODE_ECB).decrypt(ciphertext)

    # LSA_SECRET_BLOB: length(4) | unknown(12) | secret(length)
    secret_len = struct.unpack_from("<I", plaintext)[0]
    if secret_len > len(plaintext) - 16 or secret_len < 52 + 32:
        return False
    secret = plaintext[16 : 16 + secret_len]
    current_key_id = secret[4:20]
    key_count = struct.unpack_from("<I", secret, 24)[0]
    first_key_id = secret[28:44]
    first_key_size = struct.unpack_from("<I", secret, 48)[0]
    return key_count >= 1 and first_key_id == current_key_id and first_key_size == 32


def verify_sam_key(sam_file: str, bootkey: bytes) -> bool | None:
    """Check that ``bootkey`` really decrypts this SAM hive's SAM key (the hashed bootkey).

    - RC4 (pre-Windows 10 1607): MD5 checksum over the decrypted key, the check pypykatz also does.
    - AES (Windows 10 1607+): pypykatz does not check. The 32-byte data is AES-CBC(SAM key(16) | PKCS#7 padding),
      so a correct bootkey yields a full 16-byte padding block of 0x10; a wrong one does so with negligible
      probability.

    Returns:
        True if the SAM key decrypts correctly, False if not (wrong bootkey or corrupt hive), None if the key
        data cannot be read or has an unknown layout.
    """
    try:
        f_value = _read_hive_value(sam_file, "SAM\\Domains\\Account\\F")
        if f_value is None:
            return None
        key = DOMAIN_ACCOUNT_F.from_bytes(f_value).key_0
    except Exception as e:
        logger.warning(f"Could not read the SAM key to verify the bootkey: {e}")
        return None

    if isinstance(key, SAM_KEY_DATA_AES):
        if key.data_length != 32 or len(key.data) != 32:
            return False
        plaintext = AES.new(bootkey, AES.MODE_CBC, key.salt).decrypt(key.data)
        return plaintext[16:] == bytes([16]) * 16

    if isinstance(key, SAM_KEY_DATA):
        qwerty = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\0"
        digits = b"0123456789012345678901234567890123456789\0"
        rc4_key = hashlib.md5(key.salt + qwerty + bootkey + digits).digest()
        hashed = ARC4.new(rc4_key).encrypt(key.key + key.checksum)
        return hashlib.md5(hashed[:16] + digits + hashed[:16] + qwerty).digest() == hashed[16:]

    return None


def extract_machine_sid(sam_file: str) -> str | None:
    """Extract the machine SID from the SAM hive's domain V value.

    SAM\\Domains\\Account\\V contains an array of SAMP_VARIABLE_LENGTH_ATTRIBUTE
    descriptors (12 bytes each: {LONG Offset, ULONG Length, ULONG Qualifier})
    followed by a variable-length data region. Domain objects have 4 entries
    (SAMP_DOMAIN_VARIABLE_ATTRIBUTES = 4):

        Index 0: SAMP_DOMAIN_SECURITY_DESCRIPTOR
        Index 1: SAMP_DOMAIN_SID
        Index 2: SAMP_DOMAIN_OEM_INFORMATION
        Index 3: SAMP_DOMAIN_REPLICA

    Offsets are relative to the start of the data region, which begins
    immediately after the descriptor array (data_base = num_entries * 12).

    Returns a string like 'S-1-5-21-1234567890-1234567890-1234567890' or None.
    """
    try:
        hive = RegistryHive(sam_file)
        account_key = hive.get_key("\\SAM\\Domains\\Account")
        v_raw = account_key.get_value("V")

        if not isinstance(v_raw, bytes):
            return None

        # Domain V values have exactly SAMP_DOMAIN_VARIABLE_ATTRIBUTES (4)
        # descriptor entries, each 12 bytes (SAMP_VARIABLE_LENGTH_ATTRIBUTE).
        # The data region starts immediately after: data_base = 4 * 12 = 48.
        num_entries = 4
        data_base = num_entries * 12  # 48

        if len(v_raw) < data_base:
            return None

        # SAMP_DOMAIN_SID is at index 1.  Offset is LONG (signed),
        # Length and Qualifier are ULONG (unsigned).
        sid_data_offset, sid_length, _ = struct.unpack_from("<iII", v_raw, 1 * 12)

        if sid_data_offset < 0 or sid_length < 12:
            return None

        sid_abs = data_base + sid_data_offset
        if sid_abs + sid_length > len(v_raw):
            return None

        sid_bytes = v_raw[sid_abs : sid_abs + sid_length]

        # Decode standard binary SID:
        #   BYTE  Revision
        #   BYTE  SubAuthorityCount
        #   BYTE[6] IdentifierAuthority (big-endian)
        #   DWORD[n] SubAuthorities (little-endian)
        revision = sid_bytes[0]
        sub_auth_count = sid_bytes[1]
        if sub_auth_count == 0 or 8 + sub_auth_count * 4 > len(sid_bytes):
            return None

        authority = int.from_bytes(sid_bytes[2:8], "big")
        sub_auths = []
        for i in range(sub_auth_count):
            sa = struct.unpack_from("<I", sid_bytes, 8 + i * 4)[0]
            sub_auths.append(sa)
        return f"S-{revision}-{authority}-" + "-".join(str(sa) for sa in sub_auths)
    except Exception as e:
        logger.debug(f"Could not extract machine SID: {e}")
    return None


def get_sam_user_metadata(sam_file: str) -> dict[int, dict]:
    """Read additional per-user metadata from a SAM hive using regipy.

    Reads the per-user F value (SAM_USER_FIXED_DATA) for account flags and timestamps,
    and the V value (USER_ACCOUNT_V) for full name and comment. These fields are not
    exposed by pypykatz's SAMSecret objects.

    Returns a dict keyed by RID with metadata for each user.
    """
    metadata: dict[int, dict] = {}
    max_pw_age: int = 0  # Domain max password age (signed, negative = duration, 0 = never)

    try:
        hive = RegistryHive(sam_file)

        # Read domain-level F value for password policy (max_pw_age)
        try:
            domain_key = hive.get_key("\\SAM\\Domains\\Account")
            for value in domain_key.iter_values(trim_values=False):
                if value.name == "F":
                    f_raw = _regipy_value_to_bytes(value.value)
                    if f_raw and len(f_raw) >= 0x28:
                        # max_pw_age at offset 0x18 as signed int64 (negative = duration)
                        max_pw_age = struct.unpack_from("<q", f_raw, 0x18)[0]
                    break
        except Exception as e:
            logger.debug(f"Could not read domain F value for password policy: {e}")

        # Enumerate per-user subkeys
        try:
            users_key = hive.get_key("\\SAM\\Domains\\Account\\Users")
            for subkey in users_key.iter_subkeys():
                if subkey.name.upper() == "NAMES":
                    continue
                try:
                    rid = int(subkey.name, 16)
                except ValueError:
                    continue

                user_meta: dict = {}

                for value in subkey.iter_values(trim_values=False):
                    # regipy returns REG_BINARY values as hex strings
                    raw = _regipy_value_to_bytes(value.value)
                    if raw is None:
                        continue

                    if value.name == "F":
                        # SAM_USER_FIXED_DATA: minimum 0x3C bytes
                        # Offsets from ReactOS SAM_USER_FIXED_DATA:
                        #   0x18: Password Last Set (FILETIME)
                        #   0x20: Account Expires (FILETIME)
                        #   0x38: User Account Control flags (4 bytes)
                        if len(raw) >= 0x3C:
                            pw_last_set = struct.unpack_from("<Q", raw, 0x18)[0]
                            account_expires = struct.unpack_from("<Q", raw, 0x20)[0]
                            acb_flags = struct.unpack_from("<I", raw, 0x38)[0]

                            user_meta["account_disabled"] = bool(acb_flags & ACB_DISABLED)
                            user_meta["pw_doesnt_expire"] = bool(acb_flags & ACB_PWNOEXP)
                            user_meta["password_last_set"] = _filetime_to_str(pw_last_set)
                            user_meta["account_expires"] = _filetime_to_str(account_expires)

                            # Compute password expiration from policy + last set time
                            if user_meta["pw_doesnt_expire"] or max_pw_age == 0:
                                user_meta["password_expires"] = None
                            elif max_pw_age < 0 and pw_last_set > 0 and pw_last_set < 0x7FFFFFFFFFFFFFFF:
                                pw_expires_ft = pw_last_set + abs(max_pw_age)
                                user_meta["password_expires"] = _filetime_to_str(pw_expires_ft)
                            else:
                                user_meta["password_expires"] = None

                    elif value.name == "V":
                        try:
                            uac_v = USER_ACCOUNT_V.from_bytes(raw)
                            user_meta["full_name"] = uac_v.fullname or ""
                            user_meta["comment"] = uac_v.comment or ""
                        except Exception:
                            pass

                metadata[rid] = user_meta

        except Exception as e:
            logger.debug(f"Could not enumerate SAM users via regipy: {e}")

    except Exception as e:
        logger.debug(f"Could not open SAM hive with regipy for metadata: {e}")

    return metadata


def process_sam_hive(sam_file: str, system_file: str | None) -> dict:
    """Process SAM hive to extract local accounts using pypykatz.

    Combines pypykatz hash decryption with regipy metadata extraction to
    produce detailed per-account information including hashes, account status,
    and timestamps.
    """
    results: dict = {"accounts": [], "bootkey_available": system_file is not None}

    try:
        # Use pypykatz to parse the SAM hive with optional SYSTEM hive for decryption
        if system_file:
            registry = OfflineRegistry.from_files(system_path=system_file, sam_path=sam_file)
            bootkey = extract_bootkey(registry)
            results["bootkey"] = bootkey
            # pypykatz does not check an AES SAM key: a SYSTEM hive from another machine yields garbage hashes
            sam_key_verified = verify_sam_key(sam_file, bytes.fromhex(bootkey)) if bootkey else None
            results["sam_key_verified"] = sam_key_verified
            if sam_key_verified is False:
                logger.error("The SYSTEM hive's bootkey does not decrypt this SAM hive; not reporting its hashes")
                results["error"] = "SAM hive does not match the SYSTEM hive (bootkey verification failed)"
                return results
        else:
            # Cannot parse SAM without SYSTEM - pypykatz requires SYSTEM hive for proper parsing
            logger.warning("Cannot process SAM hive without SYSTEM hive - pypykatz requires both")
            return results

        # Extract the machine SID from the SAM hive
        machine_sid = extract_machine_sid(sam_file)
        if machine_sid:
            results["machine_sid"] = machine_sid

        # Read additional per-user metadata (full_name, comment, flags, timestamps)
        user_metadata = get_sam_user_metadata(sam_file)

        # Extract user information from parsed SAM
        if hasattr(registry, "sam") and registry.sam:
            sam_obj = registry.sam
            if hasattr(sam_obj, "secrets"):
                for user in sam_obj.secrets:  # pyright: ignore[reportAttributeAccessIssue]
                    rid = getattr(user, "rid", None)
                    meta = user_metadata.get(rid, {}) if rid else {}

                    # Convert hashes to hex strings
                    nt_hash_raw = getattr(user, "nt_hash", None)
                    lm_hash_raw = getattr(user, "lm_hash", None)
                    nt_hash = (
                        (nt_hash_raw.hex() if nt_hash_raw and hasattr(nt_hash_raw, "hex") else str(nt_hash_raw))
                        if nt_hash_raw
                        else None
                    )
                    lm_hash = (
                        (lm_hash_raw.hex() if lm_hash_raw and hasattr(lm_hash_raw, "hex") else str(lm_hash_raw))
                        if lm_hash_raw
                        else None
                    )

                    user_info = {
                        "rid": rid,
                        "username": getattr(user, "username", None),
                        "full_name": meta.get("full_name", ""),
                        "comment": meta.get("comment", ""),
                        "nt_hash": nt_hash,
                        "nt_hash_empty": nt_hash is None or nt_hash == EMPTY_NT_HASH,
                        "lm_hash": lm_hash,
                        "lm_hash_empty": lm_hash is None or lm_hash == EMPTY_LM_HASH,
                        "account_disabled": meta.get("account_disabled", False),
                        "account_expires": meta.get("account_expires"),
                        "password_last_set": meta.get("password_last_set"),
                        "password_expires": meta.get("password_expires"),
                        "pw_doesnt_expire": meta.get("pw_doesnt_expire", False),
                        "bootkey_available": system_file is not None,
                    }

                    results["accounts"].append(user_info)

    except Exception as e:
        logger.error(f"Failed to process SAM hive with pypykatz: {e}")
        # Return empty results on error
        results["accounts"] = []
        results["error"] = "Could not parse SAM hive"

    return results


def process_security_hive(security_file: str, system_file: str | None) -> dict:
    """Process SECURITY hive to extract LSA secrets using pypykatz.

    DPAPI_SYSTEM secrets come back with hex `machine_key`/`user_key` fields; the caller registers them.
    """
    results = {
        "lsa_secrets": [],
        "cached_credentials": [],
        "bootkey_available": system_file is not None,
    }

    if not system_file:
        # Cannot parse SECURITY without SYSTEM - pypykatz requires SYSTEM hive
        logger.debug("Cannot process SECURITY hive without SYSTEM hive - pypykatz requires both")
        return results

    # Create persistent copies of both files that pypykatz can access
    security_copy_path = None
    system_copy_path = None

    try:
        # Create temporary copies that persist during processing
        security_fd, security_copy_path = tempfile.mkstemp(suffix=".security")
        system_fd, system_copy_path = tempfile.mkstemp(suffix=".system")

        # Close the file descriptors but keep the paths
        os.close(security_fd)
        os.close(system_fd)

        # Copy the files
        shutil.copy2(security_file, security_copy_path)
        shutil.copy2(system_file, system_copy_path)

        # Now parse with pypykatz using the persistent copies. from_files() already extracts and decrypts the
        # secrets and then closes the hives: calling get_secrets() again would re-read closed files and replace
        # registry.system with a broken object.
        registry = OfflineRegistry.from_files(system_path=system_copy_path, security_path=security_copy_path)

        # Extract bootkey from SYSTEM
        bootkey = extract_bootkey(registry)
        if bootkey:
            results["bootkey"] = bootkey
            logger.debug("Extracted bootkey from SYSTEM hive")
        else:
            logger.warning("Failed to extract bootkey from SYSTEM hive")

        # pypykatz does not check the LSA key: a SYSTEM hive from another machine yields garbage LSA secrets
        lsa_key_verified = verify_lsa_key(security_copy_path, bytes.fromhex(bootkey)) if bootkey else None
        results["lsa_key_verified"] = lsa_key_verified
        if lsa_key_verified is False:
            logger.error("The SYSTEM hive's bootkey does not decrypt this SECURITY hive; not reporting LSA secrets")
            results["error"] = "SECURITY hive does not match the SYSTEM hive (LSA key verification failed)"
            return results

        # Extract LSA secrets from parsed SECURITY hive
        if hasattr(registry, "security") and registry.security:
            security_obj = registry.security

            # Try to get secrets as dictionary
            try:
                security_dict = security_obj.to_dict()
                logger.debug(f"Security dict keys: {list(security_dict.keys()) if security_dict else 'None'}")

                # Extract LSA secrets - they're in 'cached_secrets', not 'lsa_secrets'!
                if security_dict and "cached_secrets" in security_dict:
                    cached_secrets = security_dict["cached_secrets"]

                    if isinstance(cached_secrets, list):
                        # cached_secrets is a list of secret objects
                        for i, secret_data in enumerate(cached_secrets):
                            # If it's a dict, inspect its keys to find the actual secret data
                            if isinstance(secret_data, dict):
                                # Look for common secret data keys
                                secret_value = None
                                secret_name = f"cached_secret_{i}"
                                secret_type = "generic"

                                # First try common secret keys
                                for key in [
                                    "secret",
                                    "data",
                                    "value",
                                    "cleartext",
                                    "plaintext",
                                    "decrypted",
                                ]:
                                    if key in secret_data:
                                        secret_value = secret_data[key]
                                        break

                                # For DPAPI secrets, extract machine_key and user_key
                                if not secret_value and "machine_key" in secret_data and "user_key" in secret_data:
                                    machine_key = secret_data["machine_key"]
                                    user_key = secret_data["user_key"]
                                    # DPAPI_SYSTEM is version(4) | machine key(20) | user key(20)
                                    if (
                                        isinstance(machine_key, bytes)
                                        and isinstance(user_key, bytes)
                                        and len(machine_key) == 20
                                        and len(user_key) == 20
                                    ):
                                        secret_value = {
                                            "machine_key": machine_key.hex(),
                                            "user_key": user_key.hex(),
                                        }
                                        secret_name = secret_data.get("key_name", f"cached_secret_{i}")
                                        secret_type = "dpapi_system"

                                        logger.debug(
                                            f"Found DPAPI keys - machine_key: {len(machine_key)} bytes, user_key: {len(user_key)} bytes"
                                        )

                                # For NL$KM secrets, extract raw_secret
                                elif not secret_value and "raw_secret" in secret_data:
                                    raw_secret = secret_data["raw_secret"]
                                    if isinstance(raw_secret, bytes):
                                        secret_value = raw_secret.hex()
                                        secret_name = secret_data.get("key_name", f"cached_secret_{i}")
                                        secret_type = "hex_blob"

                                # If still no specific key found, try to get the first non-metadata value
                                elif not secret_value:
                                    for key, value in secret_data.items():
                                        if (
                                            key
                                            not in [
                                                "type",
                                                "name",
                                                "id",
                                                "index",
                                                "key_name",
                                                "history",
                                            ]
                                            and value
                                        ):
                                            secret_value = value
                                            break

                                secret_info: dict = {
                                    "name": secret_name,
                                    "secret_type": secret_type,
                                    "decrypted": True,
                                    "value": str(secret_value) if secret_value else str(secret_data),
                                    "bootkey_available": True,
                                }
                                # Store structured DPAPI keys for proper formatting
                                if secret_type == "dpapi_system" and isinstance(secret_value, dict):
                                    secret_info["machine_key"] = secret_value["machine_key"]
                                    secret_info["user_key"] = secret_value["user_key"]
                            else:
                                secret_info = {
                                    "name": f"cached_secret_{i}",
                                    "secret_type": "generic",
                                    "decrypted": True,
                                    "value": str(secret_data) if secret_data else None,
                                    "bootkey_available": True,
                                }
                            results["lsa_secrets"].append(secret_info)
                    elif isinstance(cached_secrets, dict):
                        # cached_secrets is a dictionary
                        for secret_name, secret_data in cached_secrets.items():
                            secret_info = {
                                "name": secret_name,
                                "decrypted": True,
                                "value": str(secret_data) if secret_data else None,
                                "bootkey_available": True,
                            }
                            results["lsa_secrets"].append(secret_info)

                # Also check for other secret types
                secret_keys = ["lsa_key", "NK$LM", "dcc"]
                for key in secret_keys:
                    if security_dict and key in security_dict:
                        secret_data = security_dict[key]

                        if key == "dcc" and isinstance(secret_data, list):
                            # Parse DCC cached domain credentials into structured entries
                            dcc_entries = []
                            for entry in secret_data:
                                if isinstance(entry, dict):
                                    hash_value = entry.get("hash_value")
                                    if isinstance(hash_value, bytes):
                                        hash_hex = hash_value.hex()
                                    elif isinstance(hash_value, str):
                                        hash_hex = hash_value
                                    else:
                                        hash_hex = str(hash_value) if hash_value else ""

                                    dcc_entries.append(
                                        {
                                            "domain": str(entry.get("domain", "")),
                                            "username": str(entry.get("username", "")),
                                            "hash_value": hash_hex,
                                            "iteration": entry.get("iteration", 0),
                                            "lastwrite": str(entry.get("lastwrite", "")),
                                        }
                                    )

                            secret_info = {
                                "name": "dcc",
                                "secret_type": "dcc",
                                "decrypted": True,
                                "value": f"{len(dcc_entries)} cached domain credential(s)",
                                "entries": dcc_entries,
                                "bootkey_available": True,
                            }
                        elif isinstance(secret_data, bytes):
                            # Hex blobs (lsa_key, NK$LM)
                            secret_info = {
                                "name": key,
                                "secret_type": "hex_blob",
                                "decrypted": True,
                                "value": secret_data.hex(),
                                "bootkey_available": True,
                            }
                        else:
                            secret_info = {
                                "name": key,
                                "secret_type": "generic",
                                "decrypted": True,
                                "value": str(secret_data) if secret_data else None,
                                "bootkey_available": True,
                            }

                        results["lsa_secrets"].append(secret_info)

                if not results["lsa_secrets"]:
                    logger.warning(
                        "No secrets extracted from security_dict - available keys: " + str(list(security_dict.keys()))
                    )

                # Also try direct attribute access for LSA secrets
                if hasattr(security_obj, "lsa_secrets"):
                    lsa_secrets_attr = getattr(security_obj, "lsa_secrets", {})
                    logger.debug(f"Found lsa_secrets attribute with {len(lsa_secrets_attr)} items")
                    for secret_name, secret_data in lsa_secrets_attr.items():
                        # Avoid duplicates if we already processed from dict
                        if not any(s["name"] == secret_name for s in results["lsa_secrets"]):
                            secret_info = {
                                "name": secret_name,
                                "decrypted": True,
                                "value": str(secret_data) if secret_data else None,
                                "bootkey_available": True,
                            }
                            results["lsa_secrets"].append(secret_info)

                # Check for cached domain credentials
                if security_dict and "cached_creds" in security_dict and security_dict["cached_creds"]:
                    results["cached_credentials_key_present"] = True
                    for cached_cred in security_dict["cached_creds"]:
                        cred_info = {
                            "domain": cached_cred.get("domain"),
                            "username": cached_cred.get("username"),
                            "decrypted": True,
                        }
                        results["cached_credentials"].append(cred_info)

            except Exception as e:
                logger.error(f"Failed to extract security dictionary: {e}")
                # Try string representation as fallback
                try:
                    security_str = str(security_obj)
                    logger.warning(f"Security string representation length: {len(security_str)}")
                    if security_str and len(security_str) > 10:
                        # If we have substantial content, create a basic entry
                        secret_info = {
                            "name": "parsed_from_string_representation",
                            "decrypted": True,
                            "value": "LSA secrets present - check raw data",
                            "bootkey_available": True,
                        }
                        results["lsa_secrets"].append(secret_info)
                except Exception as e2:
                    logger.error(f"Failed to get security string representation: {e2}")

            # Also check for cached credentials via attribute access
            if hasattr(security_obj, "cached_creds"):
                cached_creds_attr = getattr(security_obj, "cached_creds", [])
                if cached_creds_attr:
                    results["cached_credentials_key_present"] = True
                    try:
                        for cached_cred in cached_creds_attr:
                            cred_info = {
                                "domain": getattr(cached_cred, "domain", None),
                                "username": getattr(cached_cred, "username", None),
                                "decrypted": True,
                            }
                            results["cached_credentials"].append(cred_info)
                    except Exception as e:
                        logger.error(f"Failed to extract cached credentials: {e}")
        else:
            logger.warning("No security object found in registry after parsing")

    except Exception as e:
        logger.error(f"Failed to process SECURITY hive with pypykatz: {e}")
        # Return empty results on error
        results["lsa_secrets"] = []
        results["error"] = "Could not parse SECURITY hive"

    finally:
        # Clean up temporary files
        for temp_path in [security_copy_path, system_copy_path]:
            if temp_path and os.path.exists(temp_path):
                try:
                    os.unlink(temp_path)
                except Exception as e:
                    logger.warning(f"Failed to clean up temporary file {temp_path}: {e}")

    return results


# Services reported from a SYSTEM hive (NTDS and DNS indicate a domain controller)
INTERESTING_SERVICES = ("NTDS", "DNS", "W32Time", "LanmanServer", "Spooler")

# Services\<name>\Start values
SERVICE_START_TYPES = {0: "boot", 1: "system", 2: "automatic", 3: "manual", 4: "disabled"}


def _current_control_set(hive: RegistryHive) -> str:
    """Name of the control set Select\\Current points at (ControlSet001 if it cannot be read)."""
    try:
        current = hive.get_key("\\Select").get_value("Current")
        if isinstance(current, int) and 0 < current < 1000:
            return f"ControlSet{current:03d}"
    except Exception as e:
        logger.debug(f"Could not read Select\\Current: {e}")
    return "ControlSet001"


def get_installed_services(system_file: str, service_names) -> list[dict]:
    """Return the named services that are installed under the SYSTEM hive's current control set.

    A key counts as an installed service only if it has a Type, Start or ImagePath value: some keys (e.g.
    Services\\NTDS on member machines) exist without the service being installed.
    """
    services = []
    try:
        hive = RegistryHive(system_file)
    except Exception as e:
        logger.warning(f"Could not open SYSTEM hive to enumerate services: {e}")
        return services

    control_set = _current_control_set(hive)
    for name in service_names:
        try:
            values = {v.name: v.value for v in hive.get_key(f"\\{control_set}\\Services\\{name}").iter_values()}
        except Exception:
            continue  # not present
        if not any(k in values for k in ("Type", "Start", "ImagePath")):
            continue
        start = values.get("Start")
        display_name = values.get("DisplayName")
        services.append(
            {
                "name": name,
                "display_name": str(display_name) if display_name is not None else None,
                "start_type": SERVICE_START_TYPES.get(start, start) if isinstance(start, int) else None,
                "image_path": str(values["ImagePath"]) if values.get("ImagePath") is not None else None,
                "status": "installed",
            }
        )
    return services


def process_system_hive(system_file: str) -> dict:
    """Process SYSTEM hive to extract bootkey and system information using pypykatz."""
    results = {
        "bootkey": None,
        "computer_name": None,
        "current_control_set": None,
        "services": [],
    }

    try:
        # Use pypykatz to parse the SYSTEM hive
        registry = OfflineRegistry.from_files(system_path=system_file)

        # Extract bootkey
        bootkey = extract_bootkey(registry)
        if bootkey:
            results["bootkey"] = bootkey

        # Extract system information from parsed SYSTEM hive
        if hasattr(registry, "system") and registry.system:
            system_obj = registry.system

            # Get computer name if available
            if hasattr(system_obj, "machinename"):
                results["computer_name"] = system_obj.machinename  # pyright: ignore[reportAttributeAccessIssue]

            # Get current control set info if available
            if hasattr(system_obj, "currentcontrol"):
                results["current_control_set"] = system_obj.currentcontrol  # pyright: ignore[reportAttributeAccessIssue]

        results["services"] = get_installed_services(system_file, INTERESTING_SERVICES)

    except Exception:
        logger.exception(message="Failed to process SYSTEM hive with pypykatz")
        # Return empty results on error
        results = {
            "bootkey": None,
            "error": "Could not parse SYSTEM hive",
            "computer_name": None,
            "current_control_set": None,
            "services": [],
        }

    return results
