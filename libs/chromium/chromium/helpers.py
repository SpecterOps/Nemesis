"""Helper functions for Chromium data processing."""

import hashlib
import re
import sqlite3
import struct
from datetime import UTC, datetime, timedelta
from uuid import UUID

import asyncpg
from common.logger import get_logger
from common.untrusted_sqlite import UnexpectedSqliteSchema, require_tables
from Crypto.Cipher import AES, ChaCha20_Poly1305
from nemesis_dpapi import Blob

logger = get_logger(__name__)

# Chromium's SQLitePersistentCookieStore schema version 24 ("encrypted values start with the domain hash") made the
# store prepend SHA-256(host_key) to a cookie's plaintext before os_crypt encrypts it, and check/strip it on read.
# The migration to 24 re-encrypted existing cookies the same way, so the version in the Cookies DB `meta` table says
# whether every encrypted value has the prefix (>= 24) or none does (< 24). Saved passwords never have it.
COOKIE_DOMAIN_HASH_DB_VERSION = 24
DOMAIN_HASH_LENGTH = hashlib.sha256().digest_size  # 32


def read_cookie_db_meta_version(conn: sqlite3.Connection) -> int | None:
    """Return the Cookies DB schema version from its `meta` table, or None when it is missing or unreadable.

    Runs inside read_untrusted_sqlite: `meta` must be a plain table like every other table read from a collected file.
    """
    try:
        require_tables(conn, "meta")
        row = conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
    except (UnexpectedSqliteSchema, sqlite3.Error):
        return None
    if row is None or row[0] is None:
        return None
    value = row[0].decode("ascii", errors="replace") if isinstance(row[0], bytes) else row[0]
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def cookie_value_from_plaintext(plaintext: bytes, meta_version: int | None, host_key: str | None) -> bytes:
    """Return a cookie's value from its decrypted os_crypt plaintext, removing the domain hash where Chromium adds one.

    meta_version >= 24: the first 32 bytes are SHA-256(host_key) and are removed. meta_version < 24: the plaintext is
    the value. Unknown version (an old row or a DB without `meta`): removed only if the prefix matches the hash of
    host_key, which a real cookie value will not do by chance.
    """
    if meta_version is not None:
        if meta_version >= COOKIE_DOMAIN_HASH_DB_VERSION and len(plaintext) >= DOMAIN_HASH_LENGTH:
            return plaintext[DOMAIN_HASH_LENGTH:]
        return plaintext
    if host_key is not None and plaintext[:DOMAIN_HASH_LENGTH] == hashlib.sha256(host_key.encode()).digest():
        return plaintext[DOMAIN_HASH_LENGTH:]
    return plaintext


def is_sqlite3(filename):
    try:
        with open(filename, "rb") as f:
            header = f.read(16)
        return header.startswith(b"SQLite format 3\0")
    except OSError:
        return False


def convert_chromium_timestamp(timestamp: int, str_format: bool = False) -> datetime | str | None:
    """Convert Chromium timestamp to datetime.

    Args:
        timestamp: Chromium timestamp (microseconds since 1601-01-01)
        str_format: Whether to return the timestamp in a string iso format (default is a datetime)

    Returns:
        datetime object or None if invalid
    """
    if not timestamp or timestamp == 0:
        return None

    try:
        epoch = datetime(1601, 1, 1, tzinfo=UTC)
        dt = epoch + timedelta(microseconds=timestamp)
        if str_format:
            return dt.isoformat()
        else:
            return dt
    except (ValueError, OverflowError):
        return None


# Per-user data directories of Chromium-based browsers, relative to the user's home/profile directory, mapped to the
# browser name stored with the rows. Each channel gets its own name: Chrome and Chrome Beta have separate Local State
# keys, so they must not share a (username, browser) key.
_WINDOWS_BROWSER_DIRS = {
    "appdata/local/google/chrome/user data": "chrome",
    "appdata/local/google/chrome beta/user data": "chrome-beta",
    "appdata/local/google/chrome dev/user data": "chrome-dev",
    "appdata/local/google/chrome sxs/user data": "chrome-canary",
    "appdata/local/chromium/user data": "chromium",
    "appdata/local/microsoft/edge/user data": "edge",
    "appdata/local/microsoft/edge beta/user data": "edge-beta",
    "appdata/local/microsoft/edge dev/user data": "edge-dev",
    "appdata/local/microsoft/edge sxs/user data": "edge-canary",
    "appdata/local/bravesoftware/brave-browser/user data": "brave",
    "appdata/local/bravesoftware/brave-browser-beta/user data": "brave-beta",
    "appdata/local/bravesoftware/brave-browser-nightly/user data": "brave-nightly",
    "appdata/local/vivaldi/user data": "vivaldi",
    "appdata/roaming/opera software/opera stable": "opera",
    "appdata/local/opera software/opera stable": "opera",
    "appdata/roaming/opera software/opera gx stable": "opera-gx",
    "appdata/local/opera software/opera gx stable": "opera-gx",
    # Windows XP layout
    "local settings/application data/google/chrome/user data": "chrome",
    "local settings/application data/chromium/user data": "chromium",
}

_MACOS_BROWSER_DIRS = {
    "library/application support/google/chrome": "chrome",
    "library/application support/google/chrome beta": "chrome-beta",
    "library/application support/google/chrome dev": "chrome-dev",
    "library/application support/google/chrome canary": "chrome-canary",
    "library/application support/chromium": "chromium",
    "library/application support/microsoft edge": "edge",
    "library/application support/microsoft edge beta": "edge-beta",
    "library/application support/microsoft edge dev": "edge-dev",
    "library/application support/microsoft edge canary": "edge-canary",
    "library/application support/bravesoftware/brave-browser": "brave",
    "library/application support/bravesoftware/brave-browser-beta": "brave-beta",
    "library/application support/bravesoftware/brave-browser-nightly": "brave-nightly",
    "library/application support/vivaldi": "vivaldi",
    "library/application support/com.operasoftware.opera": "opera",
    "library/application support/com.operasoftware.operagx": "opera-gx",
}

_LINUX_BROWSER_DIRS = {
    ".config/google-chrome": "chrome",
    ".config/google-chrome-beta": "chrome-beta",
    ".config/google-chrome-unstable": "chrome-dev",
    ".config/chromium": "chromium",
    "snap/chromium/common/chromium": "chromium",
    ".config/microsoft-edge": "edge",
    ".config/microsoft-edge-beta": "edge-beta",
    ".config/microsoft-edge-dev": "edge-dev",
    ".config/bravesoftware/brave-browser": "brave",
    ".config/bravesoftware/brave-browser-beta": "brave-beta",
    ".config/bravesoftware/brave-browser-nightly": "brave-nightly",
    ".config/vivaldi": "vivaldi",
    ".config/opera": "opera",
    ".config/opera-beta": "opera-beta",
}

# The user's home directory must start the path (after an optional drive letter or UNC share), so a copy of another
# user's profile nested inside some other directory or archive (".../evil.zip/Users/admin/AppData/...") is never
# attributed to that user.
_WINDOWS_HOME = re.compile(
    r"^(?://[^/]+/[^/]+/|/?[a-z]:?/|/)?(?:users|documents and settings)/(?P<username>[^/]+)/(?P<rest>.*)$",
    re.IGNORECASE,
)
_MACOS_HOME = re.compile(r"^/users/(?P<username>[^/]+)/(?P<rest>library/.*)$", re.IGNORECASE)
_LINUX_HOME = re.compile(r"^/(?:home/(?P<username>[^/]+)|(?P<root>root))/(?P<rest>.*)$", re.IGNORECASE)
_FLATPAK_CONFIG = re.compile(r"^\.var/app/[^/]+/config/(?P<rest>.*)$", re.IGNORECASE)


def _match_browser_dir(rest: str, browser_dirs: dict[str, str]) -> str:
    """Return the browser whose data directory `rest` (path below the home directory) starts with, else "unknown"."""
    lowered = rest.lower()
    best = None
    for prefix, browser in browser_dirs.items():
        if (lowered == prefix or lowered.startswith(prefix + "/")) and (best is None or len(prefix) > len(best[0])):
            best = (prefix, browser)
    return best[1] if best else "unknown"


def parse_chromium_file_path(file_path: str) -> tuple[str | None, str]:
    """Extract username and browser from Chromium file path.

    Windows (C:/Users/<user>/AppData/...), macOS (/Users/<user>/Library/Application Support/...) and Linux
    (/home/<user>/.config/...) profile layouts are recognised for Chrome (stable/Beta/Dev/Canary), Chromium, Edge,
    Brave, Opera/Opera GX and Vivaldi. When the path is under a user's home but the browser directory is not recognised
    (a renamed or backup folder such as "Google_old"), the username is still returned with browser "unknown".

    Args:
        file_path: Path to the Chromium file

    Returns:
        Tuple of (username, browser_name)
    """
    path = (file_path or "").replace("\\", "/")

    match = _MACOS_HOME.match(path)
    if match:
        return match.group("username").lower(), _match_browser_dir(match.group("rest"), _MACOS_BROWSER_DIRS)

    match = _WINDOWS_HOME.match(path)
    if match:
        return match.group("username").lower(), _match_browser_dir(match.group("rest"), _WINDOWS_BROWSER_DIRS)

    match = _LINUX_HOME.match(path)
    if match:
        username = (match.group("username") or match.group("root")).lower()
        rest = match.group("rest")
        flatpak = _FLATPAK_CONFIG.match(rest)
        if flatpak:
            rest = ".config/" + flatpak.group("rest")
        return username, _match_browser_dir(rest, _LINUX_BROWSER_DIRS)

    return None, "unknown"


def detect_encryption_type(encrypted_value: bytes) -> tuple[str, str | None]:
    """Detect encryption type and extract masterkey GUID if applicable.

    Args:
        encrypted_value: Raw encrypted value bytes

    Returns:
        Tuple of (encryption_type, masterkey_guid)
    """
    if not encrypted_value or len(encrypted_value) < 4:
        return "unknown", None

    # Check for DPAPI (first 4 bytes are \x01\x00\x00\x00)
    if encrypted_value[:4] == b"\x01\x00\x00\x00":
        try:
            blob = Blob.from_bytes(encrypted_value)
            return "dpapi", str(blob.masterkey_guid)
        except Exception as e:
            raise Exception(f"Found DPAPI app bound key, but couldn't parse blob: {str(e)}") from e

    # Check for key-based encryption (v10, v11)
    if len(encrypted_value) >= 3:
        prefix = encrypted_value[:3]
        try:
            prefix_str = prefix.decode("ascii")
            if prefix_str in ["v10", "v11"]:
                return "key", None
            elif prefix_str == "v20":
                return "abe", None
        except UnicodeDecodeError:
            pass

    return "unknown", None


async def get_state_key_id(
    source: str, username: str | None, browser: str, asyncpg_pool: asyncpg.Pool, *, project_id: UUID
) -> int | None:
    """Get a project's state key ID for key/abe encryption types using asyncpg.

    Args:
        source: Source value
        project: Only state keys of this project are considered
        username: Username value
        browser: Browser value
        asyncpg_pool: Async Postgres connection pool

    Returns:
        State key ID if found, None otherwise
    """
    try:
        async with asyncpg_pool.acquire() as conn:
            result = await conn.fetchrow(
                """SELECT id FROM chromium.state_keys
                   WHERE project_id = $1 AND source = $2 AND source <> 'unknown://unknown' AND username = $3 AND browser = $4""",
                project_id,
                source,
                username,
                browser,
            )
            return result["id"] if result else None
    except Exception as e:
        logger.warning("Failed to lookup state key ID", error=type(e).__name__)
        return None


async def get_state_key_bytes(state_key_id: int, encryption_type: str, asyncpg_pool: asyncpg.Pool) -> bytes | None:
    """Get decrypted state key bytes for key/abe encryption types using asyncpg.

    Args:
        state_key_id: State key ID
        encryption_type: Either 'key' or 'abe'
        asyncpg_pool: Async Postgres connection pool

    Returns:
        Decrypted key bytes if found and decrypted, None otherwise
    """
    if encryption_type not in ["key", "abe"]:
        return None

    column_name = "key_bytes_dec" if encryption_type == "key" else "app_bound_key_dec"
    is_decrypted_col = "key_is_decrypted" if encryption_type == "key" else "app_bound_key_is_decrypted"

    try:
        async with asyncpg_pool.acquire() as conn:
            result = await conn.fetchrow(
                f"SELECT {column_name}, {is_decrypted_col} FROM chromium.state_keys WHERE id = $1",  # noqa: S608
                state_key_id,
            )
            if result and result[is_decrypted_col]:  # Check if is_decrypted is True
                return result[column_name]
            return None
    except Exception as e:
        logger.warning("Failed to lookup state key bytes", error=type(e).__name__)
        return None


async def get_all_state_keys_from_source(source: str, asyncpg_pool: asyncpg.Pool, *, project_id: UUID) -> list[dict]:
    """Get all decrypted state keys from the same project and source using asyncpg.

    Args:
        source: Source value
        project: Only state keys of this project are returned
        asyncpg_pool: Async Postgres connection pool

    Returns:
        List of dictionaries containing state key information
    """
    state_keys = []

    try:
        async with asyncpg_pool.acquire() as conn:
            results = await conn.fetch(
                """SELECT id, username, browser, key_bytes_dec, key_is_decrypted,
                          app_bound_key_dec, app_bound_key_is_decrypted
                   FROM chromium.state_keys WHERE project_id = $1 AND source = $2 AND source <> 'unknown://unknown'""",
                project_id,
                source,
            )
            for result in results:
                state_key_info = {
                    "id": result["id"],
                    "username": result["username"],
                    "browser": result["browser"],
                    "key_bytes_dec": result["key_bytes_dec"] if result["key_is_decrypted"] else None,
                    "app_bound_key_dec": result["app_bound_key_dec"] if result["app_bound_key_is_decrypted"] else None,
                }
                state_keys.append(state_key_info)
            return state_keys
    except Exception as e:
        logger.warning("Failed to lookup all state keys from source", error=type(e).__name__)
        return []


async def try_decrypt_with_all_keys(
    encrypted_value: bytes, source: str, encryption_type: str, asyncpg_pool: asyncpg.Pool, *, project_id: UUID
) -> tuple[bytes | None, int | None]:
    """Try to decrypt with all available state keys from the same project and source using asyncpg.

    Args:
        encrypted_value: Raw encrypted value bytes
        source: Source value to look up keys from
        project: Only state keys of this project are tried
        encryption_type: Either 'key' or 'abe'
        asyncpg_pool: Async Postgres connection pool

    Returns:
        Tuple of (decrypted_bytes, state_key_id) if successful, (None, None) otherwise
    """
    if encryption_type not in ["key", "abe"]:
        return None, None

    state_keys = await get_all_state_keys_from_source(source, asyncpg_pool, project_id=project_id)

    for state_key in state_keys:
        key_bytes = state_key.get("key_bytes_dec") if encryption_type == "key" else state_key.get("app_bound_key_dec")

        if not key_bytes:
            continue

        # v10/v11/v20 values are AES-GCM: only the right key passes the tag check, so the first key that
        # decrypts is the profile's key. No guessing from whether the plaintext "looks like text".
        decrypted_bytes = decrypt_chrome_string(encrypted_value, key_bytes, encryption_type)
        if decrypted_bytes is not None:
            logger.debug(
                "Successfully decrypted with backup key",
                state_key_id=state_key["id"],
                browser=state_key["browser"],
            )
            return decrypted_bytes, state_key["id"]

    return None, None


def byte_xor(ba1, ba2):
    return bytes([_a ^ _b for _a, _b in zip(ba1, ba2, strict=False)])


def parse_abe_blob(abe_data: bytes, chromekey: bytes | None = None) -> dict | None:
    """Parse ABE (App-Bound Encryption) blob data.

    Args:
        abe_data: Raw ABE blob bytes

    Returns:
        Dictionary containing parsed ABE data, None if parsing fails
    """
    try:
        abe_parsed = {}
        header_len = struct.unpack("<I", abe_data[:4])[0]
        abe_parsed["header"] = abe_data[4 : 4 + header_len].strip(b"\x02").decode(errors="ignore")
        content_len = struct.unpack("<I", abe_data[4 + header_len : 4 + header_len + 4])[0]
        content = abe_data[8 + header_len : 8 + header_len + content_len]

        if len(content) != content_len or content_len < 1:
            logger.warning("Truncated ABE blob", content_len=content_len, available=len(content))
            return None
        abe_parsed["version"] = int(content[0])
        content = content[1:]
        # A truncated blob would otherwise hand short IV/ciphertext/tag slices to the AEAD (and, for version 3, a
        # short AES key to the chromekey step); refuse it instead.
        needed = 12 + 32 + 16 if abe_parsed["version"] <= 2 else 32 + 12 + 32 + 16
        if len(content) < needed:
            logger.warning("Truncated ABE blob", version=abe_parsed["version"], needed=needed, available=len(content))
            return None
        if abe_parsed["version"] <= 2:  # Versions 1 and 2
            # Version|IV|ciphertext|tag, 1|12|32|16 bytes
            abe_parsed["iv"] = content[:12]
            abe_parsed["cipherdata"] = content[12 : 12 + 32]
            abe_parsed["tag"] = content[12 + 32 : 12 + 32 + 16]
        else:  # Version 3
            # Version|encAES|IV|ciphertext|tag, 1|32|12|32|16 bytes
            # adapted from:
            #   https://github.com/runassu/chrome_v20_decryption/blob/e8f244543e98266d50884aba2778e0ccedefa45d/decrypt_chrome_v20_cookie.py#L42-L69
            #   https://github.com/tijldeneut/diana/blob/b9473b5004ecf1d7bdd5852232b5cd06a5378e5e/diana-browserdec.py
            abe_parsed["encrAES"] = content[:32]
            abe_parsed["iv"] = content[32 : 32 + 12]
            abe_parsed["cipherdata"] = content[32 + 12 : 32 + 12 + 32]
            abe_parsed["tag"] = content[32 + 12 + 32 : 32 + 12 + 32 + 16]

            if chromekey:
                # gotta make sure to specify the \x00*16 IV here
                cipher = AES.new(chromekey, AES.MODE_CBC, b"\x00" * 16)
                result = cipher.decrypt(abe_parsed["encrAES"])
                xor_key = bytes.fromhex("CCF8A1CEC56605B8517552BA1A2D061C03A29E90274FB2FCF59BA4B75C392390")
                abe_parsed["xored_aes_key"] = byte_xor(result, xor_key)
        return abe_parsed
    except Exception as e:
        logger.warning("Failed to parse ABE blob", error=type(e).__name__)
        return None


# Ref: https://github.com/runassu/chrome_v20_decryption/blob/e8f244543e98266d50884aba2778e0ccedefa45d/decrypt_chrome_v20_cookie.py#L121-L135
def derive_abe_key(abe_data: dict) -> bytes | None:
    """Derive ABE key from parsed ABE data.

    Args:
        abe_data: Parsed ABE data dictionary

    Returns:
        Derived ABE key bytes, None if derivation fails
    """
    try:
        if abe_data["version"] == 1:
            cipher = AES.new(
                bytes.fromhex("B31C6E241AC846728DA9C1FAC4936651CFFB944D143AB816276BCC6DA0284787"),
                AES.MODE_GCM,
                nonce=abe_data["iv"],
            )
        elif abe_data["version"] == 2:
            cipher = ChaCha20_Poly1305.new(
                key=bytes.fromhex("E98F37D7F4E1FA433D19304DC2258042090E2D1D7EEA7670D41F738D08729660"),
                nonce=abe_data["iv"],
            )
        elif abe_data["version"] == 3:
            if abe_data.get("xored_aes_key"):
                cipher = AES.new(abe_data["xored_aes_key"], AES.MODE_GCM, nonce=abe_data["iv"])
            else:
                # Version 3 requires CNG decryption of encrypted AES key
                logger.warning("xored_aes_key not present, ABE version 3 requires CNG decrypted 'Google Chromekey1'")
                return None
        else:
            logger.warning("Unknown ABE version", version=abe_data["version"])
            return None

        # The AEAD tag authenticates the result: with version 3 it is also what proves the unauthenticated
        # chromekey AES-CBC + XOR step produced the right key (a wrong chromekey fails the tag check).
        abe_key = cipher.decrypt_and_verify(abe_data["cipherdata"], abe_data["tag"])
        if len(abe_key) != 32:
            logger.warning("Derived ABE key has an unexpected length", length=len(abe_key))
            return None
        return abe_key
    except Exception as e:
        logger.warning("Failed to derive ABE key", error=type(e).__name__)
        return None


def derive_abe_key_with_chromekeys(abe_blob_bytes: bytes, chromekeys: list[bytes]) -> tuple[dict | None, bytes | None]:
    """Parse an App-Bound blob and derive its key, trying each candidate Chrome key until one verifies.

    v1/v2 blobs need no Chrome key; v3 blobs need the right one, and derive_abe_key's AES-GCM tag check rejects a
    wrong one, so a source with several Chrome keys (e.g. after its SYSTEM masterkey rotated) is handled safely.

    Returns:
        (the parsed blob or None, the derived key or None)
    """
    parsed_any = None
    for chromekey in chromekeys or [None]:
        parsed = parse_abe_blob(abe_blob_bytes, chromekey)
        if not parsed:
            continue
        parsed_any = parsed
        key = derive_abe_key(parsed)
        if key:
            return parsed, key
    return parsed_any, None


def decrypt_chrome_string(encrypted_data: bytes, key_bytes: bytes, encryption_type: str) -> bytes | None:
    """Decrypt Chrome encrypted string using key or ABE encryption.

    Args:
        encrypted_data: Raw encrypted data bytes
        key_bytes: Decrypted key bytes (BME key for 'key', ABE key for 'abe')
        encryption_type: Either 'key' or 'abe'

    Returns:
        Decrypted bytes, None if decryption fails
    """
    if not encrypted_data or len(encrypted_data) < 3:
        return None

    # os_crypt on Windows: "v10" (key from Local State, DPAPI-protected) and "v20" (App-Bound key) values are both
    # prefix(3) | nonce(12) | AES-256-GCM ciphertext | tag(16). The plaintext is exactly the stored value; cookie
    # values may additionally start with a domain hash (see cookie_value_from_plaintext), logins never do.
    # "v11" is accepted with the same layout for compatibility.
    try:
        if (encryption_type == "key" and encrypted_data[:3] in [b"v10", b"v11"]) or (
            encryption_type == "abe" and encrypted_data[:3] == b"v20"
        ):
            if len(encrypted_data) < 3 + 12 + 16:
                return None
            iv = encrypted_data[3 : 3 + 12]
            ciphertext = encrypted_data[15:-16]
            tag = encrypted_data[-16:]
            cipher = AES.new(key_bytes, AES.MODE_GCM, iv)
            return cipher.decrypt_and_verify(ciphertext, tag)
        else:
            logger.warning("Unsupported encryption format", prefix=encrypted_data[:3], encryption_type=encryption_type)
            return None

    except Exception as e:
        # Expected while trying candidate keys: a wrong key fails the GCM tag check
        logger.debug("Failed to decrypt Chrome string", error=type(e).__name__)
        return None
