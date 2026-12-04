"""Encryption of the credentials users store for connectors.

The database holds only what seal() returns. The key is derived from NEMESIS_SECRETS_KEY, so a copy of the database
(a backup, a read through another service's database login) does not give anyone a user's tokens for other systems.
"""

import base64
import json
from functools import cache
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from web_api.settings import get_settings

MIN_KEY_LENGTH = 32


class SealError(Exception):
    """The secrets key is missing or too short, or a stored value was not sealed with it."""


@cache
def _fernet(secrets_key: str) -> Fernet:
    # The setting is any long random string; this makes the 32-byte key Fernet needs from it, bound to this use
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"nemesis connector credentials v1").derive(
        secrets_key.encode()
    )
    return Fernet(base64.urlsafe_b64encode(derived))


def _cipher() -> Fernet:
    key = get_settings().nemesis_secrets_key
    if len(key) < MIN_KEY_LENGTH:
        raise SealError(f"NEMESIS_SECRETS_KEY must be set to at least {MIN_KEY_LENGTH} random characters")
    return _fernet(key)


def seal(value: dict[str, Any]) -> bytes:
    """VALUE, encrypted and authenticated (Fernet: AES-128-CBC with HMAC-SHA256)."""
    return _cipher().encrypt(json.dumps(value, separators=(",", ":")).encode())


def unseal(blob: bytes | memoryview) -> dict[str, Any]:
    """What seal() was given. SealError when BLOB was sealed with another key or was changed."""
    try:
        return json.loads(_cipher().decrypt(bytes(blob)))
    except (InvalidToken, ValueError) as e:
        raise SealError("A stored credential can't be read with the current NEMESIS_SECRETS_KEY") from e
