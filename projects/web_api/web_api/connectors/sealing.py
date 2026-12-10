"""Encryption of the credentials users store for connectors.

The database holds only what seal() returns. The key is derived from NEMESIS_SECRETS_KEY, so a copy of the database
(a backup, a read through another service's database login) does not give anyone a user's tokens for other systems.
"""

import base64
import json
from functools import cache
from typing import Any

from common.secrets_key import SecretsKeyError, derive_key
from cryptography.fernet import Fernet, InvalidToken
from web_api.settings import get_settings


class SealError(Exception):
    """The secrets key is missing or too short, or a stored value was not sealed with it."""


@cache
def _fernet(secrets_key: str) -> Fernet:
    # The 32-byte key Fernet needs, derived from the setting and bound to this use
    return Fernet(base64.urlsafe_b64encode(derive_key(secrets_key, b"nemesis connector credentials v1")))


def _cipher() -> Fernet:
    try:
        return _fernet(get_settings().nemesis_secrets_key)
    except SecretsKeyError as e:
        raise SealError(str(e)) from e


def seal(value: dict[str, Any]) -> bytes:
    """VALUE, encrypted and authenticated (Fernet: AES-128-CBC with HMAC-SHA256)."""
    return _cipher().encrypt(json.dumps(value, separators=(",", ":")).encode())


def unseal(blob: bytes | memoryview) -> dict[str, Any]:
    """What seal() was given. SealError when BLOB was sealed with another key or was changed."""
    try:
        return json.loads(_cipher().decrypt(bytes(blob)))
    except (InvalidToken, ValueError) as e:
        raise SealError("A stored credential can't be read with the current NEMESIS_SECRETS_KEY") from e
