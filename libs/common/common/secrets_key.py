"""Keys derived from NEMESIS_SECRETS_KEY, one per use.

The setting is any long random string. Each use (sealing connector credentials, wrapping the projects' object keys)
derives its own 32-byte key from it with HKDF, bound to a name for that use, so one key never serves two purposes.
Only web-api holds the setting.
"""

from functools import cache

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MIN_KEY_LENGTH = 32


class SecretsKeyError(Exception):
    """The secrets key is missing or too short."""


@cache
def _derive(secrets_key: str, purpose: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=purpose).derive(secrets_key.encode())


def derive_key(secrets_key: str, purpose: bytes) -> bytes:
    """The 32-byte key for PURPOSE (a fixed name, such as b"nemesis connector credentials v1") derived from
    SECRETS_KEY. SecretsKeyError when SECRETS_KEY is shorter than MIN_KEY_LENGTH."""
    if len(secrets_key) < MIN_KEY_LENGTH:
        raise SecretsKeyError(f"NEMESIS_SECRETS_KEY must be set to at least {MIN_KEY_LENGTH} random characters")
    return _derive(secrets_key, purpose)
