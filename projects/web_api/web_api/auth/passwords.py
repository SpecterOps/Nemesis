"""Password hashing (Argon2id, the library's defaults: the RFC 9106 low-memory profile)."""

import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 1024  # bounds the work an unauthenticated login request can cause

_hasher = PasswordHasher()
# Verified when the user doesn't exist or can't log in, so those answers take as long as a wrong password
_DUMMY_HASH = _hasher.hash("nemesis-no-such-user")


# Letters and digits that can't be mistaken for one another when read out or typed (no 0/O, 1/l/I)
_GENERATED_ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_GENERATED_GROUPS, _GENERATED_GROUP_LENGTH = 4, 5


def generate_password() -> str:
    """A password for an administrator to hand to someone, who replaces it at their first sign-in: four groups of
    five characters (about 116 bits), such as `x7Kp2-...`."""
    return "-".join(
        "".join(secrets.choice(_GENERATED_ALPHABET) for _ in range(_GENERATED_GROUP_LENGTH))
        for _ in range(_GENERATED_GROUPS)
    )


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """True when PASSWORD matches. Always does one hash computation, whatever the outcome."""
    try:
        _hasher.verify(password_hash or _DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return False
    return password_hash is not None


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)
