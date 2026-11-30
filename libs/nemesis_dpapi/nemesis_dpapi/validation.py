"""Validation helpers for DPAPI operations."""

from typing import Any

from Crypto.Hash import SHA1

from .core import MasterKey, MasterKeyType
from .keys import DomainBackupKey


def validate_and_calculate_sha1(
    plaintext_key: bytes | None,
    plaintext_key_sha1: bytes | None,
) -> bytes | None:
    """Validate and/or calculate SHA1 of plaintext key.

    This function enforces that if a plaintext_key is provided, its SHA1 hash is
    correctly calculated and matches any provided plaintext_key_sha1. This ensures
    data integrity and prevents accepting mismatched key/hash pairs.

    Rules:
    - If plaintext_key provided: calculate SHA1, verify if sha1 also provided
    - If only sha1 provided: return it (valid scenario for SHA1-only updates)
    - If neither provided: return None

    Args:
        plaintext_key: The plaintext masterkey bytes (optional)
        plaintext_key_sha1: The SHA1 hash of the plaintext key (optional)

    Returns:
        The validated/calculated SHA1 hash, or None if neither input provided

    Raises:
        ValueError: If provided sha1 doesn't match calculated sha1 from plaintext_key

    Examples:
        >>> # Auto-calculate SHA1
        >>> sha1 = validate_and_calculate_sha1(b"mykey", None)

        >>> # Verify provided SHA1 matches
        >>> sha1 = validate_and_calculate_sha1(b"mykey", expected_sha1)

        >>> # SHA1-only update
        >>> sha1 = validate_and_calculate_sha1(None, known_sha1)
    """
    if plaintext_key is not None:
        calculated = SHA1.new(plaintext_key).digest()
        if plaintext_key_sha1 is not None:
            if calculated != plaintext_key_sha1:
                raise ValueError("Provided plaintext_key_sha1 does not match calculated SHA1 of plaintext_key")
        return calculated
    return plaintext_key_sha1


def validate_no_empty_string(value: str | None, field_name: str) -> None:
    """Validate that string field is not empty string (NULL or non-empty only).

    Empty strings are not allowed as they can be ambiguous with NULL values.
    Fields should either be NULL (unset) or contain a non-empty string.

    Args:
        value: The string value to validate (can be None)
        field_name: The name of the field being validated (for error messages)

    Raises:
        ValueError: If value is an empty string

    Examples:
        >>> validate_no_empty_string(None, "domain_controller")  # OK
        >>> validate_no_empty_string("DC01", "domain_controller")  # OK
        >>> validate_no_empty_string("", "domain_controller")  # Raises ValueError
    """
    if value == "":
        raise ValueError(f"{field_name} cannot be empty string (use None for unset)")


def check_write_once_conflicts(
    existing: Any,
    new: Any,
    fields: list[str],
) -> list[str]:
    """Check for write-once conflicts between existing and new records.

    Compares specified fields between an existing record and a new record to detect
    write-once violations. A violation occurs when:
    - The existing field has a non-NULL value
    - The new field has a different value (including NULL)

    This enforces write-once semantics where fields can only be set once and cannot
    be changed afterward.

    Args:
        existing: The existing record object
        new: The new record object to compare against
        fields: List of field names to check for conflicts

    Returns:
        List of field names that have write-once conflicts (empty if no conflicts)

    Examples:
        >>> conflicts = check_write_once_conflicts(
        ...     existing_masterkey,
        ...     new_masterkey,
        ...     ["plaintext_key", "backup_key_guid"]
        ... )
        >>> if conflicts:
        ...     raise WriteOnceViolationError("masterkey", guid, conflicts)
    """
    conflicts = []
    for field in fields:
        existing_val = getattr(existing, field)
        new_val = getattr(new, field)

        # Write-once violation: existing is not NULL and differs from new value
        # This includes the case where new value is NULL (attempting to clear a field)
        if existing_val is not None and existing_val != new_val:
            conflicts.append(field)

    return conflicts


# Masterkey fields merged by merge_masterkey. A NULL on either side never conflicts: the stored record keeps its
# value or takes the new one. Two different non-NULL values do conflict, so the first write of each field wins.
MASTERKEY_MERGE_FIELDS = (
    "encrypted_key_usercred",
    "encrypted_key_backup",
    "plaintext_key",
    "plaintext_key_sha1",
    "backup_key_guid",
)


def merge_masterkey(existing: MasterKey, new: MasterKey) -> tuple[MasterKey, list[str]]:
    """Merge a new masterkey record into the stored record for the same GUID.

    Each source (the ``{GUID}`` masterkey file, an LSASS dump, a domain backup key decryption, ...) supplies part of
    a masterkey, so records are merged rather than replaced:

    - A field that is NULL on one side takes the other side's value; NULL never conflicts.
    - Two different non-NULL values for a field conflict; the stored value is kept (first write wins).
    - ``masterkey_type`` UNKNOWN never conflicts and is replaced by a known type; two different known types conflict.

    Args:
        existing: The stored masterkey record
        new: The incoming masterkey record (same GUID)

    Returns:
        ``(merged, conflicts)``: the merged record and the names of conflicting fields (empty if none).
    """
    conflicts: list[str] = []
    update: dict[str, Any] = {}
    for field in MASTERKEY_MERGE_FIELDS:
        existing_val = getattr(existing, field)
        new_val = getattr(new, field)
        if existing_val is None:
            update[field] = new_val
        elif new_val is not None and new_val != existing_val:
            conflicts.append(field)

    existing_type = existing.masterkey_type
    new_type = new.masterkey_type
    if existing_type == MasterKeyType.UNKNOWN:
        update["masterkey_type"] = new_type
    elif new_type != MasterKeyType.UNKNOWN and new_type != existing_type:
        conflicts.append("masterkey_type")

    return existing.model_copy(update=update), conflicts


def merge_backup_key(existing: DomainBackupKey, new: DomainBackupKey) -> tuple[DomainBackupKey, list[str]]:
    """Merge a re-submitted domain backup key into the stored one (same GUID).

    The key data must be identical. A domain_controller that is NULL on either side never conflicts (the stored
    record keeps its value or takes the new one); two different domain controllers conflict.

    Returns:
        ``(merged, conflicts)``: the merged record and the names of conflicting fields (empty if none).
    """
    conflicts: list[str] = []
    if existing.key_data != new.key_data:
        conflicts.append("key_data")
    domain_controller = existing.domain_controller
    if domain_controller is None:
        domain_controller = new.domain_controller
    elif new.domain_controller is not None and new.domain_controller != domain_controller:
        conflicts.append("domain_controller")
    return existing.model_copy(update={"domain_controller": domain_controller}), conflicts
