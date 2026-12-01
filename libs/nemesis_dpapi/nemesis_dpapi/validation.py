"""Validation helpers for DPAPI operations."""

from dataclasses import dataclass
from typing import Any
from uuid import UUID

from Crypto.Hash import SHA1

from .core import MasterKey, MasterKeyType, PlaintextSource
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
# The plaintext fields are merged separately (see resolve_plaintext).
MASTERKEY_MERGE_FIELDS = (
    "encrypted_key_usercred",
    "encrypted_key_backup",
    "backup_key_guid",
)


@dataclass(frozen=True)
class PlaintextConflict:
    """Two different plaintexts for one masterkey GUID. Holds provenance only, never key material."""

    guid: UUID
    existing_source: PlaintextSource | None
    existing_verified: bool
    new_source: PlaintextSource | None
    new_verified: bool
    # True if the new (verified) plaintext replaced the stored unverified one; False if the stored one was kept
    replaced: bool

    def describe(self) -> dict[str, Any]:
        return {
            "masterkey_guid": str(self.guid),
            "existing_source": self.existing_source.value if self.existing_source else None,
            "existing_verified": self.existing_verified,
            "new_source": self.new_source.value if self.new_source else None,
            "new_verified": self.new_verified,
            "resolution": "replaced_with_verified" if self.replaced else "kept_existing",
        }


def resolve_plaintext(existing: MasterKey, new: MasterKey) -> tuple[dict[str, Any], PlaintextConflict | None]:
    """Decide which plaintext a merged masterkey record keeps.

    - No plaintext on one side: keep / take the other side's.
    - Same key (same SHA1): fill a missing plaintext_key; verified if either side is verified.
    - Different keys: a verified plaintext replaces an unverified one; otherwise the stored plaintext is kept.
      Either way a PlaintextConflict is returned so the caller can surface it.

    Returns:
        ``(update, conflict)``: the plaintext fields to set on the stored record, and the conflict if any.
    """
    fields = ("plaintext_key", "plaintext_key_sha1", "plaintext_verified", "plaintext_source")
    if new.plaintext_key_sha1 is None:
        return {}, None
    if existing.plaintext_key_sha1 is None:
        return {f: getattr(new, f) for f in fields}, None

    if existing.plaintext_key_sha1 == new.plaintext_key_sha1:
        update: dict[str, Any] = {}
        if existing.plaintext_key is None and new.plaintext_key is not None:
            update["plaintext_key"] = new.plaintext_key
        if new.plaintext_verified and not existing.plaintext_verified:
            update["plaintext_verified"] = True
            update["plaintext_source"] = new.plaintext_source
        elif existing.plaintext_source is None and new.plaintext_source is not None:
            update["plaintext_source"] = new.plaintext_source
        return update, None

    replaced = new.plaintext_verified and not existing.plaintext_verified
    conflict = PlaintextConflict(
        guid=existing.guid,
        existing_source=existing.plaintext_source,
        existing_verified=existing.plaintext_verified,
        new_source=new.plaintext_source,
        new_verified=new.plaintext_verified,
        replaced=replaced,
    )
    if replaced:
        return {f: getattr(new, f) for f in fields}, conflict
    return {}, conflict


def merge_masterkey(existing: MasterKey, new: MasterKey) -> tuple[MasterKey, list[str], PlaintextConflict | None]:
    """Merge a new masterkey record into the stored record for the same GUID.

    Each source (the ``{GUID}`` masterkey file, an LSASS dump, a domain backup key decryption, ...) supplies part of
    a masterkey, so records are merged rather than replaced:

    - A field that is NULL on one side takes the other side's value; NULL never conflicts.
    - Two different non-NULL values for an encrypted field or the backup key GUID conflict; the stored value is kept.
    - ``masterkey_type`` UNKNOWN never conflicts and is replaced by a known type; two different known types conflict.
    - The plaintext follows ``resolve_plaintext``: a verified plaintext replaces a different unverified one;
      any other disagreement keeps the stored plaintext and is reported as a ``plaintext_key`` conflict.

    Args:
        existing: The stored masterkey record
        new: The incoming masterkey record (same GUID)

    Returns:
        ``(merged, conflicts, plaintext_conflict)``: the merged record, the names of conflicting fields that block
        the write (empty if none), and the plaintext disagreement if there was one (also when it was resolved by
        replacing an unverified plaintext with a verified one).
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

    plaintext_update, plaintext_conflict = resolve_plaintext(existing, new)
    update.update(plaintext_update)
    if plaintext_conflict is not None and not plaintext_conflict.replaced:
        conflicts.append("plaintext_key")

    return existing.model_copy(update=update), conflicts, plaintext_conflict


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
