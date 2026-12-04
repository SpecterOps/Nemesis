"""Turn a DPAPI masterkey write-once conflict into a Nemesis finding.

Two different values for one masterkey GUID mean one source is wrong: a corrupted file, or a planted masterkey file,
domain backup section or LSASS dump meant to make the real key unusable or to make forged blobs "decrypt". The
finding names the GUID, the conflicting fields and where each plaintext came from; it never contains key material.
"""

from uuid import UUID

from common.models import FileObject, Finding, FindingCategory, FindingOrigin
from nemesis_dpapi.exceptions import WriteOnceViolationError

FINDING_NAME = "dpapi_masterkey_conflict"
SEVERITY = 6


def masterkey_conflict_details(error: WriteOnceViolationError) -> dict:
    """Provenance-only description of a masterkey conflict."""
    details: dict = {"masterkey_guid": error.entity_id, "conflicting_fields": list(error.fields)}
    if error.plaintext_conflict is not None:
        details["plaintext"] = error.plaintext_conflict.describe()
    return details


def masterkey_conflict_finding(origin_name: str, object_id: UUID, conflicts: list[dict]) -> Finding:
    """One finding for all masterkey conflicts a file produced (each entry from masterkey_conflict_details)."""
    lines = [
        "# Conflicting DPAPI masterkey data",
        "",
        (
            "This file supplied masterkey data that disagrees with what Nemesis already stores for the same masterkey "
            "GUID in this project. The stored value was kept. One of the sources is corrupted or was planted (for "
            "example a masterkey file whose domain backup section wraps a chosen key, which anyone with the domain "
            "backup public key can build). A plaintext verified with a user credential or DPAPI_SYSTEM replaces an "
            "unverified one automatically."
        ),
        "",
    ]
    for conflict in conflicts:
        lines.append(f"* **{conflict['masterkey_guid']}**: {', '.join(conflict['conflicting_fields'])}")
        plaintext = conflict.get("plaintext")
        if plaintext:
            lines.append(
                f"  * stored plaintext from `{plaintext['existing_source']}` "
                f"(verified: {plaintext['existing_verified']}); this file's from `{plaintext['new_source']}` "
                f"(verified: {plaintext['new_verified']})"
            )
    return Finding(
        category=FindingCategory.MISC,
        finding_name=FINDING_NAME,
        origin_type=FindingOrigin.ENRICHMENT_MODULE,
        origin_name=origin_name,
        object_id=object_id,
        severity=SEVERITY,
        raw_data={"conflicts": conflicts},
        data=[FileObject(type="finding_summary", metadata={"summary": "\n".join(lines)})],
    )
