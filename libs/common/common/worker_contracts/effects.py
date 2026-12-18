"""Effects: what a module did beyond its own result, expressed as data for the coordinator to apply.

Some modules write rows other than their result or publish messages (see the tier table in the package docstring).
A worker can do neither, so their module run stages these as typed effects in the module's staged result, and the
coordinator applies them after validating, in the same commit as the result. The coordinator fills in what it
already knows (the file's project, source and path), so an effect carries only what the module found in the file.

Each module may produce only the effect kinds listed for it in EFFECTS_BY_MODULE; modules whose writes have no effect
type yet are in NOT_SUPPORTED_UNDER_BOUNDARY and are never dispatched to a worker.
"""

from enum import StrEnum
from typing import Annotated, Any, Literal, Self
from uuid import UUID

from pydantic import AfterValidator, Field, model_validator

from .base import StrictModel, no_nul
from .limits import MAX_MEMBER_PATH_CHARS


class EffectKind(StrEnum):
    DERIVED_FILE = "derived_file"
    FILE_LINKING = "file_linking"
    DOTNET_DISPATCH = "dotnet_dispatch"
    DPAPI_MASTERKEY = "dpapi_masterkey"
    DPAPI_SYSTEM_CREDENTIAL = "dpapi_system_credential"


def _file_name(value: str) -> str:
    if value in (".", ".."):
        raise ValueError("must be a file name, not . or ..")
    return no_nul(value)


def _hex(max_bytes: int, min_bytes: int = 1) -> Any:
    return Field(min_length=2 * min_bytes, max_length=2 * max_bytes, pattern=r"^(?:[0-9a-f]{2})+$")


# DPAPI masterkey structures are a few hundred bytes; plaintext masterkeys 64, their SHA1 20, DPAPI_SYSTEM halves 20
EncryptedKeyHex = Annotated[str, _hex(4096)]
PlaintextKeyHex = Annotated[str, _hex(128)]
Sha1Hex = Annotated[str, _hex(20, 20)]
SystemKeyHex = Annotated[str, _hex(64)]


class DerivedFileEffect(StrictModel):
    """Submit one of the module's output objects as a new file derived from the job's file (pe_analyzer's unpacked
    Python, evtx_analyzer's script blocks). The coordinator applies the nesting limit and publishes new_file."""

    kind: Literal["derived_file"] = "derived_file"
    object_id: UUID  # one of the module's declared outputs
    # One file name, appended to the parent's path
    path_suffix: Annotated[str, Field(min_length=1, max_length=255, pattern=r"^[^/\\]+$"), AfterValidator(_file_name)]


class FileLinkingEffect(StrictModel):
    """Link the job's file to another path on the same source (registry_hive, dpapi_masterkey: the hives needed to
    decrypt it). The coordinator supplies the project, source and the job's file path."""

    kind: Literal["file_linking"] = "file_linking"
    linked_file_path: Annotated[str, Field(min_length=1, max_length=MAX_MEMBER_PATH_CHARS), AfterValidator(no_nul)]
    link_type: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
    collection_reason: Annotated[str, Field(max_length=500), AfterValidator(no_nul)] | None = None


class DotNetDispatchEffect(StrictModel):
    """Send the job's file to dotnet_service for assembly inspection and decompilation (dotnet_analyzer)."""

    kind: Literal["dotnet_dispatch"] = "dotnet_dispatch"


class DpapiMasterkeyEffect(StrictModel):
    """Add a masterkey to the project's DPAPI store (dpapi_masterkey: from a masterkey file; lsass_dump: plaintext
    keys from memory). The coordinator's DPAPI manager decrypts what it can; a write-once conflict with a stored key
    becomes the masterkey-conflict finding the module adds today.

    A worker may only claim a plaintext came from an LSASS dump: verified sources (a credential, DPAPI_SYSTEM) are
    the DPAPI manager's own findings, never a worker's.
    """

    kind: Literal["dpapi_masterkey"] = "dpapi_masterkey"
    guid: UUID
    masterkey_type: Literal["unknown", "user", "system", "system_user"]
    encrypted_key_usercred: EncryptedKeyHex | None = None
    encrypted_key_backup: EncryptedKeyHex | None = None
    backup_key_guid: UUID | None = None
    plaintext_key: PlaintextKeyHex | None = None
    plaintext_key_sha1: Sha1Hex | None = None
    plaintext_source: Literal["lsass"] | None = None

    @model_validator(mode="after")
    def _plaintext_has_source(self) -> Self:
        has_plaintext = self.plaintext_key is not None or self.plaintext_key_sha1 is not None
        if has_plaintext != (self.plaintext_source is not None):
            raise ValueError("plaintext_source is set exactly when a plaintext key or its SHA1 is")
        if not has_plaintext and self.encrypted_key_usercred is None and self.encrypted_key_backup is None:
            raise ValueError("a masterkey effect carries an encrypted or a plaintext key")
        return self


class DpapiSystemCredentialEffect(StrictModel):
    """Add the DPAPI_SYSTEM secret from a SECURITY hive to the project's DPAPI store (registry_hive)."""

    kind: Literal["dpapi_system_credential"] = "dpapi_system_credential"
    machine_key: SystemKeyHex
    user_key: SystemKeyHex


Effect = Annotated[
    DerivedFileEffect | FileLinkingEffect | DotNetDispatchEffect | DpapiMasterkeyEffect | DpapiSystemCredentialEffect,
    Field(discriminator="kind"),
]

# The effects each module produces; every other module produces none
EFFECTS_BY_MODULE: dict[str, frozenset[EffectKind]] = {
    "pe_analyzer": frozenset({EffectKind.DERIVED_FILE}),
    "evtx_analyzer": frozenset({EffectKind.DERIVED_FILE}),
    "dotnet_analyzer": frozenset({EffectKind.DOTNET_DISPATCH}),
    "registry_hive": frozenset({EffectKind.FILE_LINKING, EffectKind.DPAPI_SYSTEM_CREDENTIAL}),
    "dpapi_masterkey": frozenset({EffectKind.FILE_LINKING, EffectKind.DPAPI_MASTERKEY}),
    "lsass_dump": frozenset({EffectKind.DPAPI_MASTERKEY}),
}

# Modules a worker can't run yet, and why: they decrypt with the project's keys or write rows that have no effect
# type. They stay with the coordinator until their parsing is split from those writes.
NOT_SUPPORTED_UNDER_BOUNDARY: dict[str, str] = {
    "chrome_cookies_parser": "decrypts cookies with the project's DPAPI and Chromium keys; writes chromium.cookies",
    "chrome_logins_parser": "decrypts passwords with the project's DPAPI and Chromium keys; writes chromium.logins",
    "chrome_local_state_parser": "decrypts the state keys with the project's DPAPI keys; writes chromium.state_keys",
    "chrome_history_parser": "writes chromium.history and chromium.downloads rows (no effect type yet)",
    "cng_analyzer": "decrypts CNG keys with DPAPI, writes chromium.chrome_keys and retries state-key decryption",
    "dpapi_analyzer": "decrypts carved DPAPI blobs with the project's masterkeys",
    "container_contents_analyzer": "extracts and submits members: replaced by the archive import's extraction batches",
}

# Modules that parse archives: run on the archive worker (WorkerActivity.LIST_ARCHIVE), not the enrichment worker
ARCHIVE_WORKER_MODULES: frozenset[str] = frozenset({"container_analyzer"})
