"""Attaching a document to a file as a transform (the MCP tool add_transform and its upload route; docs/mcp.md).

A transform is one object in storage plus one `transforms` row; the file viewer shows it as a tab from its metadata
alone (`display_type_in_dashboard`, `display_title`, `file_name`), whatever its `type`. Nothing publishes a new-file
event, so no enrichment starts.

The row's `module_name` is the caller's namespace plus the type and variant, `mcp:<username>:<type>[:<variant>]` (an
agent run's: `agent:<agent_name>:<type>[:<variant>]`). A
new transform replaces the same namespace's earlier one on that file, and the old object is deleted once nothing refers
to it: the rule and the code enrichment modules use (common.transforms_store). The username is percent-encoded (only
letters, digits and `._@-` are kept), and type and variant are slugs without `:`, so no caller can name another
caller's or a module's namespace.

attach_transform is called only from add_transform's `perform`, inline or for an upload, as the action's caller
(row-level security: a file outside their projects is unknown, and the insert's check refuses it too).

What is stored was written by a model or a client and is shown to analysts, so it is checked against its display:
text displays must be UTF-8, `pdf` must start like a PDF, `image` must be a raster image by its magic bytes (never SVG).
"""

import asyncio
import codecs
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

from common.logger import get_logger
from common.models import Transform
from common.object_keys import ProjectClosedError
from common.project_gate import is_closed_project_error
from common.transforms_store import delete_unused_transform_files_psycopg, replace_module_transforms_psycopg
from web_api.db import user_db
from web_api.image_preview import SNIFF_BYTES, raster_type
from web_api.mcp.actions import namespace
from web_api.mcp.tools import content

from mcp.server.mcpserver.exceptions import ToolError

logger = get_logger(__name__)

# The display types the file viewer renders as a tab: DISPLAY_TYPES in
# projects/frontend/src/components/FileViewer/transformDisplay.js (pinned by tests/mcp/test_mcp_transforms.py). The
# viewer has a branch for `json` but gives it no tab, so `json` is refused: use monaco with a .json file_name.
DISPLAYS = ("markdown", "monaco", "csv", "pdf", "image")
TEXT_DISPLAYS = frozenset({"markdown", "monaco", "csv"})
# A file name for each display when the caller gives none (an image's comes from its bytes)
_EXTENSIONS = {"markdown": ".md", "monaco": ".txt", "csv": ".csv", "pdf": ".pdf"}
_IMAGE_EXTENSIONS = {
    "image/png": ".png",
    "image/jpeg": ".jpg",
    "image/gif": ".gif",
    "image/bmp": ".bmp",
    "image/webp": ".webp",
    "image/avif": ".avif",
}

TYPE_MAX_CHARS = 64
VARIANT_MAX_CHARS = 32
TITLE_MAX_CHARS = 100
FILE_NAME_MAX_CHARS = 128
_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]*")
_FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ ()-]*")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_MODULE_NAME_MAX_CHARS = 255  # transforms.module_name

PDF_MAGIC = b"%PDF-"


def check_slug(name: str, value: str, limit: int) -> str:
    """VALUE as a slug (lowercase letters, digits, `_` and `-`, starting with a letter or digit), or a ToolError."""
    if not isinstance(value, str) or len(value) > limit or not _SLUG.fullmatch(value):
        raise ToolError(
            f"{name} must be a slug of 1 to {limit} characters: lowercase letters, digits, _ and -, starting with a "
            "letter or digit (e.g. text_translation)."
        )
    return value


def check_title(title: str) -> str:
    flat = re.sub(r"\s+", " ", title or "").strip()
    if not flat or len(flat) > TITLE_MAX_CHARS or _CONTROL.search(flat):
        raise ToolError(f"title must be 1 to {TITLE_MAX_CHARS} characters of plain text (the tab's label).")
    return flat


def check_display(display: str) -> str:
    if display not in DISPLAYS:
        hint = " For JSON use display monaco with a file_name ending in .json." if display == "json" else ""
        raise ToolError(f"display must be one of {', '.join(DISPLAYS)}: the ones the file viewer shows.{hint}")
    return display


def check_file_name(file_name: str) -> str:
    if (
        not isinstance(file_name, str)
        or len(file_name) > FILE_NAME_MAX_CHARS
        or not _FILE_NAME.fullmatch(file_name)
        or file_name.lower().endswith(".zip")
    ):
        raise ToolError(
            f"file_name must be 1 to {FILE_NAME_MAX_CHARS} characters: letters, digits, space, . _ - ( ), starting "
            "with a letter or digit, and not a .zip (the viewer opens those as files)."
        )
    return file_name


def default_file_name(type_: str, variant: str | None, display: str, image_type: str | None = None) -> str:
    stem = f"{type_}-{variant}" if variant else type_
    extension = _IMAGE_EXTENSIONS.get(image_type or "", ".img") if display == "image" else _EXTENSIONS[display]
    return stem + extension


def module_name(username: str, type_: str, variant: str | None, agent_name: str | None = None) -> str:
    """`<namespace>:<type>[:<variant>]`, the transform's module_name: what a later call with the same type and variant
    replaces. The namespace is the agent's (`agent:<agent_name>`) for an agent run's call, so its next run on the file
    replaces it whoever starts it, and the user's (`mcp:<username>`) for an outside caller's (actions.namespace)."""
    name = f"{namespace(username, agent_name)}:{type_}" + (f":{variant}" if variant else "")
    if len(name) > _MODULE_NAME_MAX_CHARS:  # can't happen with the limits above; a guard against changing them
        raise ToolError("The transform's name is too long.")
    return name


# --- checking content against its display ---------------------------------------------------------------------------


class ContentCheck:
    """Checks content, fed in chunks, against DISPLAY: text displays must decode as UTF-8, pdf must start with %PDF-,
    image must be a raster image (PNG, JPEG, GIF, BMP, WebP, AVIF) by its first bytes. ToolError when it isn't."""

    def __init__(self, display: str):
        self.display = display
        self.size = 0
        self._head = b""
        self._decoder = codecs.getincrementaldecoder("utf-8")("strict") if display in TEXT_DISPLAYS else None
        self.image_type: str | None = None

    def feed(self, chunk: bytes) -> None:
        self.size += len(chunk)
        if len(self._head) < SNIFF_BYTES:
            self._head += chunk[: SNIFF_BYTES - len(self._head)]
        if self._decoder is not None:
            try:
                self._decoder.decode(chunk)
            except UnicodeDecodeError:
                raise ToolError(f"The content is not UTF-8 text, which display {self.display} needs.") from None

    def finish(self) -> None:
        if self.size == 0:
            raise ToolError("The content is empty.")
        if self._decoder is not None:
            try:
                self._decoder.decode(b"", final=True)
            except UnicodeDecodeError:
                raise ToolError(f"The content is not UTF-8 text, which display {self.display} needs.") from None
        elif self.display == "pdf":
            if not self._head.startswith(PDF_MAGIC):
                raise ToolError("The content is not a PDF (it must start with %PDF-), which display pdf needs.")
        elif self.display == "image":
            self.image_type = raster_type(self._head)
            if self.image_type is None:
                raise ToolError(
                    "The content is not a PNG, JPEG, GIF, BMP, WebP or AVIF image, which display image needs "
                    "(SVG is not accepted)."
                )


# --- attaching --------------------------------------------------------------------------------------------------------

UNKNOWN_FILE = "The file is gone, or no longer in a project you can reach. Nothing was attached."
INSERT_FAILED = (
    "The transform could not be recorded (the file may be gone, or no longer in a project you can reach). Nothing "
    "was attached."
)
PROJECT_CLOSED = "The file's project has ended and takes no new data. Nothing was attached."
STORAGE_FAILED = "Object storage could not be written just now. Nothing was attached; try again shortly."


@dataclass(frozen=True)
class Attached:
    transform_id: int
    transform_object_id: UUID
    replaced: int  # this namespace's earlier transforms of the file that this one replaced


def _file_project(object_id: UUID) -> UUID | None:
    """The project of the file OBJECT_ID as the bound caller sees it (None: not visible)."""
    with user_db().connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT project_id FROM files_enriched WHERE object_id = %s", (object_id,))
        row = cur.fetchone()
        return row[0] if row is not None else None


def _insert(object_id: UUID, transform: Transform, module: str) -> tuple[int, list[UUID]]:
    """Write the row in place of MODULE's earlier ones on the file (one transaction, as the caller)."""
    with user_db().connection() as conn:
        replaced = replace_module_transforms_psycopg(conn, object_id, module, [transform])
        with conn.cursor() as cur:
            cur.execute(
                "SELECT transform_id FROM transforms WHERE object_id = %s AND transform_object_id = %s",
                (object_id, transform.object_id),
            )
            row = cur.fetchone()
        if row is None:
            raise RuntimeError("the transform row was not written")
        return int(row[0]), replaced


async def _delete_object(storage: Any, stored: UUID, project_id: UUID) -> None:
    """Best effort, as POST /files does for an upload whose submission failed."""
    try:
        await storage.delete_object(stored, project_id=project_id)
    except Exception:
        logger.warning("Could not delete a transform object whose row was not written", transform_object_id=stored)


async def attach_transform(
    object_id: UUID,
    data: bytes | Path,
    type: str,  # noqa: A002  # the transforms column
    title: str,
    display: str,
    file_name: str,
    module_name: str,
    action_id: int,
    *,
    default_display: bool = False,
) -> Attached:
    """Store DATA (bytes, or a file at that path) as a transform of the file OBJECT_ID, as the bound caller.
    DEFAULT_DISPLAY: the file page opens on it (metadata `default_display`; an agent run's transform, as the agents
    marked theirs before they wrote through this server; never an outside client's).

    Checks the file is visible to the caller first, stores the object, then writes the row (in place of MODULE_NAME's
    earlier ones on the file: common.transforms_store) with the metadata the file viewer reads. If the row can't be
    written the stored object is deleted (best effort). Replaced objects nothing refers to any more are deleted after.
    ToolError for an unknown file or a storage failure."""
    project_id = await asyncio.to_thread(_file_project, object_id)
    if project_id is None:
        raise ToolError(UNKNOWN_FILE)
    storage = content.get_storage()
    try:
        # Stored under the file's project, encrypted with its key (refused once the project is closed)
        stored = await (
            storage.upload_file(str(data), project_id=project_id)
            if isinstance(data, Path)
            else storage.upload(data, project_id=project_id)
        )
    except ProjectClosedError:
        raise ToolError(PROJECT_CLOSED) from None
    except Exception as e:
        logger.warning("add_transform could not write object storage", action_id=action_id, error=e.__class__.__name__)
        raise ToolError(STORAGE_FAILED) from None
    transform = Transform(
        type=type,
        object_id=stored,
        metadata={
            "file_name": file_name,
            "display_type_in_dashboard": display,
            "display_title": title,
            "action_id": action_id,
            **({"default_display": True} if default_display else {}),
        },
    )
    try:
        transform_id, replaced = await asyncio.to_thread(_insert, object_id, transform, module_name)
    except BaseException as e:
        await _delete_object(storage, stored, project_id)
        if is_closed_project_error(e):
            raise ToolError(PROJECT_CLOSED) from None
        if isinstance(e, Exception):
            # Most likely the file went away or out of the caller's projects meanwhile (foreign key, row-level check).
            # The type only: a database error's text can carry the values it was handed
            logger.warning(
                "add_transform could not write the transform row", action_id=action_id, error=e.__class__.__name__
            )
            raise ToolError(INSERT_FAILED) from None
        raise
    if replaced:
        await delete_unused_transform_files_psycopg(user_db().connection, storage, replaced, project_id)
    logger.info(
        "mcp_transform_attached",
        action_id=action_id,
        transform_id=transform_id,
        replaced=len(replaced),
        display=display,
    )
    return Attached(transform_id=transform_id, transform_object_id=stored, replaced=len(replaced))
