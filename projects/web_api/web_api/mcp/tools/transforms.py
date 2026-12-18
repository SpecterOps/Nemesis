"""add_transform: attach a document to a file, shown as a tab on its page (a translation, a summary, a report).

Content comes inline (`text`, at most MCP_INLINE_TEXT_CHARS characters) or by upload (`upload=true`): the call then
answers with a single-use URL that takes one PUT of the bytes (at most MCP_MAX_TRANSFORM_BYTES, within
MCP_UPLOAD_TTL_SECONDS; the route is in routes.py). An upload needs the `auto` policy, so no bytes are stored before a
decision; inline text can wait for approval in the action's arguments like any write.

Stored by web_api.mcp.transforms.attach_transform, which runs only here (`perform`, and `upload_effect` for the PUT):
one object plus one transforms row, `module_name` `mcp:<username>:<type>[:<variant>]`. A later call with the same type
and variant replaces it; a different variant (another language) doesn't. Nothing starts an enrichment.
"""

import asyncio
import tempfile
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

from pydantic import Field
from web_api.mcp import transforms as attach
from web_api.mcp.actions import Execution, Performed, Prepared, Upload, WriteTool
from web_api.mcp.db import read_connection
from web_api.mcp.server import NemesisMcp, write_annotations

from mcp.server.mcpserver.exceptions import ToolError

TOOL = "add_transform"
UPLOAD_PATH = "/api/transform-uploads/"  # the PUT route's public path (routes.py; /api is web-api's root path)
UPLOAD_CHUNK_BYTES = 1024 * 1024


def _settings() -> Any:
    from web_api.settings import get_settings  # noqa: PLC0415  (read when asked, not at import)

    return get_settings()


def upload_url_prefix(nemesis_url: str) -> str:
    """Where an upload goes, from NEMESIS_URL (never from a request's headers): <Nemesis URL>/api/transform-uploads/."""
    return nemesis_url.rstrip("/") + UPLOAD_PATH


def _file_project(object_id: UUID) -> UUID | None:
    with read_connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT project_id FROM files_enriched WHERE object_id = %s", (object_id,))
        row = cur.fetchone()
    return row[0] if row else None


async def prepare(
    object_id: Annotated[str, Field(description="The file the document belongs to")],
    type: Annotated[  # noqa: A002  # the parameter's name in the tool's schema
        str, Field(description="What it is, as a slug: text_translation, text_summary, analysis_report")
    ],
    title: Annotated[str, Field(description="The tab's label")],
    display: Annotated[
        str, Field(description="How the viewer shows it: markdown, monaco (code, JSON), csv, pdf or image")
    ] = "markdown",
    file_name: Annotated[str | None, Field(description="Download name; derived when omitted")] = None,
    variant: Annotated[
        str | None,
        Field(description="Slug telling apart several of one type (e.g. french), so neither replaces the other"),
    ] = None,
    text: Annotated[str | None, Field(description="The content, inline")] = None,
    upload: Annotated[
        bool, Field(description="true: get a URL to PUT the content to instead (large or binary)")
    ] = False,
) -> Prepared:
    try:
        oid = UUID(str(object_id))
    except ValueError:
        raise ToolError("object_id must be a file's object_id (a UUID).") from None
    kind = attach.check_slug("type", type, attach.TYPE_MAX_CHARS)
    shown_as = attach.check_display(display)
    label = attach.check_title(title)
    if variant is not None:
        attach.check_slug("variant", variant, attach.VARIANT_MAX_CHARS)
    if file_name is not None:
        attach.check_file_name(file_name)
    if (text is None) == (not upload):
        raise ToolError("Give exactly one of text (the content inline) and upload=true (a URL to PUT it to).")
    settings = _settings()
    arguments: dict[str, Any] = {
        "object_id": str(oid),
        "type": kind,
        "title": label,
        "display": shown_as,
        "file_name": file_name,
        "variant": variant,
    }
    if text is not None:
        cap = settings.mcp_inline_text_chars
        if shown_as not in attach.TEXT_DISPLAYS:
            raise ToolError(f"display {shown_as} takes binary content: use upload=true instead of text.")
        if not text.strip():
            raise ToolError("text is empty.")
        if len(text) > cap:
            raise ToolError(
                f"text is {len(text)} characters, over this server's inline limit of {cap}: use upload=true and PUT "
                "the content to the URL it returns."
            )
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            raise ToolError("text holds characters that are not valid Unicode (lone surrogates).") from None
        arguments["text"] = text
        arguments["file_name"] = file_name or attach.default_file_name(kind, variant, shown_as)
    project_id = await asyncio.to_thread(_file_project, oid)
    if project_id is None:
        raise ToolError(f"Unknown object_id: {oid}")
    if text is not None:
        summary = f"Attach a {shown_as} document ({kind}{', ' + variant if variant else ''}; {len(text)} characters)"
        return Prepared(arguments, project_id, summary + " to one file")
    summary = f"Attach an uploaded {shown_as} document ({kind}{', ' + variant if variant else ''}) to one file"
    max_bytes = settings.mcp_max_transform_bytes
    return Prepared(
        arguments,
        project_id,
        summary,
        upload=Upload(
            url=upload_url_prefix(settings.nemesis_url),
            max_bytes=max_bytes,
            ttl_seconds=settings.mcp_upload_ttl_seconds,
        ),
    )


async def _attach(execution: Execution, arguments: dict[str, Any], data: bytes | Path, file_name: str) -> Performed:
    name = attach.module_name(
        execution.principal.username, arguments["type"], arguments.get("variant"), execution.agent_name
    )
    done = await attach.attach_transform(
        UUID(arguments["object_id"]),
        data,
        arguments["type"],
        arguments["title"],
        arguments["display"],
        file_name,
        name,
        execution.action_id,
        # The file page opens on an agent's document (the built-in summarizer's, translator's, credential analysis), as
        # it did before agents wrote through this server; an outside client's never takes the page over
        default_display=execution.agent_name is not None,
    )
    return Performed(
        {
            "object_id": arguments["object_id"],
            "transform_id": done.transform_id,
            "transform_object_id": str(done.transform_object_id),
            "module_name": name,
            "replaced": done.replaced,
        }
    )


async def perform(execution: Execution, arguments: dict[str, Any]) -> Performed:
    """The inline effect (auto now, or at approval). An upload's effect is upload_effect, run by the PUT route."""
    text = arguments.get("text")
    if not isinstance(text, str):
        raise ToolError("This action's content comes by upload: PUT it to the URL add_transform returned.")
    data = text.encode("utf-8")
    check = attach.ContentCheck(arguments["display"])
    check.feed(data)
    check.finish()
    return await _attach(execution, arguments, data, arguments["file_name"])


class UploadFailed:
    """How an upload's effect failed, for the route's status code: TOO_LARGE (413), REJECTED (422: not what its display
    needs)."""

    def __init__(self) -> None:
        self.too_large = False
        self.rejected = False


def _new_spool() -> Any:
    """A temporary file for an upload's bytes (on disk: an upload may be MCP_MAX_TRANSFORM_BYTES); upload_effect closes
    and removes it."""
    return tempfile.NamedTemporaryFile(prefix="mcp-transform-", delete=False)  # noqa: SIM115


def upload_effect(
    body: AsyncIterator[bytes], max_bytes: int, failed: UploadFailed
) -> Callable[[Execution, dict[str, Any]], Awaitable[Performed]]:
    """The effect of an add_transform upload, for actions.receive_upload: read BODY to a temporary file (never all in
    memory), refusing it as soon as it passes MAX_BYTES and checking it against its display while it streams, then
    attach it. FAILED says why it was refused."""

    async def effect(execution: Execution, arguments: dict[str, Any]) -> Performed:
        check = attach.ContentCheck(arguments["display"])
        spool = await asyncio.to_thread(_new_spool)
        path = Path(spool.name)
        try:
            try:
                async for chunk in body:
                    if not chunk:
                        continue
                    if check.size + len(chunk) > max_bytes:
                        failed.too_large = True
                        raise ToolError(f"The upload is larger than max_bytes ({max_bytes}). Nothing was attached.")
                    check.feed(chunk)
                    await asyncio.to_thread(spool.write, chunk)
                check.finish()
            except ToolError:
                failed.rejected = not failed.too_large
                raise
            finally:
                await asyncio.to_thread(spool.close)
            file_name = arguments.get("file_name") or attach.default_file_name(
                arguments["type"], arguments.get("variant"), arguments["display"], check.image_type
            )
            return await _attach(execution, arguments, path, file_name)
        finally:
            await asyncio.to_thread(path.unlink, missing_ok=True)

    return effect


def register(server: NemesisMcp) -> None:
    server.add_write_tool(
        WriteTool(name=TOOL, prepare=prepare, perform=perform),
        description=(
            "Attach a document to a file, shown as a tab on its page: a translation, summary or report. Give the "
            "content as text (markdown by default), or upload=true for large or binary content: the answer then has "
            "an upload_url to PUT the bytes to once, before expires_in seconds. A later call with the same type and "
            "variant replaces your earlier one on that file. Starts no enrichment."
        ),
        annotations=write_annotations(destructive=False, idempotent=True),
    )
