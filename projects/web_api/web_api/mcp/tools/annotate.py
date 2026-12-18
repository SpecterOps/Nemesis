"""The annotation write tools: triage_finding and tag_file (docs/mcp.md, "Write tools and approval").

Both are actions.WriteTool: `prepare` validates and looks up what the call names as the caller (read_connection, so
a finding or file in a project the caller can't see is an unknown id) and `perform` writes, in one transaction, as
the caller the action runs for (user_db(): nemesis_api under row-level security, whose WITH CHECK refuses a row in
another project even if a lookup were wrong).

triage_finding appends one findings_triage_history entry per finding, as the web interface's triage does; the
findings_triage_history_set_latest trigger then points each finding's triage_* columns at it. The entry is
`automated` (a model chose the value, whoever's token it used), carries the caller's username and the action's id.
All of a call's entries are written together or none is: a finding deleted (or moved out of reach) between the call
and its approval fails the whole action, and nothing is written.

tag_file changes files_enriched.file_tags and adds new tag names to file_tags, as the web interface's tag editor does
(its update_files_enriched_by_pk and insert_file_tags_one mutations), so tags from either are the same. The array is
changed by one UPDATE that computes the new list from the row it locks, so two calls on one file at once each keep
the other's tags. Adding a tag the file has, or removing one it doesn't, changes nothing and says so.

A call that removes tags has the floor APPROVE (Prepared.floor): under the default write policy it waits for approval
as one action, its additions included, even when the file has none of the tags it names (decided from the arguments,
so the same call always gets the same policy). A call that only adds runs at once. Because it can remove, the tool is
annotated destructive.

Tags and explanations are model-written text: they appear in results inside the data block (actions.py puts the
whole result there), and never in an error or a summary, which say counts and positions instead.
"""

import asyncio
import unicodedata
from typing import Annotated, Any, Literal
from uuid import UUID

from common.models import TRIAGE_TEXT_MAX_LENGTH
from pydantic import Field
from web_api.db import user_db
from web_api.mcp.actions import Execution, Performed, Prepared, WriteTool
from web_api.mcp.db import read_connection
from web_api.mcp.policy import Policy
from web_api.mcp.server import NemesisMcp, write_annotations
from web_api.mcp.tools.files import parse_object_id

from mcp.server.mcpserver.exceptions import ToolError

BIGINT_MAX = 9_223_372_036_854_775_807

# --- triage_finding ------------------------------------------------------------------------------------------------

MAX_TRIAGE_FINDINGS = 100
# The values a person may record (findings_triage_history's CHECK; the findings page's triage, through GraphQL, takes
# any of them), but `error`, which nothing writes. `not_triaged` says it was looked at and not decided: the built-in
# triage agent records it for a finding without a summary, and searches count it as untriaged
TriageValue = Literal["true_positive", "false_positive", "needs_review", "not_triaged"]
TRIAGE_VALUES: tuple[str, ...] = ("true_positive", "false_positive", "needs_review", "not_triaged")

# The findings named, with each one's project, as the caller sees them
_FINDINGS_SQL = """
    SELECT f.finding_id, fe.project_id
    FROM findings f JOIN files_enriched fe ON fe.object_id = f.object_id
    WHERE f.finding_id = ANY (%(ids)s::bigint[])
"""

# One entry per finding the caller can still see (row-level security filters the SELECT; its WITH CHECK refuses an
# entry for any other finding)
_TRIAGE_SQL = """
    INSERT INTO findings_triage_history
        (finding_id, username, automated, value, explanation, confidence, true_positive_context, action_id)
    SELECT f.finding_id, %(username)s, true, %(value)s, %(explanation)s, %(confidence)s, %(context)s, %(action_id)s
    FROM findings f
    WHERE f.finding_id = ANY (%(ids)s::bigint[])
    ORDER BY f.finding_id
    RETURNING finding_id
"""


def _text(value: str | None, name: str, *, required: bool) -> str | None:
    """VALUE stripped, within TRIAGE_TEXT_MAX_LENGTH (the columns' size); None when absent and not REQUIRED."""
    text = value.strip() if value is not None else ""
    if not text:
        if required:
            raise ToolError(f"{name} is required: say why, in a sentence or two.")
        return None
    if len(text) > TRIAGE_TEXT_MAX_LENGTH:
        raise ToolError(f"{name} is {len(text)} characters; the most is {TRIAGE_TEXT_MAX_LENGTH}.")
    return text


def _unique(ids: list[int]) -> list[int]:
    """IDS in their order, each once."""
    return list(dict.fromkeys(ids))


async def triage_prepare(
    finding_ids: Annotated[
        list[Annotated[int, Field(ge=1, le=BIGINT_MAX)]],
        Field(min_length=1, max_length=MAX_TRIAGE_FINDINGS, description="Findings of one project."),
    ],
    value: TriageValue,
    explanation: Annotated[str, Field(description="Why (required). Shown to analysts.")],
    confidence: Annotated[float | None, Field(ge=0.0, le=1.0)] = None,
    true_positive_context: Annotated[str | None, Field(description="With true_positive only: the risk.")] = None,
) -> Prepared:
    ids = _unique(finding_ids)
    text = _text(explanation, "explanation", required=True)
    context = _text(true_positive_context, "true_positive_context", required=False)
    if context is not None and value != "true_positive":
        raise ToolError("true_positive_context goes with value true_positive only; leave it out for other values.")

    def lookup() -> dict[int, UUID]:
        with read_connection() as conn, conn.cursor() as cur:
            cur.execute(_FINDINGS_SQL, {"ids": ids})
            return {int(finding_id): project_id for finding_id, project_id in cur.fetchall()}

    found = await asyncio.to_thread(lookup)
    unknown = [i for i in ids if i not in found]
    if unknown:
        # Ids the caller sent (numbers): safe to repeat
        raise ToolError(
            f"Unknown finding_id{'s' if len(unknown) > 1 else ''}: {', '.join(map(str, unknown))} (not found, or in "
            "a project you can't see; search_findings lists them). Nothing was triaged."
        )
    projects = set(found.values())
    if len(projects) > 1:
        raise ToolError(
            f"The findings are in {len(projects)} projects: triage one project's findings per call (get_finding "
            "shows a finding's project). Nothing was triaged."
        )
    arguments = {
        "finding_ids": ids,
        "value": value,
        "explanation": text,
        "confidence": confidence,
        "true_positive_context": context,
    }
    noun = "finding" if len(ids) == 1 else "findings"
    return Prepared(arguments, projects.pop(), f"Triage {len(ids)} {noun} as {value}")


async def triage_perform(execution: Execution, arguments: dict[str, Any]) -> Performed:
    ids = [int(i) for i in arguments["finding_ids"]]
    value = arguments["value"]
    if value not in TRIAGE_VALUES:  # stored by prepare; checked again before it reaches the database
        raise ToolError("The stored triage value is not one this tool writes.")

    def write() -> list[int]:
        with user_db().connection() as conn, conn.cursor() as cur:
            cur.execute(
                _TRIAGE_SQL,
                {
                    "ids": ids,
                    "username": execution.principal.username,
                    "value": value,
                    "explanation": arguments["explanation"],
                    "confidence": arguments.get("confidence"),
                    "context": arguments.get("true_positive_context"),
                    "action_id": execution.action_id,
                },
            )
            written = [int(r[0]) for r in cur.fetchall()]
            if len(written) != len(ids):
                # Raised inside the transaction: it is rolled back, so no entry is kept
                gone = len(ids) - len(written)
                raise ToolError(
                    f"{gone} of the {len(ids)} findings no longer exist or are no longer in a project you can reach, "
                    "so nothing was triaged. Search again and triage the ones that are left."
                )
            return written

    written = await asyncio.to_thread(write)
    return Performed({"triaged": len(written), "value": value, "finding_ids": written})


TRIAGE = WriteTool("triage_finding", triage_prepare, triage_perform)

# --- tag_file ------------------------------------------------------------------------------------------------------

MAX_TAGS_PER_LIST = 50
MAX_TAG_LENGTH = 255  # file_tags.tag_name is VARCHAR(255)

_FILE_SQL = "SELECT project_id FROM files_enriched WHERE object_id = %(oid)s"

# The file's tags after the call, from the row as the UPDATE finds it (locked): its tags in their order, then the new
# ones, each once, without those removed
_NEW_TAGS = """ARRAY(
        SELECT u.tag
        FROM unnest(COALESCE(fe.file_tags, '{}'::text[]) || %(add)s::text[]) WITH ORDINALITY AS u(tag, n)
        WHERE u.tag IS NOT NULL AND NOT (u.tag = ANY (%(remove)s::text[]))
        GROUP BY u.tag
        ORDER BY min(u.n)
    )"""

# Changed only when it changes (no write, and no updated_at bump, for a call that changes nothing). OLD and NEW in
# RETURNING need PostgreSQL 18
_TAG_SQL = f"""
    UPDATE files_enriched AS fe
    SET file_tags = {_NEW_TAGS}
    WHERE fe.object_id = %(oid)s AND COALESCE(fe.file_tags, '{{}}'::text[]) IS DISTINCT FROM {_NEW_TAGS}
    RETURNING COALESCE(old.file_tags, '{{}}'::text[]), new.file_tags
"""  # noqa: S608  # constant text; values are parameters

_CURRENT_TAGS_SQL = "SELECT COALESCE(file_tags, '{}'::text[]) FROM files_enriched WHERE object_id = %(oid)s"

# The shared list of tag names the web interface offers (no project: a name is not data of any one project)
_TAG_NAMES_SQL = "INSERT INTO file_tags (tag_name) SELECT unnest(%(add)s::text[]) ON CONFLICT DO NOTHING"


def _tags(values: list[str] | None, name: str) -> list[str]:
    """VALUES as tags: surrounding whitespace removed, each once, in order. Refuses an empty tag, one over
    MAX_TAG_LENGTH and one with a control character, by position (a tag is never repeated in an error)."""
    tags: list[str] = []
    for position, raw in enumerate(values or [], start=1):
        tag = raw.strip()
        if not tag:
            raise ToolError(f"{name}[{position}] is empty: a tag needs at least one visible character.")
        if len(tag) > MAX_TAG_LENGTH:
            raise ToolError(f"{name}[{position}] is {len(tag)} characters; a tag has at most {MAX_TAG_LENGTH}.")
        if any(unicodedata.category(c) == "Cc" for c in tag):
            raise ToolError(f"{name}[{position}] contains a control character (a newline or tab, for example).")
        if tag not in tags:
            tags.append(tag)
    return tags


async def tag_prepare(
    object_id: Annotated[str, Field(description="The file's object_id.", max_length=64)],
    add: Annotated[list[str] | None, Field(max_length=MAX_TAGS_PER_LIST, description="Tags to add.")] = None,
    remove: Annotated[list[str] | None, Field(max_length=MAX_TAGS_PER_LIST, description="Tags to remove.")] = None,
) -> Prepared:
    oid = parse_object_id(object_id)
    adding, removing = _tags(add, "add"), _tags(remove, "remove")
    if not adding and not removing:
        raise ToolError("Give at least one tag in add or remove.")
    both = [position for position, tag in enumerate(adding, start=1) if tag in removing]
    if both:
        raise ToolError(f"add[{both[0]}] is also in remove: a tag can be added or removed in one call, not both.")

    def lookup() -> UUID | None:
        with read_connection() as conn, conn.cursor() as cur:
            cur.execute(_FILE_SQL, {"oid": oid})
            row = cur.fetchone()
            return row[0] if row is not None else None

    project_id = await asyncio.to_thread(lookup)
    if project_id is None:
        raise ToolError("File not found: check the object_id (search_files lists them).")
    parts = [f"add {len(adding)}" if adding else "", f"remove {len(removing)}" if removing else ""]
    summary = f"Tag a file: {', '.join(p for p in parts if p)} tag{'s' if len(adding) + len(removing) > 1 else ''}"
    # Removing takes away something analysts see (perhaps a tag an analyst set), so a call that removes waits for
    # approval as a whole, adds included; decided from the arguments, not from the file's tags
    floor = Policy.APPROVE if removing else None
    return Prepared({"object_id": str(oid), "add": adding, "remove": removing}, project_id, summary, floor=floor)


async def tag_perform(execution: Execution, arguments: dict[str, Any]) -> Performed:
    oid = parse_object_id(arguments["object_id"])
    adding, removing = list(arguments.get("add") or []), list(arguments.get("remove") or [])
    params = {"oid": oid, "add": adding, "remove": removing}

    def write() -> tuple[list[str], list[str]]:
        with user_db().connection() as conn, conn.cursor() as cur:
            cur.execute(_TAG_SQL, params)
            changed = cur.fetchone()
            if changed is not None:
                before, after = list(changed[0]), list(changed[1])
            else:
                cur.execute(_CURRENT_TAGS_SQL, {"oid": oid})
                row = cur.fetchone()
                if row is None:
                    raise ToolError(
                        "The file no longer exists or is no longer in a project you can reach; nothing was tagged."
                    )
                before = after = list(row[0])
            if adding:
                cur.execute(_TAG_NAMES_SQL, {"add": adding})
            return before, after

    before, after = await asyncio.to_thread(write)
    result: dict[str, Any] = {
        "object_id": str(oid),
        "added": [t for t in adding if t in after and t not in before],
        "removed": [t for t in removing if t in before and t not in after],
    }
    already = [t for t in adding if t in before]
    absent = [t for t in removing if t not in before]
    if already:
        result["already_present"] = already
    if absent:
        result["not_present"] = absent
    result["tags"] = after
    return Performed(result)


TAG = WriteTool("tag_file", tag_prepare, tag_perform)


def register(server: NemesisMcp) -> None:
    server.add_write_tool(
        TRIAGE,
        description=(
            "Triage up to 100 findings of one project as true_positive, false_positive or needs_review (or "
            "not_triaged: looked at, not decided), with an explanation analysts will read. Recorded as automated "
            "triage under your username. false_positive hides a finding from analysts' default view."
        ),
        annotations=write_annotations(destructive=False, idempotent=False),
    )
    server.add_write_tool(
        TAG,
        description=(
            "Add or remove tags on a file (the tags analysts see in the web interface). Adding a tag the file has, "
            "or removing one it lacks, changes nothing. A call that removes tags may wait for approval. Returns the "
            "file's tags after the change."
        ),
        annotations=write_annotations(destructive=True, idempotent=True),
    )
