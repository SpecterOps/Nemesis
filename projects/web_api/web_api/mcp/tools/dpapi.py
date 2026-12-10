"""submit_dpapi_credential: hand a password, hash or key to Nemesis to unlock DPAPI data in one project, as the caller
(docs/mcp.md, "submit_dpapi_credential").

A write tool (actions.WriteTool): every call goes through the action flow. Outside clients wait for approval by
default (policy.EXTERNAL_DEFAULTS): it starts decryption work with a secret.

The fields are those of POST /dpapi/credentials (common.models2.dpapi.DpapiCredentialRequest), validated by that same
model, and the effect is that route's own code (web_api.main.forward_dpapi_credential), run as the caller who asked (at
approval: rebuilt as they are then): the project must exist, the caller must hold credentials:SubmitDpapi in it, and
it must not have ended; then
file-enrichment uses the credential on that project's masterkeys (and Chromium keys) only.

One project per call, as the route: a credential is stored for, and only decrypts data in, the project it names.
`project` may be left out when the request has an active project (X-Nemesis-Project) or the caller may submit DPAPI
credentials in exactly one project; otherwise the call must name it.

The secret is `value` for every credential type (a password, a hash, a key, PVK data, or the GUID:key pairs of
decrypted masterkeys): it is the tool's one secret argument (WriteTool.secret_arguments), so it is masked in every
answer and the call log, and removed from the action once it is over. No error this module writes repeats it, and the
result has counts only, never key material or GUIDs.

What file-enrichment does is mostly asynchronous: for a password or hash it starts decrypting the project's masterkeys
in the background and answers at once (so there is nothing to count yet); a domain backup key or DPAPI_SYSTEM secret
is stored and the masterkeys it opens are decrypted in the background; decrypted masterkeys are stored one by one
(at most MAX_MASTERKEYS a call); a Chromium app-bound key is stored and the Chromium data it protects is decrypted
before it answers. The route waits at most 30 seconds for it, so one call (and one approval) ends well inside the
60-second request limit.
"""

import asyncio
from collections.abc import Mapping
from typing import Annotated, Any

from common.auth.deps import caller
from common.auth.permissions import Permission
from common.logger import get_logger
from common.models2.api import MAX_PROJECT_LENGTH
from common.models2.dpapi import DpapiCredentialRequest
from fastapi import HTTPException
from pydantic import Field, TypeAdapter, ValidationError
from web_api.mcp.actions import SECRET_MASK, Execution, Performed, Prepared, WriteTool
from web_api.mcp.db import read_connection
from web_api.mcp.server import NemesisMcp, write_annotations

from mcp.server.mcpserver.exceptions import ToolError

NAME = "submit_dpapi_credential"
SECRET = "value"
PASSWORD_TYPES = ("password", "cred_key_ntlm", "cred_key_sha1", "cred_key_pbkdf2")
TYPES = (*PASSWORD_TYPES, "domain_backup_key", "master_key_guid_pair", "dpapi_system", "chromium_app_bound_key")
# Bounds of this tool's own (the route has none): a PVK is a few KB; a call's masterkeys are stored one at a time
MAX_VALUE_CHARS = 65_536
MAX_MASTERKEYS = 200

_REQUEST = TypeAdapter(DpapiCredentialRequest)
UNEXPECTED = "The credential could not be submitted: an unexpected error (web-api's log names its kind)."
logger = get_logger(__name__)


def _main() -> Any:
    from web_api import main  # noqa: PLC0415  (imported late: main imports this package)

    return main


def _secrets(value: Any) -> list[str]:
    """The secret strings in VALUE (the value, or each pair's key_hex), for scrubbing messages."""
    if isinstance(value, str):
        return [value]
    found = []
    for item in value if isinstance(value, list) else []:
        if isinstance(item, Mapping):
            found += [str(v) for v in item.values()]
    return found


def _scrub(text: str, secrets: list[str]) -> str:
    for secret in sorted(secrets, key=len, reverse=True):
        if len(secret) >= 4:
            text = text.replace(secret, SECRET_MASK)
    return text


def _invalid(e: ValidationError, credential_type: str, secrets: list[str]) -> ToolError:
    """The model's complaints in words that name the field and never repeat the secret (pydantic's own text of a
    ValidationError carries the input: it is never used)."""
    problems: list[str] = []
    for error in e.errors(include_input=False, include_url=False):
        loc = [str(x) for x in error.get("loc", ())]
        if loc and loc[0] == credential_type:
            loc = loc[1:]  # the union's tag
        field = ".".join(loc) or "the credential"
        kind = error.get("type")
        if kind == "extra_forbidden":
            problems.append(f"{field} does not go with type {credential_type}")
        elif kind == "missing":
            problems.append(f"{field} is required with type {credential_type}")
        else:
            problems.append(f"{field}: {_scrub(str(error.get('msg', 'invalid')), secrets)}")
    shown = "; ".join(problems[:3]) + (f"; and {len(problems) - 3} more" if len(problems) > 3 else "")
    return ToolError(f"Invalid credential: {shown}.")


def _project(name: str | None) -> tuple[str | None, str | None]:
    """The project the credential is for, looked up as the caller (blocking): (name, None), or (None, why not). NAME
    None: the caller's one project where they may submit DPAPI credentials (the active project when the request has
    one). Whether they may submit there, and whether it still takes data, is checked next (actions.check_project)."""
    if name is not None:
        with read_connection() as conn:
            rows = conn.execute("SELECT name FROM projects WHERE name = %s", (name,)).fetchall()
        if not rows:
            return None, "Unknown project: it does not exist or you have no access to it (get_overview lists yours)."
        return str(rows[0][0]), None
    candidates = caller().projects_with(Permission.CREDENTIALS_SUBMIT_DPAPI)
    if not candidates:
        return None, "You may submit DPAPI credentials in no project you can reach."
    if len(candidates) > 1:
        return None, (
            "You can submit DPAPI credentials in more than one project: name the one the credential is for with "
            "project (get_overview lists yours). A credential unlocks only its own project's data."
        )
    return candidates[0], None


async def prepare(
    type: Annotated[  # noqa: A002  # the field's name in POST /dpapi/credentials
        str, Field(description=f"One of: {', '.join(TYPES)}.", max_length=40)
    ],
    value: Annotated[
        str | list[dict[str, str]],
        Field(
            description=(
                "The secret: password; hash or key as hex; base64 PVK (domain_backup_key); a list of "
                "{guid, key_hex} (master_key_guid_pair)."
            )
        ),
    ],
    project: Annotated[
        str | None,
        Field(description="Defaults to your active or only project.", max_length=255),
    ] = None,
    user_sid: Annotated[str | None, Field(description="Account SID (password, cred_key_* types)")] = None,
    guid: Annotated[str | None, Field(description="For domain_backup_key")] = None,
    domain_controller: Annotated[str | None, Field(description="For domain_backup_key")] = None,
    source: Annotated[str | None, Field(description="For chromium_app_bound_key")] = None,
    browser: Annotated[str | None, Field(description="For chromium_app_bound_key")] = None,
    username: Annotated[str | None, Field(description="For chromium_app_bound_key")] = None,
) -> Prepared:
    if type not in TYPES:
        raise ToolError(f"Unknown type. Valid values: {', '.join(TYPES)}.")
    if type == "master_key_guid_pair":
        if not isinstance(value, list) or not value:
            raise ToolError("value must be a list of {guid, key_hex} objects for type master_key_guid_pair.")
        if len(value) > MAX_MASTERKEYS:
            raise ToolError(f"value has {len(value)} masterkeys; at most {MAX_MASTERKEYS} a call. Split it.")
    elif not isinstance(value, str):
        raise ToolError(f"value must be text for type {type}.")
    elif len(value) > MAX_VALUE_CHARS:
        raise ToolError(f"value is {len(value)} characters, over this tool's limit of {MAX_VALUE_CHARS}.")
    if project is not None and not (0 < len(project) <= MAX_PROJECT_LENGTH and project.strip()):
        raise ToolError("project must be a project's name.")

    found, problem = await asyncio.to_thread(_project, project)
    if found is None:
        raise ToolError(problem or "Unknown project.")
    body: dict[str, Any] = {"type": type, "project": found, "value": value}
    optional = {
        "user_sid": user_sid,
        "guid": guid,
        "domain_controller": domain_controller,
        "source": source,
        "browser": browser,
        "username": username,
    }
    body |= {k: v for k, v in optional.items() if v is not None}
    try:
        request = _REQUEST.validate_python(body)
    except ValidationError as e:
        raise _invalid(e, type, _secrets(value)) from None
    arguments = request.model_dump(mode="json")
    count = f" with {len(value)} masterkeys" if type == "master_key_guid_pair" else ""
    return Prepared(arguments, found, f"Submit a DPAPI {type} credential{count} (decrypts data in its project)")


def _failure(e: HTTPException) -> str:
    """Server-written words for the route's refusal E: its detail can carry file-enrichment's text, never repeated."""
    if e.status_code == 403:
        return (
            "The project does not exist, or you no longer have access to it or may not submit DPAPI credentials in it. "
            "Nothing was submitted."
        )
    if e.status_code == 409:
        return "The project has ended and takes no new data. Nothing was submitted."
    if e.status_code == 400:
        return (
            "file-enrichment refused the credential: it is not in a form it can use, or (chromium_app_bound_key) a "
            "key is already stored for that source, browser and username."
        )
    if e.status_code == 504:
        return (
            "file-enrichment did not answer within 30 seconds: the credential may or may not have been stored, and "
            "decryption may still be running. get_overview(include=['dpapi']) shows the counts."
        )
    if e.status_code == 503:
        return "file-enrichment is not available right now. Nothing was submitted; try again later."
    return f"file-enrichment could not process the credential (HTTP {e.status_code})."


def _summary(credential_type: str, project: str, answer: Any) -> dict[str, Any]:
    """What the call did, in counts: never key material, GUIDs or anything else the answer echoes."""
    outcome = answer.get("result") if isinstance(answer, Mapping) else None
    outcome = outcome if isinstance(outcome, Mapping) else {}
    status = answer.get("status") if isinstance(answer, Mapping) else None
    done: dict[str, Any] = {
        "type": credential_type,
        "project": project,
        "status": status if status in ("success", "partial") else "unknown",
    }
    if credential_type in PASSWORD_TYPES:
        done["decryption"] = (
            "started in the background on the project's masterkeys not yet verified; "
            "get_overview(include=['dpapi']) shows the counts as it goes"
        )
    elif credential_type == "master_key_guid_pair":
        for key, name in (("added", "added"), ("already_exists", "already_stored"), ("conflicts", "conflicts")):
            listed = outcome.get(key)
            done[name] = len(listed) if isinstance(listed, list) else 0
    elif credential_type in ("domain_backup_key", "dpapi_system"):
        done["stored"] = True
        done["decryption"] = "of the project's masterkeys it opens, started in the background"
    else:
        done["stored"] = True
        done["decryption"] = "the project's Chromium data it protects was tried before the answer"
    return done


async def perform(execution: Execution, arguments: dict[str, Any]) -> Performed:
    try:
        request = _REQUEST.validate_python(arguments)
    except ValidationError:
        # The stored arguments were validated when called; never echo them (they hold the secret)
        raise ToolError("The stored credential is no longer valid. Nothing was submitted.") from None
    try:
        # As the caller bound for this action (execution.principal): the route's own project check
        answer = await _main().forward_dpapi_credential(request)
    except HTTPException as e:
        raise ToolError(_failure(e)) from None
    except Exception as e:
        # Not left to the action flow, which logs the traceback: an exception's text could repeat the secret
        logger.warning("submit_dpapi_credential failed unexpectedly", error_type=type(e).__name__)
        raise ToolError(UNEXPECTED) from None
    return Performed(_summary(request.type, request.project, answer))


TOOL = WriteTool(NAME, prepare, perform, secret_arguments=frozenset({SECRET}))


DESCRIPTION = (
    "Submit a DPAPI credential (password, hash or key) to decrypt one project's masterkeys and the data they "
    "protect. Decryption mostly runs in the background; the result has counts only. value is kept secret."
)


def register(server: NemesisMcp) -> None:
    server.add_write_tool(
        TOOL, description=DESCRIPTION, annotations=write_annotations(destructive=False, idempotent=False)
    )
