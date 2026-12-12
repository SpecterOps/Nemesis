"""submit_dpapi_credential without a database: its definition, the validation it shares with POST /dpapi/credentials,
the project it picks, the effect (that route's own code, replaced here), the counts it returns, and the secret, which
must not reach any answer, error, summary, result or log (the action table is faked: fake_actions.py). The project
lookup, row-level security and the secret on a real row run against PostgreSQL in
test_mcp_integration_submit_dpapi.py."""

import json
import uuid
from types import SimpleNamespace
from uuid import UUID

import pytest
import web_api.main as main
from auth_helpers import ALPHA_PROJECT_ID, make_principal
from common.auth.permissions import Permission
from fake_actions import FakeActions
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from mcp_helpers import BASE_URL, NEMESIS_URL, Tokens, call, headers, resolver, result, rpc, text_of
from structlog.testing import capture_logs
from web_api.mcp import actions, policy
from web_api.mcp.policy import Policy, ToolKind
from web_api.mcp.server import NemesisMcp
from web_api.mcp.tools import dpapi, status

BETA_PROJECT_ID = UUID("00000000-0000-0000-0000-00000000be7a")
GAMMA_PROJECT_ID = UUID("00000000-0000-0000-0000-00000000c0de")
OLD_PROJECT_ID = UUID("00000000-0000-0000-0000-00000000001d")

SUBMITTER = make_principal(
    Permission.FILES_LIST, Permission.FILES_VIEW, Permission.CREDENTIALS_SUBMIT_DPAPI, username="alice"
)
NO_SUBMIT = make_principal(
    Permission.FILES_LIST,
    Permission.FILES_VIEW,
    Permission.CREDENTIALS_VIEW_DPAPI,
    Permission.CREDENTIALS_VIEW_CHROMIUM,
    username="bob",
)
SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
PASSWORD = "Winter2025!SuperSecretPassw0rd"
# Hex secrets whose text is easy to find anywhere it leaks
NTLM = "ab" * 16
SHA1 = "cd" * 20
PBKDF2 = "ef" * 16
SYSTEM = "0f" * 40
CHROMIUM = "1a" * 32
PVK = "UFZLLWJsb2ItdGhhdC1pcy1hLXNlY3JldA=="
MK_GUID = "11111111-2222-3333-4444-555555555555"
MK_KEY = "9e" * 64

VALID = {
    "password": {"type": "password", "value": PASSWORD, "user_sid": SID},
    "cred_key_ntlm": {"type": "cred_key_ntlm", "value": NTLM, "user_sid": SID},
    "cred_key_sha1": {"type": "cred_key_sha1", "value": SHA1, "user_sid": SID},
    "cred_key_pbkdf2": {"type": "cred_key_pbkdf2", "value": PBKDF2, "user_sid": SID},
    "domain_backup_key": {"type": "domain_backup_key", "value": PVK, "guid": str(uuid.uuid4())},
    "master_key_guid_pair": {"type": "master_key_guid_pair", "value": [{"guid": MK_GUID, "key_hex": MK_KEY}]},
    "dpapi_system": {"type": "dpapi_system", "value": SYSTEM},
    "chromium_app_bound_key": {"type": "chromium_app_bound_key", "value": CHROMIUM, "source": "WS01"},
}
SECRETS = [PASSWORD, NTLM, SHA1, PBKDF2, SYSTEM, CHROMIUM, PVK, MK_KEY]


def _leaks(text: str) -> list[str]:
    return [s for s in SECRETS if s in text]


@pytest.fixture
def flow(monkeypatch):
    """The real tool and get_action on a server of their own, write tools on, the action table faked, the project
    lookup answering from PROJECTS and the route's shared function replaced."""
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "default")
    store = FakeActions().install(monkeypatch)
    projects = SimpleNamespace(reachable=[ALPHA_PROJECT_ID])

    def lookup(project_id):
        if project_id is None:
            if len(projects.reachable) != 1:
                return None, "You can reach more than one project: name the one the credential is for with project_id"
            project_id = projects.reachable[0]
        if project_id not in projects.reachable:
            return None, "Unknown project: it does not exist or you are not assigned to it."
        return project_id, None

    monkeypatch.setattr(dpapi, "_project", lookup)
    sent: list = []
    answer = SimpleNamespace(value={"status": "success", "message": "m", "result": {"status": "success"}}, error=None)

    async def forward(request):
        sent.append(request)
        if answer.error is not None:
            raise answer.error
        return answer.value

    monkeypatch.setattr(main, "forward_dpapi_credential", forward)
    server = NemesisMcp(nemesis_url=NEMESIS_URL, resolve=resolver(), enable_write_tools=True)
    dpapi.register(server)
    status.register(server)
    tokens = Tokens().install(monkeypatch)
    app = FastAPI(root_path="/api", lifespan=lambda _app: server.run())
    app.router.routes.append(server.route())
    with TestClient(app, base_url=BASE_URL) as client:

        def do(tool="submit_dpapi_credential", principal=SUBMITTER, **arguments):
            with capture_logs() as logs:
                response = client.post("/mcp", json=call(tool, arguments), headers=headers(tokens.issue(principal)))
            text, error = text_of(response)
            return text, error, logs

        def listed(principal=SUBMITTER):
            response = client.post("/mcp", json=rpc("tools/list"), headers=headers(tokens.issue(principal)))
            return {t["name"]: t for t in result(response)["tools"]}

        yield SimpleNamespace(do=do, listed=listed, store=store, sent=sent, answer=answer, projects=projects)


# --- registration, policy, annotations ------------------------------------------------------------------------------


def test_it_is_a_write_tool_needing_credentials_submit_that_waits_for_approval_by_default():
    entry = policy.TOOLS["submit_dpapi_credential"]
    assert entry.kind is ToolKind.WRITE and entry.permissions == {Permission.CREDENTIALS_SUBMIT_DPAPI}
    assert policy.EXTERNAL_DEFAULTS["submit_dpapi_credential"] is Policy.APPROVE
    assert dpapi.TOOL.secret_arguments == frozenset({"value"})


def test_its_definition_has_the_routes_fields(flow):
    tool = flow.listed()["submit_dpapi_credential"]
    assert tool["annotations"] == {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": False,
        "openWorldHint": False,
    }
    assert set(tool["inputSchema"]["properties"]) == {
        "type",
        "value",
        "project_id",
        "user_sid",
        "guid",
        "domain_controller",
        "source",
        "browser",
        "username",
    }
    assert set(tool["inputSchema"]["required"]) == {"type", "value"}
    assert "pending_approval" in tool["description"]


def test_the_types_are_exactly_the_routes():
    from typing import get_args

    from common.models2.dpapi import DpapiCredentialRequest

    union = get_args(DpapiCredentialRequest.__value__)[0]
    tags = {get_args(member)[0].model_fields["type"].annotation.__args__[0] for member in get_args(union)}
    assert tags == set(dpapi.TYPES)


def test_a_caller_without_credentials_submit_neither_sees_nor_calls_it(flow):
    assert "submit_dpapi_credential" not in flow.listed(NO_SUBMIT)
    text, error, _ = flow.do(principal=NO_SUBMIT, **VALID["password"])
    assert error and "Unknown tool" in text and flow.store.rows == {}


# --- validation, now: as the route's model, and never repeating the secret --------------------------------------------


@pytest.mark.parametrize("kind", list(VALID))
def test_every_credential_type_is_accepted_and_waits_for_approval(flow, kind):
    text, error, logs = flow.do(**VALID[kind])
    assert not error, text
    (row,) = flow.store.rows.values()
    assert row.status == "pending" and row.project_id == ALPHA_PROJECT_ID
    assert row.arguments["type"] == kind and row.arguments["project_id"] == str(ALPHA_PROJECT_ID)
    assert flow.sent == []
    # The pending action keeps the secret (the write needs it), and nothing shows it
    assert row.arguments["value"] == VALID[kind]["value"]
    assert actions.shown_arguments(row.tool_name, row.arguments)["value"] == actions.SECRET_MASK
    assert not _leaks(row.summary) and kind in row.summary
    assert not _leaks(text) and not _leaks(str(logs))
    (record,) = [r for r in logs if r["event"] == "mcp_tool_call"]
    assert record["arguments"]["value"].endswith((" chars", " items"))  # its size only


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({"type": "cred_key_ntlm", "value": NTLM[:-2] + "zz", "user_sid": SID}, "hex"),
        ({"type": "cred_key_ntlm", "value": NTLM + "ab", "user_sid": SID}, "32 hex"),
        ({"type": "cred_key_sha1", "value": SHA1[:-1], "user_sid": SID}, "40 hex"),
        ({"type": "cred_key_pbkdf2", "value": PBKDF2 + "x", "user_sid": SID}, "32 hex"),
        ({"type": "dpapi_system", "value": SYSTEM[:-2]}, "value"),
        ({"type": "chromium_app_bound_key", "value": CHROMIUM[:-2], "source": "WS01"}, "64 hex"),
        ({"type": "chromium_app_bound_key", "value": CHROMIUM, "source": "   "}, "source"),
        ({"type": "password", "value": PASSWORD}, "user_sid is required"),
        ({"type": "password", "value": PASSWORD, "user_sid": "not-a-sid"}, "user_sid"),
        ({"type": "password", "value": PASSWORD, "user_sid": SID, "guid": MK_GUID}, "guid does not go with"),
        ({"type": "domain_backup_key", "value": PVK, "guid": "nope"}, "guid"),
        ({"type": "domain_backup_key", "value": PVK}, "guid is required"),
        ({"type": "master_key_guid_pair", "value": [{"guid": MK_GUID, "key_hex": "xyz" + MK_KEY}]}, "key_hex"),
        ({"type": "master_key_guid_pair", "value": [{"guid": "bad", "key_hex": MK_KEY}]}, "guid"),
        ({"type": "master_key_guid_pair", "value": PASSWORD}, "list of {guid, key_hex}"),
        ({"type": "master_key_guid_pair", "value": []}, "list of {guid, key_hex}"),
        ({"type": "password", "value": [{"guid": MK_GUID, "key_hex": MK_KEY}], "user_sid": SID}, "must be text"),
        ({"type": "kerberos_ticket", "value": PASSWORD}, "Unknown type"),
        ({"type": "password", "value": "x" * 70_000, "user_sid": SID}, "limit of 65536"),
    ],
)
def test_bad_values_are_refused_now_without_repeating_the_secret(flow, arguments, message):
    text, error, logs = flow.do(**arguments)
    assert error and message in text, text
    assert flow.store.rows == {} and flow.sent == []
    assert not _leaks(text) and not _leaks(str(logs)), text
    assert NTLM[:-2] not in text and PASSWORD not in text


def test_too_many_masterkeys_in_one_call_are_refused(flow):
    pairs = [{"guid": str(uuid.uuid4()), "key_hex": MK_KEY} for _ in range(dpapi.MAX_MASTERKEYS + 1)]
    text, error, _ = flow.do(type="master_key_guid_pair", value=pairs)
    assert error and f"at most {dpapi.MAX_MASTERKEYS}" in text and flow.store.rows == {}


def test_an_argument_that_does_not_fit_is_logged_with_the_secret_masked(flow):
    """The argument check refuses the call before the tool runs; its log record still masks the secret."""
    text, error, logs = flow.do(**VALID["password"], user_sid_typo="x")
    assert error and "Unknown argument" in text
    (record,) = [r for r in logs if r["event"] == "mcp_tool_call"]
    assert record["outcome"] == "invalid_arguments" and record["arguments"]["value"] == f"{len(PASSWORD)} chars"
    assert not _leaks(str(logs)) and not _leaks(text)
    text, error, logs = flow.do(type="password", value=PASSWORD, user_sid=SID, project_id=7)
    assert error and not _leaks(str(logs)) and not _leaks(text)


# --- the project -------------------------------------------------------------------------------------------------------


def test_the_project_defaults_to_the_callers_one_project(flow):
    flow.do(**VALID["dpapi_system"])
    (row,) = flow.store.rows.values()
    assert row.project_id == ALPHA_PROJECT_ID and row.arguments["project_id"] == str(ALPHA_PROJECT_ID)


def test_a_caller_with_several_projects_must_name_one(flow):
    flow.projects.reachable = [ALPHA_PROJECT_ID, BETA_PROJECT_ID]
    both = make_principal(Permission.CREDENTIALS_SUBMIT_DPAPI, projects=(ALPHA_PROJECT_ID, BETA_PROJECT_ID))
    text, error, _ = flow.do(principal=both, **VALID["dpapi_system"])
    assert error and "more than one project" in text and flow.store.rows == {}
    text, error, _ = flow.do(principal=both, **VALID["dpapi_system"], project_id=str(BETA_PROJECT_ID))
    assert not error
    (row,) = flow.store.rows.values()
    assert row.project_id == BETA_PROJECT_ID and row.arguments["project_id"] == str(BETA_PROJECT_ID)


@pytest.mark.parametrize(
    ("project_id", "message"), [(GAMMA_PROJECT_ID, "Unknown project"), (OLD_PROJECT_ID, "has ended")]
)
def test_an_unknown_or_ended_project_is_refused_now(flow, project_id, message):
    flow.projects.reachable = [ALPHA_PROJECT_ID, OLD_PROJECT_ID]
    flow.store.phases[OLD_PROJECT_ID] = "retention"
    both = make_principal(Permission.CREDENTIALS_SUBMIT_DPAPI, projects=(ALPHA_PROJECT_ID, OLD_PROJECT_ID))
    text, error, _ = flow.do(principal=both, **VALID["dpapi_system"], project_id=str(project_id))
    assert error and message in text and flow.store.rows == {}


# --- the effect, and what it returns -----------------------------------------------------------------------------------


@pytest.fixture
def auto(monkeypatch):
    monkeypatch.setattr(policy, "_external_write_policy", lambda: "auto")


def test_auto_runs_the_routes_code_with_the_validated_credential_and_clears_the_secret(flow, auto):
    text, error, logs = flow.do(**VALID["password"])
    assert not error, text
    (request,) = flow.sent
    assert (request.type, str(request.project_id), request.value, request.user_sid) == (
        "password",
        str(ALPHA_PROJECT_ID),
        PASSWORD,
        SID,
    )
    (row,) = flow.store.rows.values()
    assert row.status == "executed" and "value" not in row.arguments and row.arguments["user_sid"] == SID
    assert row.result["decryption"].startswith("started in the background")
    assert not _leaks(text) and not _leaks(str(logs)) and not _leaks(json.dumps(row.result))


def test_masterkey_pairs_come_back_as_counts_only(flow, auto):
    flow.answer.value = {
        "status": "partial",
        "message": "m",
        "result": {"added": [MK_GUID, "a"], "already_exists": ["b"], "conflicts": ["c"], "type": "x"},
    }
    text, error, _ = flow.do(**VALID["master_key_guid_pair"])
    assert not error
    (row,) = flow.store.rows.values()
    assert row.result == {
        "type": "master_key_guid_pair",
        "project_id": str(ALPHA_PROJECT_ID),
        "status": "partial",
        "added": 2,
        "already_stored": 1,
        "conflicts": 1,
    }
    assert MK_GUID not in text and MK_KEY not in text


def test_the_answer_echoed_back_is_never_returned(flow, auto):
    """Whatever file-enrichment answers (a chromium key's source and username, a backup key's id, a message) only the
    counts and fixed words reach the result."""
    flow.answer.value = {"status": "success", "message": f"echo {CHROMIUM}", "result": {"source": CHROMIUM, "id": 4}}
    text, error, _ = flow.do(**VALID["chromium_app_bound_key"])
    assert not error and not _leaks(text)
    (row,) = flow.store.rows.values()
    assert set(row.result) == {"type", "project_id", "status", "stored", "decryption"}


@pytest.mark.parametrize(
    ("refusal", "message"),
    [
        (HTTPException(403, "Project does not exist"), "no longer have access"),
        (HTTPException(409, "ended"), "has ended"),
        (HTTPException(400, f"Invalid credential format: {PASSWORD}"), "refused the credential"),
        (HTTPException(503, "down"), "not available"),
        (HTTPException(504, "timed out"), "may or may not have been stored"),
        (HTTPException(500, f"Error from file enrichment service: {PASSWORD}"), "HTTP 500"),
    ],
)
def test_a_refusal_fails_the_action_without_repeating_what_the_service_said(flow, auto, refusal, message):
    flow.answer.error = refusal
    text, error, logs = flow.do(**VALID["password"])
    assert error and not _leaks(text) and not _leaks(str(logs))
    (row,) = flow.store.rows.values()
    assert row.status == "failed" and message in row.error and not _leaks(row.error)
    assert "value" not in row.arguments


def test_an_unexpected_exception_from_the_effect_echoing_the_secret_reaches_neither_answer_nor_row(flow, auto):
    flow.answer.error = RuntimeError(f"boom {PASSWORD}")
    text, error, logs = flow.do(**VALID["password"])
    assert error and not _leaks(text) and not _leaks(str(logs))
    (row,) = flow.store.rows.values()
    assert row.status == "failed" and row.error == dpapi.UNEXPECTED and "value" not in row.arguments
    assert any(r.get("error_type") == "RuntimeError" for r in logs)


def test_stored_arguments_that_no_longer_validate_fail_without_echo():
    import asyncio

    from mcp.server.mcpserver.exceptions import ToolError

    bad = {"type": "cred_key_ntlm", "project_id": str(ALPHA_PROJECT_ID), "value": PASSWORD, "user_sid": SID}
    with pytest.raises(ToolError) as e:
        asyncio.run(dpapi.perform(SimpleNamespace(), bad))
    assert PASSWORD not in str(e.value)


def test_get_action_masks_the_secret_while_pending(flow):
    flow.do(**VALID["cred_key_ntlm"])
    text, error, logs = flow.do("get_action", action_id=next(iter(flow.store.rows)))
    assert not error and actions.SECRET_MASK in text and not _leaks(text) and not _leaks(str(logs))


# --- the route runs the same code ------------------------------------------------------------------------------------


def test_the_route_runs_the_shared_function(client, monkeypatch):
    seen: list = []

    async def forward(request):
        seen.append((request.type, str(request.project_id)))
        return {"status": "success"}

    monkeypatch.setattr(main, "forward_dpapi_credential", forward)
    response = client.post(
        "/dpapi/credentials", json={"type": "dpapi_system", "value": SYSTEM, "project_id": str(ALPHA_PROJECT_ID)}
    )
    assert response.status_code == 200 and seen == [("dpapi_system", str(ALPHA_PROJECT_ID))]
