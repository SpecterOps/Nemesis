"""A project typed as a name or an id, and the id Nemesis knows it by (CLI, stress test and connectors)."""

import logging
from uuid import UUID

import httpx
import pytest
from nemesis_cli.config import NemesisConfig, StrictHttpUrl, TokenCredential
from nemesis_cli.nemesis_client import NemesisClient, PreviewNemesisClient
from nemesis_cli.preflight import PreflightError, resolve_project
from nemesis_cli.projects import find_project, parse_project_id, project_lookup_path, unknown_project_message
from nemesis_cli.stress_test import APIStressTest

LOGGER = logging.getLogger(__name__)
PROJECT_ID = UUID("6d4f2c1e-8b3a-4f5d-9e7c-1a2b3c4d5e6f")
PROJECT = {"id": str(PROJECT_ID), "name": "Op-Alpha"}
OTHER = {"id": "11111111-1111-4111-8111-111111111111", "name": "beta"}


# --- nemesis_cli.projects ---


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        (str(PROJECT_ID), PROJECT_ID),
        (f" {str(PROJECT_ID).upper()} ", PROJECT_ID),
        ("00000000-0000-0000-0000-000000000001", UUID(int=1)),
        ("Op-Alpha", None),
        ("", None),
    ],
)
def test_parse_project_id(typed, expected):
    assert parse_project_id(typed) == expected


def test_lookup_path_asks_by_name_for_a_name_and_lists_for_an_id():
    assert project_lookup_path("Op Alpha/2") == "/api/projects?name=Op%20Alpha%2F2"
    assert project_lookup_path(str(PROJECT_ID)) == "/api/projects"


@pytest.mark.parametrize("typed", ["op-alpha", "OP-ALPHA", " Op-Alpha ", str(PROJECT_ID), str(PROJECT_ID).upper()])
def test_find_project_by_name_case_insensitively_or_by_id(typed):
    assert find_project([OTHER, PROJECT], typed) == PROJECT


def test_find_project_misses():
    assert find_project([OTHER], "Op-Alpha") is None
    assert find_project([OTHER], str(PROJECT_ID)) is None
    # A name that looks like another project's id is not taken for that project's name
    assert find_project([{"id": str(PROJECT_ID), "name": OTHER["id"]}], OTHER["id"]) is None


@pytest.mark.parametrize("answer", [{"projects": []}, [{"name": "x"}], [{"id": "x"}], ["x"], None])
def test_find_project_rejects_an_answer_that_is_not_a_project_list(answer):
    with pytest.raises(ValueError):
        find_project(answer, "x")


def test_unknown_project_message_names_what_was_typed():
    assert unknown_project_message("Op-Alpha") == (
        "Project 'Op-Alpha' does not exist or these credentials can't reach it."
    )


# --- connectors: preflight.resolve_project ---


def nemesis_client(handler) -> NemesisClient:
    cfg = NemesisConfig(url=StrictHttpUrl("https://nemesis.local"), credential=TokenCredential(token="nem_t"))
    return NemesisClient(cfg, transport=httpx.MockTransport(handler))


@pytest.mark.asyncio
async def test_connector_looks_a_name_up_once_with_its_token():
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=[PROJECT])

    async with nemesis_client(handler) as client:
        assert await resolve_project(client, "op-alpha", logger=LOGGER) == PROJECT_ID
    assert len(requests) == 1
    assert str(requests[0].url) == "https://nemesis.local/api/projects?name=op-alpha"
    assert requests[0].headers["authorization"] == "Bearer nem_t"


@pytest.mark.asyncio
async def test_connector_takes_an_id_it_can_reach():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/projects" and not request.url.query
        return httpx.Response(200, json=[OTHER, PROJECT])

    async with nemesis_client(handler) as client:
        assert await resolve_project(client, str(PROJECT_ID), logger=LOGGER) == PROJECT_ID


@pytest.mark.asyncio
@pytest.mark.parametrize("typed", ["nope", "55555555-5555-4555-8555-555555555555"])
async def test_connector_stops_on_an_unknown_project_naming_it(typed):
    async with nemesis_client(lambda _r: httpx.Response(200, json=[OTHER])) as client:
        with pytest.raises(PreflightError, match=f"Project '{typed}' does not exist"):
            await resolve_project(client, typed, logger=LOGGER)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (httpx.Response(401, json={"detail": "Authentication required"}), "HTTP 401"),
        (httpx.Response(200, json={"not": "a list"}), "something unexpected"),
        (httpx.Response(200, content=b"not json"), "ValueError|JSONDecodeError"),
        (httpx.Response(200, json=[{"id": "not-a-uuid", "name": "nope"}]), "not a UUID"),
    ],
)
async def test_connector_stops_without_a_usable_answer(response, expected):
    async with nemesis_client(lambda _r: response) as client:
        with pytest.raises(PreflightError, match=expected):
            await resolve_project(client, "nope", logger=LOGGER)


@pytest.mark.asyncio
async def test_dry_run_never_asks_nemesis(capsys):
    preview = PreviewNemesisClient()
    assert await resolve_project(preview, str(PROJECT_ID), logger=LOGGER) == PROJECT_ID
    stand_in = await resolve_project(preview, "Op-Alpha", logger=LOGGER)
    assert stand_in == await resolve_project(preview, "op-alpha", logger=LOGGER)
    assert stand_in != PROJECT_ID


# --- stress test ---


@pytest.mark.asyncio
async def test_stress_test_resolves_its_project_once(tmp_path):
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer

    seen: list[str] = []

    async def projects(request: web.Request) -> web.Response:
        seen.append(request.query_string)
        name = request.query.get("name", "")
        return web.json_response([PROJECT] if name.casefold() == "op-alpha" else [])

    app = web.Application()
    app.router.add_get("/api/projects", projects)
    async with TestClient(TestServer(app)) as http:
        base = str(http.make_url("")).rstrip("/")
        stress = APIStressTest(str(tmp_path), 1, base, "nem_t", "OP-ALPHA")
        assert await stress.resolve_project(http.session) == PROJECT_ID
        missing = APIStressTest(str(tmp_path), 1, base, "nem_t", "nope")
        with pytest.raises(Exception, match="Project 'nope' does not exist"):
            await missing.resolve_project(http.session)
    assert seen == ["name=OP-ALPHA", "name=nope"]
