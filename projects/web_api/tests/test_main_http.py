"""Tests for the async upstream HTTP calls, enrichment-name validation, timeout middleware and
synthesis date filters in web_api.main (#165, #72, #171, #170)."""

import asyncio
import functools
import json
from typing import ClassVar
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import httpx
import pytest
import web_api.main as main
import web_api.reporting_routes as reporting_routes
from fastapi import HTTPException, Request
from web_api.settings import Settings


def _response(status_code=200, json_body=None, text=None) -> httpx.Response:
    if json_body is not None:
        return httpx.Response(status_code, json=json_body)
    return httpx.Response(status_code, text=text or "")


@pytest.fixture
def http_mock(monkeypatch):
    mock = AsyncMock(return_value=_response(json_body={}))
    monkeypatch.setattr(main, "_http_request", mock)
    return mock


class TestHttpRequestHelper:
    def test_sends_request_with_timeout(self, monkeypatch):
        captured = {}

        def handler(request: httpx.Request) -> httpx.Response:
            captured["method"] = request.method
            captured["body"] = json.loads(request.content)
            captured["timeout"] = request.extensions["timeout"]
            return httpx.Response(200, json={"ok": True})

        monkeypatch.setattr(
            main.httpx, "AsyncClient", functools.partial(httpx.AsyncClient, transport=httpx.MockTransport(handler))
        )
        response = asyncio.run(main._http_request("POST", "http://dapr/x", json_body={"a": 1}, timeout=12))
        assert response.json() == {"ok": True}
        assert captured["method"] == "POST"
        assert captured["body"] == {"a": 1}
        assert captured["timeout"]["read"] == 12
        assert captured["timeout"]["connect"] == main.DAPR_CONNECT_TIMEOUT

    def _capture_headers(self, monkeypatch):
        seen = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers)
            return httpx.Response(200, json={})

        monkeypatch.setattr(
            main.httpx, "AsyncClient", functools.partial(httpx.AsyncClient, transport=httpx.MockTransport(handler))
        )
        return seen

    def test_dapr_request_sends_the_dapr_api_token(self, monkeypatch):
        monkeypatch.setenv("DAPR_API_TOKEN", "tok-123")
        seen = self._capture_headers(monkeypatch)
        asyncio.run(main._dapr_request("GET", "http://localhost:3500/v1.0/invoke/x/method/y", timeout=1))
        assert seen[0]["dapr-api-token"] == "tok-123"

    def test_dapr_request_without_token_sends_no_header(self, monkeypatch):
        monkeypatch.delenv("DAPR_API_TOKEN", raising=False)
        seen = self._capture_headers(monkeypatch)
        asyncio.run(main._dapr_request("GET", "http://localhost:3500/v1.0/invoke/x/method/y", timeout=1))
        assert "dapr-api-token" not in seen[0]

    def test_plain_http_request_never_sends_the_token(self, monkeypatch):
        """Non-Dapr upstreams (e.g. the Traefik API) must not receive the sidecar token."""
        monkeypatch.setenv("DAPR_API_TOKEN", "tok-123")
        seen = self._capture_headers(monkeypatch)
        asyncio.run(main._http_request("GET", "http://traefik:8080/api/x", timeout=1))
        assert "dapr-api-token" not in seen[0]

    def test_timeout_propagates(self, monkeypatch):
        def handler(request):
            raise httpx.ReadTimeout("slow", request=request)

        monkeypatch.setattr(
            main.httpx, "AsyncClient", functools.partial(httpx.AsyncClient, transport=httpx.MockTransport(handler))
        )
        with pytest.raises(httpx.TimeoutException):
            asyncio.run(main._http_request("GET", "http://dapr/x", timeout=1))


class TestListEnrichments:
    def test_returns_upstream_json_with_timeout(self, client, http_mock):
        http_mock.return_value = _response(json_body={"modules": ["yara"]})
        response = client.get("/enrichments")
        assert response.status_code == 200
        assert response.json() == {"modules": ["yara"]}
        assert http_mock.await_args.kwargs["timeout"] == 30

    def test_connection_error_returns_503(self, client, http_mock):
        http_mock.side_effect = httpx.ConnectError("refused")
        assert client.get("/enrichments").status_code == 503

    def test_upstream_error_status_is_passed_through(self, client, http_mock):
        http_mock.return_value = _response(502, text="bad gateway")
        assert client.get("/enrichments").status_code == 502


class TestRunEnrichment:
    @pytest.mark.parametrize("name", ["..", "Yara", "a-b", "a.b", "%2e%2e", "yara%2F..", ""])
    def test_invalid_names_rejected_before_any_call(self, client, http_mock, mock_storage, name):
        response = client.post(f"/enrichments/{name}", json={"object_id": "00000000-0000-0000-0000-0000000000ab"})
        assert response.status_code in (400, 404, 405)
        http_mock.assert_not_called()
        mock_storage.check_file_exists.assert_not_called()

    def test_dotdot_returns_400(self, client, http_mock):
        # Starlette doesn't normalize an encoded "..", so it reaches the route and must be rejected there
        response = client.post("/enrichments/%2E%2E", json={"object_id": "00000000-0000-0000-0000-0000000000ab"})
        assert response.status_code == 400
        http_mock.assert_not_called()

    def test_valid_name_forwards(self, client, http_mock, mock_storage):
        http_mock.return_value = _response(
            json_body={
                "status": "ok",
                "message": "m",
                "instance_id": "i",
                "object_id": "00000000-0000-0000-0000-0000000000ab",
            }
        )
        response = client.post("/enrichments/yara_scanner2", json={"object_id": "00000000-0000-0000-0000-0000000000ab"})
        assert response.status_code == 200
        method, url = http_mock.await_args.args
        assert method == "POST"
        assert url.endswith("/method/enrichments/yara_scanner2")
        assert http_mock.await_args.kwargs["json_body"] == {"object_id": "00000000-0000-0000-0000-0000000000ab"}

    def test_timeout_returns_504(self, client, http_mock, mock_storage):
        http_mock.side_effect = httpx.ReadTimeout("slow")
        assert (
            client.post("/enrichments/yara", json={"object_id": "00000000-0000-0000-0000-0000000000ab"}).status_code
            == 504
        )

    def test_missing_file_returns_404(self, client, http_mock, mock_storage):
        mock_storage.check_file_exists.return_value = False
        assert (
            client.post("/enrichments/yara", json={"object_id": "00000000-0000-0000-0000-0000000000ab"}).status_code
            == 404
        )
        http_mock.assert_not_called()

    @pytest.mark.parametrize(
        ("upstream", "detail"),
        [
            (
                {"detail": "File 00000000-0000-0000-0000-0000000000ab not found"},
                "File 00000000-0000-0000-0000-0000000000ab not found",
            ),
            ({"detail": "Enrichment module 'yara' not found"}, "Enrichment module 'yara' not found"),
            ({}, "Enrichment module 'yara' not found"),
        ],
    )
    def test_upstream_404_detail_is_passed_through(self, client, http_mock, mock_storage, upstream, detail):
        http_mock.return_value = _response(404, json_body=upstream)
        response = client.post("/enrichments/yara", json={"object_id": "00000000-0000-0000-0000-0000000000ab"})
        assert response.status_code == 404
        assert response.json()["detail"] == detail

    def test_validate_enrichment_name_helper(self):
        main.validate_enrichment_name("good_name_1")
        with pytest.raises(main.HTTPException) as exc:
            main.validate_enrichment_name("../x")
        assert exc.value.status_code == 400


class TestAgentRoutes:
    def test_agents_list_uses_async_metadata(self, client, http_mock):
        http_mock.return_value = _response(json_body={"agents": [{"name": "a"}]})
        response = client.get("/agents")
        assert response.json()["total_count"] == 1

    def test_agents_list_timeout_returns_empty(self, client, http_mock):
        http_mock.side_effect = httpx.ReadTimeout("slow")
        response = client.get("/agents")
        assert response.status_code == 200
        assert response.json()["agents"] == []

    def test_spend_data_bad_json_returns_defaults(self, client, http_mock):
        http_mock.return_value = _response(200, text="not json")
        response = client.get("/agents/spend-data")
        assert response.status_code == 200
        assert response.json()["total_spend"] == 0.0

    def test_text_summarizer_timeout_returns_504(self, client, http_mock):
        http_mock.side_effect = httpx.ConnectTimeout("slow")
        assert (
            client.post(
                "/agents/text_summarizer", json={"object_id": "00000000-0000-0000-0000-0000000000ab"}
            ).status_code
            == 504
        )

    def test_translate_connect_error_returns_503(self, client, http_mock):
        http_mock.side_effect = httpx.ConnectError("refused")
        assert (
            client.post("/agents/translate", json={"object_id": "00000000-0000-0000-0000-0000000000ab"}).status_code
            == 503
        )

    @pytest.mark.parametrize(
        ("answer", "status", "message", "details"),
        [
            # Dapr answers for the agents service when it can't reach it
            (
                _response(500, json_body={"errorCode": "ERR_DIRECT_INVOKE", "message": "failed to invoke"}),
                503,
                "isn't reachable",
                "ERR_DIRECT_INVOKE",
            ),
            (_response(500, text="Traceback: KeyError 'model'"), 502, "ran into an error", "KeyError"),
            (_response(403, json_body={"detail": "no access"}), 403, "refused to start", "no access"),
            (
                _response(json_body={"success": False, "error": "file has no text"}),
                502,
                "could not start",
                "file has no text",
            ),
        ],
    )
    def test_a_job_that_did_not_start_is_explained_and_logged(
        self, client, http_mock, monkeypatch, answer, status, message, details
    ):
        logger = MagicMock()
        monkeypatch.setattr(main, "logger", logger)
        http_mock.return_value = answer
        response = client.post("/agents/text_summarizer", json={"object_id": "00000000-0000-0000-0000-0000000000ab"})
        assert response.status_code == status
        body = response.json()
        # A sentence for people, naming the job; the agents service's own answer as the details (for the user only)
        assert message in body["detail"] and "summarization" in body["detail"]
        assert details in body["details"]
        logged = logger.error.call_args or logger.warning.call_args
        assert logged.kwargs["agent"] == "text_summarizer"
        # The answer can quote the file or the model's error: the log names the job, never the answer
        assert details not in str(logged)

    def test_an_unreachable_agents_service_is_logged_with_its_traceback(self, client, http_mock, monkeypatch):
        logger = MagicMock()
        monkeypatch.setattr(main, "logger", logger)
        http_mock.side_effect = httpx.ConnectError("refused")
        response = client.post("/agents/translate", json={"object_id": "00000000-0000-0000-0000-0000000000ab"})
        assert response.json()["details"] == "ConnectError('refused')"
        logger.exception.assert_called_once()


class TestFeatures:
    @pytest.mark.parametrize(
        ("monitoring", "llm", "mounted", "api"),
        [("enabled", "disabled", True, False), ("disabled", "enabled", False, True), ("", "", True, True)],
    )
    def test_features_follow_the_deployment(self, client, monkeypatch, monitoring, llm, mounted, api):
        settings = Settings(
            nemesis_monitoring=monitoring,
            nemesis_llm=llm,
            enable_mounted_containers=mounted,
            enable_container_upload_api=api,
        )
        monkeypatch.setattr(main, "get_settings", lambda: settings)
        assert client.get("/system/features").json() == {
            "monitoring": monitoring == "enabled",
            "llm": llm == "enabled",
            "mounted_containers": mounted,
            "container_upload_api": api,
        }


LLM_ROUTES = [
    ("GET", "/agents", None),
    ("GET", "/agents/spend-data", None),
    ("POST", "/agents/text_summarizer", {"object_id": "00000000-0000-0000-0000-0000000000ab"}),
    ("POST", "/agents/llm_credential_analysis", {"object_id": "00000000-0000-0000-0000-0000000000ab"}),
    ("POST", "/agents/translate", {"object_id": "00000000-0000-0000-0000-0000000000ab"}),
    ("POST", "/chatbot/stream", {"message": "hi"}),
    ("POST", "/reports/source/synthesize?source=host://a", None),
    ("POST", "/reports/system/synthesize", None),
    ("GET", "/connectors", None),
]


class TestWithoutLlm:
    """Without the LLM services (no --llm), their routes answer 404 and nothing is sent to the agents service."""

    @pytest.mark.parametrize(("method", "path", "body"), LLM_ROUTES)
    def test_llm_routes_are_not_found(self, client, http_mock, monkeypatch, method, path, body):
        monkeypatch.setattr(main, "llm_enabled", lambda: False)
        response = client.request(method, path, json=body)
        assert response.status_code == 404
        assert "--llm" in response.json()["detail"]
        http_mock.assert_not_called()

    def test_the_agents_helper_refuses_too(self, monkeypatch, http_mock):
        monkeypatch.setattr(main, "llm_enabled", lambda: False)
        with pytest.raises(HTTPException) as e:
            asyncio.run(main._agents_request("GET", "metadata", timeout=1))
        assert e.value.status_code == 404
        http_mock.assert_not_called()


class TestTimeoutMiddleware:
    def test_timeout_returns_504_json(self):
        async def call_next(request):
            raise TimeoutError

        request = Request({"type": "http", "path": "/workflows/status", "headers": [], "query_string": b""})
        response = asyncio.run(main.timeout_middleware(request, call_next))
        assert response.status_code == 504
        assert json.loads(response.body) == {"detail": "Request timeout"}

    def test_an_agent_start_may_wait_for_its_run(self, monkeypatch):
        seen = {}

        async def wait_for(awaitable, timeout):  # noqa: ASYNC109  # asyncio.wait_for's signature
            seen["timeout"] = timeout
            return await awaitable

        async def call_next(request):
            return "ok"

        monkeypatch.setattr(main.asyncio, "wait_for", wait_for)
        scope = {
            "type": "http",
            "path": "/agents/translator/runs",
            "method": "POST",
            "headers": [],
            "query_string": b"",
        }
        assert asyncio.run(main.timeout_middleware(Request(scope), call_next)) == "ok"
        assert seen["timeout"] > 60 + 10  # wait_seconds is at most 60, the call to the agents service a bit more
        seen.clear()
        asyncio.run(main.timeout_middleware(Request({**scope, "path": "/agent-runs"}), call_next))
        assert seen["timeout"] == 60

    def test_passes_through_response(self):
        sentinel = MagicMock()

        async def call_next(request):
            return sentinel

        request = Request({"type": "http", "path": "/files", "headers": [], "query_string": b""})
        assert asyncio.run(main.timeout_middleware(request, call_next)) is sentinel


class TestSourceSynthesisDateFilters:
    def test_date_filters_passed_to_report(self, client, http_mock, monkeypatch):
        report = MagicMock()
        report.model_dump.return_value = {}
        get_report = MagicMock(return_value=report)
        monkeypatch.setattr(reporting_routes, "get_source_report_data", get_report)
        monkeypatch.setattr(main, "user_db", lambda: "pool")
        http_mock.return_value = _response(json_body={"success": True, "full_report_markdown": "x"})

        response = client.post(
            "/reports/source/synthesize",
            params={"source": "host://a", "start_date": "2026-01-01T00:00:00Z", "end_date": "2026-02-01T00:00:00Z"},
        )
        assert response.status_code == 200
        _, source, start, end = get_report.call_args.args
        assert source == "host://a"
        assert start.isoformat().startswith("2026-01-01")
        assert end.isoformat().startswith("2026-02-01")
        assert http_mock.await_args.kwargs["timeout"] == 120

    def test_no_dates_defaults_to_none(self, client, http_mock, monkeypatch):
        report = MagicMock()
        report.model_dump.return_value = {}
        get_report = MagicMock(return_value=report)
        monkeypatch.setattr(reporting_routes, "get_source_report_data", get_report)
        monkeypatch.setattr(main, "user_db", lambda: "pool")
        http_mock.return_value = _response(500, text="err")

        response = client.post("/reports/source/synthesize", params={"source": "s"})
        assert response.status_code == 503
        assert get_report.call_args.args[2:] == (None, None)


def _completion_event(data: dict) -> dict:
    return {
        "data": data,
        "datacontenttype": "application/json",
        "id": "1",
        "pubsubname": main.WORKFLOW_MONITOR_PUBSUB,
        "source": "test",
        "specversion": "1.0",
        "topic": main.WORKFLOW_MONITOR_COMPLETED_TOPIC,
        "traceid": "",
        "traceparent": "",
        "tracestate": "",
        "type": "com.dapr.event.sent",
    }


COMPLETION_ROUTE = f"/events/{main.WORKFLOW_MONITOR_PUBSUB}/{main.WORKFLOW_MONITOR_COMPLETED_TOPIC}"


class TestWorkflowCompletion:
    def test_updates_progress_and_cleans_up(self, client, monkeypatch):
        update = MagicMock(return_value=True)
        cleanup = MagicMock()
        monkeypatch.setattr(main.container_processor, "update_container_workflow_progress", update)
        monkeypatch.setattr(main.container_processor.progress_tracker, "cleanup", cleanup)
        data = {
            "object_id": "00000000-0000-0000-0000-00000000000a",
            "originating_container_id": "00000000-0000-0000-0000-00000000000c",
            "completed": True,
            "file_size": 5,
        }

        response = client.post(COMPLETION_ROUTE, json=_completion_event(data))
        assert response.status_code == 200
        update.assert_called_once_with(
            UUID("00000000-0000-0000-0000-00000000000c"), file_size=5, increment_completed=True, increment_failed=False
        )
        cleanup.assert_any_call(UUID("00000000-0000-0000-0000-00000000000c"))

    def test_missing_fields_skips_update(self, client, monkeypatch):
        update = MagicMock()
        monkeypatch.setattr(main.container_processor, "update_container_workflow_progress", update)
        response = client.post(
            COMPLETION_ROUTE, json=_completion_event({"object_id": "00000000-0000-0000-0000-00000000000a"})
        )
        assert response.status_code == 200
        update.assert_not_called()

    def test_db_error_is_swallowed(self, client, monkeypatch):
        update = MagicMock(side_effect=RuntimeError("db down"))
        monkeypatch.setattr(main.container_processor, "update_container_workflow_progress", update)
        data = {
            "object_id": "00000000-0000-0000-0000-00000000000a",
            "originating_container_id": "00000000-0000-0000-0000-00000000000c",
            "completed": False,
        }
        response = client.post(COMPLETION_ROUTE, json=_completion_event(data))
        assert response.status_code == 200
        update.assert_called_once_with(
            UUID("00000000-0000-0000-0000-00000000000c"), file_size=0, increment_completed=False, increment_failed=True
        )


PROJECT_A = "00000000-0000-0000-0000-0000000000a1"


class TestDpapiCredentials:
    """DPAPI credentials are scoped to a project: it is required and forwarded to file-enrichment."""

    BODY: ClassVar[dict[str, str]] = {"type": "dpapi_system", "value": "ab" * 40}

    def test_project_is_forwarded(self, client, http_mock):
        http_mock.return_value = _response(json_body={"status": "success"})
        response = client.post("/dpapi/credentials", json={**self.BODY, "project_id": PROJECT_A})
        assert response.status_code == 200
        json_body = http_mock.await_args.kwargs["json_body"]
        # Sent as JSON to file-enrichment: the project as its text, nothing JSON can't carry
        assert json_body["project_id"] == PROJECT_A
        assert json.loads(json.dumps(json_body)) == json_body

    @pytest.mark.parametrize(
        "body", [BODY, {**BODY, "project_id": ""}, {**BODY, "project_id": "proj-a"}, {**BODY, "project": PROJECT_A}]
    )
    def test_missing_or_malformed_project_is_rejected(self, client, http_mock, body):
        assert client.post("/dpapi/credentials", json=body).status_code == 422
        http_mock.assert_not_awaited()
