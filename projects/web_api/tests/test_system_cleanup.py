"""POST /system/cleanup wipes every project; queues are purged and workflows reset only after housekeeping succeeds."""

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import web_api.main as main
from auth_helpers import ADMIN, ALPHA_PROJECT_ID, signed_in_as


def _response(status_code: int = 200, body=None, text: str = "") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = body if body is not None else {"message": "Cleanup job triggered successfully"}
    resp.text = text
    return resp


@pytest.fixture
def services(monkeypatch):
    """Mock housekeeping (via Dapr), the RabbitMQ queue monitor and the workflow reset."""
    dapr = AsyncMock(return_value=_response())
    monkeypatch.setattr(main, "_dapr_request", dapr)

    monitor = MagicMock()
    monitor.purge_all_rabbitmq_queues = AsyncMock(return_value={"status": "success"})
    monitor_cls = MagicMock()
    monitor_cls.return_value.__aenter__ = AsyncMock(return_value=monitor)
    monitor_cls.return_value.__aexit__ = AsyncMock(return_value=None)
    monkeypatch.setattr(main, "WorkflowQueueMonitor", monitor_cls)

    reset = AsyncMock(return_value=3)
    monkeypatch.setattr(main, "reset_workflows", reset)
    return dapr, monitor.purge_all_rabbitmq_queues, reset


class TestCleanupEndpoint:
    def test_full_wipe_purges_and_resets_after_housekeeping(self, client, services):
        dapr, purge, reset = services
        order = []
        dapr.side_effect = lambda *a, **kw: order.append("housekeeping") or _response()
        purge.side_effect = lambda: order.append("purge") or {"status": "success"}

        response = client.post("/system/cleanup")

        assert response.status_code == 200
        assert dapr.await_args.kwargs["json_body"] == {"all": True}
        assert order == ["housekeeping", "purge"]
        reset.assert_awaited_once_with()
        services_result = response.json()["services"]
        assert services_result["queues"] == {"status": "success"}
        assert services_result["workflows"] == {"status": "success", "message": "Deleted 3 workflow rows"}

    def test_a_body_from_an_older_client_cannot_narrow_the_wipe(self, client, services):
        dapr, purge, _ = services
        response = client.post("/system/cleanup", json={"expiration": "2026-01-01T00:00:00Z"})

        assert response.status_code == 200
        assert dapr.await_args.kwargs["json_body"] == {"all": True}
        purge.assert_awaited_once()

    def test_housekeeping_http_error_is_502_without_purge(self, client, services):
        dapr, purge, reset = services
        dapr.return_value = _response(status_code=500, text="boom")

        response = client.post("/system/cleanup")

        assert response.status_code == 502
        detail = response.json()["detail"]
        assert "Housekeeping service failed" in detail
        assert "HTTP 500" in detail
        assert "nothing was cleaned up or purged" in detail
        purge.assert_not_awaited()
        reset.assert_not_awaited()

    def test_housekeeping_reported_error_is_502_without_purge(self, client, services):
        dapr, purge, reset = services
        dapr.return_value = _response(body={"message": "Service not initialized yet", "status": "error"})

        response = client.post("/system/cleanup")

        assert response.status_code == 502
        detail = response.json()["detail"]
        assert "Service not initialized yet" in detail
        assert "nothing was cleaned up or purged" in detail
        assert "status" not in response.json()
        purge.assert_not_awaited()
        reset.assert_not_awaited()

    def test_housekeeping_reported_error_without_message_is_502(self, client, services):
        dapr, purge, reset = services
        dapr.return_value = _response(body={"status": "error"})

        response = client.post("/system/cleanup")

        assert response.status_code == 502
        assert "unknown error" in response.json()["detail"]
        purge.assert_not_awaited()
        reset.assert_not_awaited()

    def test_success_response_shape_is_unchanged(self, client, services):
        response = client.post("/system/cleanup")

        assert response.status_code == 200
        body = response.json()
        assert set(body) == {"status", "services", "timestamp"}
        assert body["status"] == "completed"
        assert body["services"]["housekeeping"] == {"message": "Cleanup job triggered successfully"}
        assert set(body["services"]) == {"housekeeping", "queues", "workflows"}

    def test_housekeeping_timeout_is_504_without_purge(self, client, services):
        dapr, purge, reset = services
        dapr.side_effect = httpx.ReadTimeout("timed out")

        response = client.post("/system/cleanup")

        assert response.status_code == 504
        purge.assert_not_awaited()
        reset.assert_not_awaited()

    def test_housekeeping_unreachable_is_503_without_purge(self, client, services):
        dapr, purge, reset = services
        dapr.side_effect = httpx.ConnectError("refused")

        response = client.post("/system/cleanup")

        assert response.status_code == 503
        purge.assert_not_awaited()
        reset.assert_not_awaited()

    def test_workflow_reset_failure_is_reported(self, client, services):
        _, purge, reset = services
        reset.side_effect = RuntimeError("db down")

        response = client.post("/system/cleanup")

        assert response.status_code == 200
        purge.assert_awaited_once()
        assert response.json()["services"]["workflows"]["status"] == "error"


class TestResetWorkflows:
    @pytest.mark.asyncio
    async def test_deletes_every_workflow_row(self, monkeypatch):
        cursor = MagicMock(rowcount=7)
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cursor
        pool = MagicMock()
        pool.connection.return_value.__enter__.return_value = conn
        monkeypatch.setattr(main, "get_db_pool", lambda: pool)

        assert await main.reset_workflows() == 7
        cursor.execute.assert_called_once_with("DELETE FROM workflows")

    @pytest.mark.asyncio
    async def test_database_error_propagates(self, monkeypatch):
        pool = MagicMock()
        pool.connection.side_effect = RuntimeError("db down")
        monkeypatch.setattr(main, "get_db_pool", lambda: pool)

        with pytest.raises(RuntimeError):
            await main.reset_workflows()


def test_a_token_limited_to_some_projects_cant_wipe_every_project(test_client, services):
    dapr, purge, reset = services
    limited = ADMIN.__class__(**{**ADMIN.__dict__, "token_project_ids": (ALPHA_PROJECT_ID,)})
    with signed_in_as(limited):
        response = test_client.post("/system/cleanup")
    assert response.status_code == 403
    dapr.assert_not_called()
    purge.assert_not_called()
    reset.assert_not_called()
