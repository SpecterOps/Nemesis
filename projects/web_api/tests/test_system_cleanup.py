"""POST /system/cleanup only purges queues and resets workflows for a successful full wipe (audit finding #162)."""

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import web_api.main as main
from pydantic import ValidationError
from web_api.models.requests import CleanupRequest


def _response(status_code: int = 200, body=None, text: str = "") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = body if body is not None else {"message": "Cleanup job triggered successfully"}
    resp.text = text
    return resp


@pytest.fixture
def services(monkeypatch):
    """Mock housekeeping (via Dapr), the RabbitMQ queue monitor and the workflow-reset NOTIFY."""
    dapr = AsyncMock(return_value=_response())
    monkeypatch.setattr(main, "_dapr_request", dapr)

    monitor = MagicMock()
    monitor.purge_all_rabbitmq_queues = AsyncMock(return_value={"status": "success"})
    monitor_cls = MagicMock()
    monitor_cls.return_value.__aenter__ = AsyncMock(return_value=monitor)
    monitor_cls.return_value.__aexit__ = AsyncMock(return_value=None)
    monkeypatch.setattr(main, "WorkflowQueueMonitor", monitor_cls)

    notify = AsyncMock()
    monkeypatch.setattr(main, "send_postgres_notify", notify)
    return dapr, monitor.purge_all_rabbitmq_queues, notify


class TestCleanupEndpoint:
    @pytest.mark.parametrize("expiration", ["2026-01-01T00:00:00Z", "2026-01-01T02:00:00+02:00"])
    def test_dated_cleanup_does_not_purge_or_reset(self, client, services, expiration):
        dapr, purge, notify = services
        response = client.post("/system/cleanup", json={"expiration": expiration})

        assert response.status_code == 200
        assert dapr.await_args.kwargs["json_body"] == {"expiration": expiration}
        purge.assert_not_awaited()
        notify.assert_not_awaited()
        assert set(response.json()["services"]) == {"housekeeping"}

    def test_default_cleanup_does_not_purge_or_reset(self, client, services):
        dapr, purge, notify = services
        response = client.post("/system/cleanup")

        assert response.status_code == 200
        assert dapr.await_args.kwargs["json_body"] == {}
        purge.assert_not_awaited()
        notify.assert_not_awaited()

    @pytest.mark.parametrize("expiration", ["all", "ALL"])
    def test_full_wipe_purges_and_resets_after_housekeeping(self, client, services, expiration):
        dapr, purge, notify = services
        order = []
        dapr.side_effect = lambda *a, **kw: order.append("housekeeping") or _response()
        purge.side_effect = lambda: order.append("purge") or {"status": "success"}

        response = client.post("/system/cleanup", json={"expiration": expiration})

        assert response.status_code == 200
        assert dapr.await_args.kwargs["json_body"] == {"expiration": "all"}
        assert order == ["housekeeping", "purge"]
        notify.assert_awaited_once_with("nemesis_workflow_reset", "reset")
        services_result = response.json()["services"]
        assert services_result["queues"] == {"status": "success"}
        assert services_result["file_enrichment"]["status"] == "success"

    @pytest.mark.parametrize(
        "expiration", ["not a date", "2026-01-01T00:00:00", "2026-13-01T00:00:00Z", "", "everything"]
    )
    def test_invalid_expiration_is_422_and_nothing_runs(self, client, services, expiration):
        dapr, purge, notify = services
        response = client.post("/system/cleanup", json={"expiration": expiration})

        assert response.status_code == 422
        dapr.assert_not_awaited()
        purge.assert_not_awaited()
        notify.assert_not_awaited()

    @pytest.mark.parametrize("expiration", ["all", "2026-01-01T00:00:00Z"])
    def test_housekeeping_http_error_is_502_without_purge(self, client, services, expiration):
        dapr, purge, notify = services
        dapr.return_value = _response(status_code=500, text="boom")

        response = client.post("/system/cleanup", json={"expiration": expiration})

        assert response.status_code == 502
        detail = response.json()["detail"]
        assert "Housekeeping service failed" in detail
        assert "HTTP 500" in detail
        assert "nothing was cleaned up or purged" in detail
        purge.assert_not_awaited()
        notify.assert_not_awaited()

    @pytest.mark.parametrize("expiration", ["all", "2026-01-01T00:00:00Z"])
    def test_housekeeping_reported_error_is_502_without_purge(self, client, services, expiration):
        dapr, purge, notify = services
        dapr.return_value = _response(body={"message": "Service not initialized yet", "status": "error"})

        response = client.post("/system/cleanup", json={"expiration": expiration})

        assert response.status_code == 502
        detail = response.json()["detail"]
        assert "Service not initialized yet" in detail
        assert "nothing was cleaned up or purged" in detail
        assert "status" not in response.json()
        purge.assert_not_awaited()
        notify.assert_not_awaited()

    def test_housekeeping_reported_error_without_message_is_502(self, client, services):
        dapr, purge, notify = services
        dapr.return_value = _response(body={"status": "error"})

        response = client.post("/system/cleanup", json={"expiration": "all"})

        assert response.status_code == 502
        assert "unknown error" in response.json()["detail"]
        purge.assert_not_awaited()
        notify.assert_not_awaited()

    def test_success_response_shape_is_unchanged(self, client, services):
        response = client.post("/system/cleanup", json={"expiration": "all"})

        assert response.status_code == 200
        body = response.json()
        assert set(body) == {"status", "services", "timestamp"}
        assert body["status"] == "completed"
        assert body["services"]["housekeeping"] == {"message": "Cleanup job triggered successfully"}
        assert set(body["services"]) == {"housekeeping", "queues", "file_enrichment"}

    def test_housekeeping_timeout_is_504_without_purge(self, client, services):
        dapr, purge, notify = services
        dapr.side_effect = httpx.ReadTimeout("timed out")

        response = client.post("/system/cleanup", json={"expiration": "all"})

        assert response.status_code == 504
        purge.assert_not_awaited()
        notify.assert_not_awaited()

    def test_housekeeping_unreachable_is_503_without_purge(self, client, services):
        dapr, purge, notify = services
        dapr.side_effect = httpx.ConnectError("refused")

        response = client.post("/system/cleanup", json={"expiration": "all"})

        assert response.status_code == 503
        purge.assert_not_awaited()
        notify.assert_not_awaited()

    def test_workflow_reset_failure_is_reported(self, client, services):
        _, purge, notify = services
        notify.side_effect = RuntimeError("db down")

        response = client.post("/system/cleanup", json={"expiration": "all"})

        assert response.status_code == 200
        purge.assert_awaited_once()
        assert response.json()["services"]["file_enrichment"]["status"] == "error"


class TestCleanupRequest:
    def test_all_is_normalized(self):
        assert CleanupRequest(expiration=" All ").expiration == "all"
        assert CleanupRequest(expiration="all").is_full_wipe

    def test_datetime_is_not_full_wipe(self):
        request = CleanupRequest(expiration="2026-01-01T00:00:00Z")
        assert request.expiration == "2026-01-01T00:00:00Z"
        assert not request.is_full_wipe

    def test_none_is_allowed(self):
        assert CleanupRequest().expiration is None
        assert not CleanupRequest().is_full_wipe

    @pytest.mark.parametrize("value", ["yesterday", "2026-01-01", "2026-01-01T00:00:00"])
    def test_rejects_non_iso_or_naive(self, value):
        with pytest.raises(ValidationError):
            CleanupRequest(expiration=value)
