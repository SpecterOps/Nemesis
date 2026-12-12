"""Tests for /system/health dependency checks (#172) and the cached RabbitMQ secret in queue_monitor (#165)."""

import asyncio
import time
from unittest.mock import AsyncMock, MagicMock

import common.rabbitmq as rabbitmq
import pytest
import web_api.main as main
import web_api.queue_monitor as queue_monitor
from auth_helpers import ALPHA_PROJECT_ID, make_principal, signed_in_as
from common.auth.permissions import Permission
from common.auth.tokens import TokenKind


@pytest.fixture(autouse=True)
def reset_health_cache(monkeypatch):
    monkeypatch.setattr(main, "_health_cache", None)


@pytest.fixture
def checks(monkeypatch):
    db = MagicMock()
    s3 = AsyncMock()
    monkeypatch.setattr(main, "_check_database", db)
    monkeypatch.setattr(main, "_check_storage", s3)
    return db, s3


class TestSystemHealth:
    def test_upload_readiness_returns_only_status_to_an_upload_only_token(self, client, checks):
        uploader = make_principal(
            Permission.FILES_UPLOAD,
            projects=(ALPHA_PROJECT_ID,),
            credential=TokenKind.API,
            token_project_ids=(ALPHA_PROJECT_ID,),
        )
        with signed_in_as(uploader):
            assert client.get("/system/health").status_code == 403
            response = client.get("/system/upload-health")
        assert response.status_code == 200
        assert response.json() == {"status": "healthy"}

    @pytest.mark.parametrize("permissions", [(), (Permission.FILES_LIST,)])
    def test_upload_readiness_requires_upload_permission(self, client, checks, permissions):
        with signed_in_as(make_principal(*permissions)):
            assert client.get("/system/upload-health").status_code == 403
        checks[0].assert_not_called()
        checks[1].assert_not_called()

    def test_healthy_when_dependencies_reachable(self, client, checks):
        response = client.get("/system/health")
        assert response.status_code == 200
        assert response.json() == {"status": "healthy", "checks": {"database": "ok", "storage": "ok"}}

    def test_degraded_when_database_down(self, client, checks):
        checks[0].side_effect = RuntimeError("connection refused")
        response = client.get("/system/health")
        assert response.status_code == 200
        assert response.json() == {"status": "degraded", "checks": {"database": "error", "storage": "ok"}}

    def test_degraded_on_storage_timeout(self, client, monkeypatch, checks):
        monkeypatch.setattr(main, "HEALTH_CHECK_TIMEOUT", 0.05)

        async def slow():
            await asyncio.sleep(0.3)

        checks[1].side_effect = slow
        start = time.monotonic()
        response = client.get("/system/health")
        assert time.monotonic() - start < 0.3
        assert response.json()["checks"]["storage"] == "timeout"
        assert response.json()["status"] == "degraded"

    def test_result_is_cached_briefly(self, client, checks):
        client.get("/system/health")
        client.get("/system/health")
        assert checks[0].call_count == 1

    def test_healthz_liveness_does_not_touch_dependencies(self, client, checks):
        response = client.head("/healthz")
        assert response.status_code == 200
        # Kubernetes' httpGet probes send GET
        assert client.get("/healthz").status_code == 200
        checks[0].assert_not_called()
        checks[1].assert_not_called()

    def test_storage_check_missing_bucket_raises(self, mock_storage):
        mock_storage.bucket_exists.return_value = False
        with pytest.raises(RuntimeError):
            asyncio.run(main._check_storage())

    def test_storage_check_existing_bucket_passes(self, mock_storage):
        mock_storage.bucket_exists.return_value = True
        asyncio.run(main._check_storage())
        mock_storage.bucket_exists.assert_awaited_once_with()

    def test_database_check_uses_pool_timeout(self, monkeypatch):
        pool = MagicMock()
        monkeypatch.setattr(main, "get_db_pool", lambda: pool)
        main._check_database()
        pool.connection.assert_called_once_with(timeout=main.HEALTH_CHECK_TIMEOUT)
        pool.connection.return_value.__enter__.return_value.execute.assert_called_once_with("SELECT 1")


def _secret(store_name, key):
    resp = MagicMock()
    resp.secret = {key: "user" if key == "RABBITMQ_USER" else "pass"}
    return resp


@pytest.fixture
def dapr(monkeypatch):
    rabbitmq.clear_rabbitmq_auth_cache()
    client = MagicMock(get_secret=AsyncMock(side_effect=_secret))
    client.__aenter__.return_value = client
    factory = MagicMock(return_value=client)
    monkeypatch.setattr(rabbitmq, "DaprClient", factory)
    yield client
    rabbitmq.clear_rabbitmq_auth_cache()


async def _enter_twice():
    headers = []
    for _ in range(2):
        async with queue_monitor.WorkflowQueueMonitor() as monitor:
            headers.append(monitor.auth_header)
    return headers


class TestQueueMonitorSecretCache:
    def test_constructor_makes_no_dapr_call(self, dapr):
        queue_monitor.WorkflowQueueMonitor()
        dapr.get_secret.assert_not_called()

    def test_secret_fetched_once_and_reused(self, dapr):
        headers = asyncio.run(_enter_twice())
        assert headers[0] == headers[1] == "Basic dXNlcjpwYXNz"  # base64("user:pass")
        assert dapr.get_secret.call_count == 2  # user + password, once per process

    def test_failed_fetch_is_not_cached(self, dapr):
        dapr.get_secret.side_effect = RuntimeError("secret store down")
        with pytest.raises(RuntimeError):
            asyncio.run(_enter_twice())
        dapr.get_secret.side_effect = _secret
        assert asyncio.run(_enter_twice())[0] == "Basic dXNlcjpwYXNz"

    def test_queue_route_returns_500_when_secret_unavailable(self, client, dapr):
        dapr.get_secret.side_effect = RuntimeError("secret store down")
        assert client.get("/queues").status_code == 500


class TestExternalStoreStartupCheck:
    """With STORAGE_BACKEND=s3, startup checks the bucket once and names the settings when it's unusable."""

    def test_skipped_for_the_bundled_seaweedfs(self, monkeypatch):
        monkeypatch.delenv("STORAGE_BACKEND", raising=False)
        check = AsyncMock()
        monkeypatch.setattr(main, "_check_storage", check)
        assert asyncio.run(main.report_storage_at_startup()) is True
        check.assert_not_called()

    def test_reachable_store(self, monkeypatch):
        monkeypatch.setenv("STORAGE_BACKEND", "s3")
        monkeypatch.setenv("S3_ENDPOINT", "https://s3.us-east-1.amazonaws.com")
        monkeypatch.setattr(main, "_check_storage", AsyncMock(return_value=None))
        assert asyncio.run(main.report_storage_at_startup()) is True

    def test_missing_bucket_is_logged_with_the_settings(self, monkeypatch):
        monkeypatch.setenv("STORAGE_BACKEND", "s3")
        monkeypatch.setenv("S3_ENDPOINT", "http://10.0.0.5:9000")
        monkeypatch.setenv("S3_BUCKET", "nemesis")

        async def missing():
            raise RuntimeError("Bucket 'nemesis' does not exist")

        logged = []
        monkeypatch.setattr(main, "_check_storage", missing)
        monkeypatch.setattr(main.logger, "exception", lambda message, **kw: logged.append((message, kw)))
        assert asyncio.run(main.report_storage_at_startup()) is False
        ((message, fields),) = logged
        assert "S3_BUCKET (it must already exist)" in message
        assert fields == {
            "endpoint": "http://10.0.0.5:9000",
            "bucket": "nemesis",
            "error": "Bucket 'nemesis' does not exist",
        }
