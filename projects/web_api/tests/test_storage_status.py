"""Storage-status API tests use a mocked SeaweedFS Prometheus endpoint."""

import asyncio
from unittest.mock import AsyncMock, patch

import pytest
from web_api import main, storage_status


class FakeResponse:
    def __init__(self, text="", error=None):
        self.text = text
        self.error = error

    def raise_for_status(self):
        if self.error:
            raise self.error


def install_fake_client(monkeypatch, response=None, error=None):
    calls = []

    class FakeAsyncClient:
        def __init__(self, *, timeout):
            calls.append(("init", timeout))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return False

        async def get(self, url):
            calls.append(("get", url))
            if error:
                raise error
            return response

    monkeypatch.setattr(storage_status.httpx, "AsyncClient", FakeAsyncClient)
    return calls


@pytest.fixture(autouse=True)
def clean_storage_cache():
    storage_status.clear_storage_status_cache()
    yield
    storage_status.clear_storage_status_cache()


def enable_status(monkeypatch, *, threshold="5"):
    monkeypatch.setenv("DISK_SPACE_ALERTS_ENABLED", "true")
    monkeypatch.setenv("DISK_SPACE_ALERT_THRESHOLD_PERCENT", threshold)
    monkeypatch.setenv("SEAWEEDFS_METRICS_URL", "http://seaweedfs-internal/metrics")


def metrics_text(*samples):
    return "\n".join(
        [
            "# HELP SeaweedFS_volumeServer_resource Resource usage",
            "# TYPE SeaweedFS_volumeServer_resource gauge",
            *samples,
            "",
        ]
    )


def test_storage_status_uses_free_not_avail_and_ignores_other_resources(monkeypatch):
    enable_status(monkeypatch)
    calls = install_fake_client(
        monkeypatch,
        FakeResponse(
            metrics_text(
                'SeaweedFS_volumeServer_resource{name="/data",type="all"} 3.14915545088e+11',
                'SeaweedFS_volumeServer_resource{type="free",name="/data"} 3.898580992e+09',
                'SeaweedFS_volumeServer_resource{name="/data",type="avail"} 7.49425408e+08',
                'SeaweedFS_volumeServer_resource{name="/data",type="extraRAM"} 123',
                'SeaweedFS_volumeServer_resource{name="/data",type="cpu"} 42',
                'SeaweedFS_volumeServer_resource{type="all",name="/data2"} 20000',
                'SeaweedFS_volumeServer_resource{type="free",name="/data2"} 2000',
            )
        ),
    )

    result = asyncio.run(storage_status.get_storage_status())

    assert result.model_dump() == {
        "enabled": True,
        "threshold_percent": 5.0,
        "status": "low",
        "disks": [
            {
                "path": "/data",
                "total_bytes": 314_915_545_088,
                "available_bytes": 3_898_580_992,
                "free_percent": (3_898_580_992 / 314_915_545_088) * 100,
                "low": True,
            },
            {"path": "/data2", "total_bytes": 20_000, "available_bytes": 2_000, "free_percent": 10.0, "low": False},
        ],
    }
    assert calls == [("init", 3.0), ("get", "http://seaweedfs-internal/metrics")]


@pytest.mark.parametrize(("available", "expected"), [(499, "low"), (500, "ok"), (501, "ok")])
def test_low_space_uses_strict_raw_byte_comparison(monkeypatch, available, expected):
    enable_status(monkeypatch)
    install_fake_client(
        monkeypatch,
        FakeResponse(
            metrics_text(
                'SeaweedFS_volumeServer_resource{name="/data",type="all"} 10000',
                f'SeaweedFS_volumeServer_resource{{name="/data",type="free"}} {available}',
            )
        ),
    )

    result = asyncio.run(storage_status.get_storage_status())

    assert result.status == expected
    assert result.disks[0].low is (expected == "low")


@pytest.mark.parametrize(
    "metrics",
    [
        "",
        'other_metric{label="value"} 10',
        metrics_text(
            'SeaweedFS_volumeServer_resource{name="/data",type="extraRAM"} 10',
            'SeaweedFS_volumeServer_resource{name="/data",type="cpu"} 10',
        ),
        metrics_text('SeaweedFS_volumeServer_resource{name="/data",type="all"} 100'),
        metrics_text('SeaweedFS_volumeServer_resource{name="/data",type="free"} 5'),
        metrics_text(
            'SeaweedFS_volumeServer_resource{name="/data",type="all"} 100',
            'SeaweedFS_volumeServer_resource{name="/data",type="all"} 100',
            'SeaweedFS_volumeServer_resource{name="/data",type="free"} 5',
        ),
        metrics_text(
            'SeaweedFS_volumeServer_resource{name="/data",type="all"} 100',
            'SeaweedFS_volumeServer_resource{name="/data",type="free"} 5',
            'SeaweedFS_volumeServer_resource{name="/data",type="free"} 6',
        ),
        metrics_text('SeaweedFS_volumeServer_resource{type="all"} 100'),
        metrics_text('SeaweedFS_volumeServer_resource{name="/data"} 100'),
        metrics_text(
            'SeaweedFS_volumeServer_resource{name="/data",type="all"} NaN',
            'SeaweedFS_volumeServer_resource{name="/data",type="free"} 5',
        ),
        metrics_text(
            'SeaweedFS_volumeServer_resource{name="/data",type="all"} +Inf',
            'SeaweedFS_volumeServer_resource{name="/data",type="free"} 5',
        ),
        metrics_text(
            'SeaweedFS_volumeServer_resource{name="/data",type="all"} -Inf',
            'SeaweedFS_volumeServer_resource{name="/data",type="free"} 5',
        ),
        metrics_text(
            'SeaweedFS_volumeServer_resource{name="/data",type="all"} 10.5',
            'SeaweedFS_volumeServer_resource{name="/data",type="free"} 5',
        ),
        metrics_text(
            'SeaweedFS_volumeServer_resource{name="/data",type="all"} 0',
            'SeaweedFS_volumeServer_resource{name="/data",type="free"} 0',
        ),
        metrics_text(
            'SeaweedFS_volumeServer_resource{name="/data",type="all"} 100',
            'SeaweedFS_volumeServer_resource{name="/data",type="free"} -1',
        ),
        metrics_text(
            'SeaweedFS_volumeServer_resource{name="/data",type="all"} 100',
            'SeaweedFS_volumeServer_resource{name="/data",type="free"} 101',
        ),
        '# TYPE SeaweedFS_volumeServer_resource gauge\nSeaweedFS_volumeServer_resource{name="/data",type="all"} 100\nBAD',
    ],
)
def test_malformed_upstream_metrics_become_unavailable(monkeypatch, metrics):
    enable_status(monkeypatch)
    install_fake_client(monkeypatch, FakeResponse(metrics))

    result = asyncio.run(storage_status.get_storage_status())

    assert result.status == "unavailable"
    assert result.disks == []


def test_upstream_failure_is_unavailable_and_cached(monkeypatch):
    enable_status(monkeypatch)
    calls = install_fake_client(monkeypatch, error=RuntimeError("secret upstream response"))

    first = asyncio.run(storage_status.get_storage_status())
    second = asyncio.run(storage_status.get_storage_status())

    assert first.status == second.status == "unavailable"
    assert len([call for call in calls if call[0] == "get"]) == 1


@pytest.mark.parametrize(
    ("enabled", "threshold"),
    [
        ("no", "invalid"),
        ("false", "NaN"),
        ("sometimes", "5"),
        (" true", "5"),
        ("true", " 5"),
        ("true", "0"),
        ("true", "100"),
        ("true", "NaN"),
    ],
)
def test_disabled_or_invalid_configuration_skips_upstream(monkeypatch, enabled, threshold):
    monkeypatch.setenv("DISK_SPACE_ALERTS_ENABLED", enabled)
    monkeypatch.setenv("DISK_SPACE_ALERT_THRESHOLD_PERCENT", threshold)
    calls = install_fake_client(monkeypatch, FakeResponse(metrics_text()))

    result = asyncio.run(storage_status.get_storage_status())

    assert result.status == "disabled"
    assert result.enabled is False
    assert result.disks == []
    assert calls == []


def test_cache_is_keyed_by_config_and_expires(monkeypatch):
    enable_status(monkeypatch)
    calls = install_fake_client(
        monkeypatch,
        FakeResponse(
            metrics_text(
                'SeaweedFS_volumeServer_resource{name="/data",type="all"} 100',
                'SeaweedFS_volumeServer_resource{name="/data",type="free"} 20',
            )
        ),
    )
    clock = [100.0]
    monkeypatch.setattr(storage_status.time, "monotonic", lambda: clock[0])

    asyncio.run(storage_status.get_storage_status())
    asyncio.run(storage_status.get_storage_status())
    monkeypatch.setenv("DISK_SPACE_ALERT_THRESHOLD_PERCENT", "6")
    asyncio.run(storage_status.get_storage_status())
    clock[0] += storage_status.CACHE_TTL_SECONDS + 1
    asyncio.run(storage_status.get_storage_status())

    assert len([call for call in calls if call[0] == "get"]) == 3


def test_storage_status_route_sets_no_store_header():
    from web_api.models.responses import StorageStatusResponse

    response = main.Response()
    with patch.object(
        main,
        "get_storage_status",
        new_callable=AsyncMock,
        return_value=StorageStatusResponse(enabled=False, threshold_percent=5, status="disabled", disks=[]),
    ) as get_status:
        result = asyncio.run(main.system_storage_status(response))

    get_status.assert_awaited_once()
    assert response.headers["cache-control"] == "no-store"
    assert result.model_dump() == {"enabled": False, "threshold_percent": 5.0, "status": "disabled", "disks": []}


def test_an_external_store_is_disabled_without_calling_seaweedfs(monkeypatch):
    enable_status(monkeypatch)
    monkeypatch.setenv("STORAGE_BACKEND", "s3")
    monkeypatch.setenv("S3_ENDPOINT", "https://s3.us-east-1.amazonaws.com")
    calls = install_fake_client(monkeypatch, FakeResponse(metrics_text()))

    result = asyncio.run(storage_status.get_storage_status())

    assert (result.status, result.enabled, result.disks) == ("disabled", False, [])
    assert calls == []
