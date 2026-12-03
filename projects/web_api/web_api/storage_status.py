"""Safe, cached projection of the bundled SeaweedFS's volume disk capacity (an external S3 store reports no capacity
over S3: the status is "disabled" for STORAGE_BACKEND=s3)."""

import asyncio
import math
import re
import time
from decimal import Decimal

import httpx
from common.logger import get_logger
from common.settings import StorageSettings, load_settings
from prometheus_client.parser import text_string_to_metric_families
from web_api.models.responses import StorageDiskStatus, StorageStatusResponse
from web_api.settings import DiskSpaceSettings

logger = get_logger(__name__)

DEFAULT_THRESHOLD_PERCENT = 5.0
CACHE_TTL_SECONDS = 30.0
REQUEST_TIMEOUT_SECONDS = 3.0


_cache_lock = asyncio.Lock()
_cache: tuple[tuple[str, float], float, StorageStatusResponse] | None = None
_DECIMAL_PERCENT = re.compile(r"^(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)$")


def _configuration() -> tuple[bool, float, str]:
    settings = load_settings(DiskSpaceSettings)  # read per call; an invalid value disables the alerts
    if load_settings(StorageSettings).storage_backend != "seaweedfs":
        # An external store has no disks of ours to watch (and S3 has no capacity API)
        return False, DEFAULT_THRESHOLD_PERCENT, settings.seaweedfs_metrics_url
    enabled_value = settings.disk_space_alerts_enabled
    enabled_value = enabled_value.lower()
    enabled_values = {"true": True, "1": True, "yes": True, "false": False, "0": False, "no": False}
    enabled = enabled_values.get(enabled_value)
    if enabled is not True:
        return False, DEFAULT_THRESHOLD_PERCENT, settings.seaweedfs_metrics_url

    raw_threshold = settings.disk_space_alert_threshold_percent
    url = settings.seaweedfs_metrics_url
    try:
        if not _DECIMAL_PERCENT.fullmatch(raw_threshold):
            raise ValueError
        threshold_decimal = Decimal(raw_threshold)
        if not threshold_decimal.is_finite() or not Decimal(0) < threshold_decimal < Decimal(100):
            raise ValueError
        threshold = float(threshold_decimal)
        if not math.isfinite(threshold) or threshold <= 0:
            raise ValueError
    except (ValueError, ArithmeticError):
        return False, DEFAULT_THRESHOLD_PERCENT, url

    return True, threshold, url


def _unavailable(threshold: float) -> StorageStatusResponse:
    return StorageStatusResponse(enabled=True, threshold_percent=threshold, status="unavailable", disks=[])


def _metric_bytes(value: float) -> int:
    metric_value = Decimal(str(value))
    if not metric_value.is_finite() or metric_value != metric_value.to_integral_value():
        raise ValueError("invalid byte metric")
    return int(metric_value)


def _parse_prometheus_metrics(metrics_text: str, threshold: float) -> StorageStatusResponse:
    disk_metrics: dict[str, dict[str, int]] = {}
    relevant_metrics_found = False

    for family in text_string_to_metric_families(metrics_text):
        if family.name != "SeaweedFS_volumeServer_resource":
            continue
        for sample in family.samples:
            metric_type = sample.labels.get("type")
            if metric_type is None:
                raise ValueError("disk resource metric is missing its type label")
            if metric_type not in {"all", "free"}:
                continue

            relevant_metrics_found = True
            path = sample.labels.get("name")
            if not isinstance(path, str) or not path.strip():
                raise ValueError("disk resource metric is missing its path label")
            path = path.strip()
            path_metrics = disk_metrics.setdefault(path, {})
            if metric_type in path_metrics:
                raise ValueError("duplicate disk resource metric")
            path_metrics[metric_type] = _metric_bytes(sample.value)

    if not relevant_metrics_found or not disk_metrics:
        raise ValueError("disk resource metrics are missing")

    disks = []
    for path, metrics in disk_metrics.items():
        if "all" not in metrics or "free" not in metrics:
            raise ValueError("disk resource metrics are incomplete")
        total_bytes = metrics["all"]
        available_bytes = metrics["free"]
        if total_bytes <= 0 or not 0 <= available_bytes <= total_bytes:
            raise ValueError("invalid disk capacity metrics")

        low = available_bytes * 100 < total_bytes * Decimal(str(threshold))
        disks.append(
            StorageDiskStatus(
                path=path,
                total_bytes=total_bytes,
                available_bytes=available_bytes,
                free_percent=(available_bytes / total_bytes) * 100,
                low=low,
            )
        )

    status = "low" if any(disk.low for disk in disks) else "ok"
    return StorageStatusResponse(enabled=True, threshold_percent=threshold, status=status, disks=disks)


async def _fetch_status(url: str, threshold: float) -> StorageStatusResponse:
    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = await client.get(url)
            response.raise_for_status()
            return _parse_prometheus_metrics(response.text, threshold)
    except Exception as exc:
        # Upstream response data and exception text can contain internal details.
        logger.warning("SeaweedFS disk status unavailable", error_type=type(exc).__name__)
        return _unavailable(threshold)


async def get_storage_status() -> StorageStatusResponse:
    """Return the public storage status without exposing the upstream response."""
    global _cache

    enabled, threshold, url = _configuration()
    if not enabled:
        return StorageStatusResponse(enabled=False, threshold_percent=threshold, status="disabled", disks=[])

    cache_key = (url, threshold)
    async with _cache_lock:
        now = time.monotonic()
        if _cache is not None and _cache[0] == cache_key and _cache[1] > now:
            return _cache[2].model_copy(deep=True)

        result = await _fetch_status(url, threshold)
        _cache = (cache_key, time.monotonic() + CACHE_TTL_SECONDS, result)
        return result.model_copy(deep=True)


def clear_storage_status_cache() -> None:
    """Clear the in-process cache; intended for tests and process maintenance."""
    global _cache
    _cache = None
