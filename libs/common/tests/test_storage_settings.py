"""The object store settings (common.settings.StorageSettings) and the S3 client's HTTP client (common.storage)."""

import base64

import pytest
from common.settings import SettingsError, StorageSettings, load_settings
from common.storage import s3_http_client
from urllib3 import PoolManager, ProxyManager

NAMES = ("STORAGE_BACKEND", "S3_ENDPOINT", "S3_REGION", "S3_BUCKET", "S3_PROXY_URL", "SSL_CERT_FILE")


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    for name in NAMES:
        monkeypatch.delenv(name, raising=False)


def test_defaults_are_the_bundled_seaweedfs():
    s = load_settings(StorageSettings)
    assert (s.storage_backend, s.s3_endpoint, s.s3_host, s.s3_secure) == (
        "seaweedfs", "http://seaweedfs:8333", "seaweedfs:8333", False,
    )  # fmt: skip
    assert (s.s3_region, s.s3_bucket, s.s3_proxy_url) == ("us-east-1", "files", "")


@pytest.mark.parametrize(
    ("endpoint", "host", "secure"),
    [
        ("https://s3.us-east-1.amazonaws.com", "s3.us-east-1.amazonaws.com", True),
        ("http://10.0.0.5:9000/", "10.0.0.5:9000", False),
        ("  https://minio.corp.example:9443  ", "minio.corp.example:9443", True),
    ],
)
def test_external_endpoints(monkeypatch, endpoint, host, secure):
    monkeypatch.setenv("STORAGE_BACKEND", "s3")
    monkeypatch.setenv("S3_ENDPOINT", endpoint)
    s = load_settings(StorageSettings)
    assert (s.storage_backend, s.s3_host, s.s3_secure) == ("s3", host, secure)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("S3_ENDPOINT", "seaweedfs:8333"),  # a scheme is required
        ("S3_ENDPOINT", "ftp://host"),
        ("S3_ENDPOINT", "https://host/bucket"),  # the bucket goes in S3_BUCKET
        ("S3_ENDPOINT", "https://host:99999"),
        ("STORAGE_BACKEND", "minio"),  # an external MinIO is "s3"
        ("S3_PROXY_URL", "https://proxy:3129"),
        ("S3_BUCKET", "  "),
    ],
)
def test_bad_values_name_their_variable(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(SettingsError, match=f"{name}="):
        load_settings(StorageSettings)


def test_direct_client_verifies_tls(monkeypatch):
    client = s3_http_client(load_settings(StorageSettings))
    assert type(client) is PoolManager
    assert client.connection_pool_kw["cert_reqs"] == "CERT_REQUIRED" and client.connection_pool_kw["ca_certs"]
    monkeypatch.setenv("SSL_CERT_FILE", "/etc/ssl/corp.pem")
    assert s3_http_client(load_settings(StorageSettings)).connection_pool_kw["ca_certs"] == "/etc/ssl/corp.pem"


def test_proxied_client_authenticates_to_the_proxy(monkeypatch):
    monkeypatch.setenv("STORAGE_BACKEND", "s3")
    monkeypatch.setenv("S3_ENDPOINT", "https://s3.us-east-1.amazonaws.com")
    monkeypatch.setenv("S3_PROXY_URL", "http://storage:p%40ss%3Aword@egress-proxy:3129")
    client = s3_http_client(load_settings(StorageSettings))
    assert isinstance(client, ProxyManager)
    assert (client.proxy.host, client.proxy.port, client.proxy.auth) == ("egress-proxy", 3129, None)  # not in the URL
    token = client.proxy_headers["proxy-authorization"].removeprefix("Basic ")
    assert base64.b64decode(token).decode() == "storage:p@ss:word"
    assert client.connection_pool_kw["cert_reqs"] == "CERT_REQUIRED"


def test_storage_uses_the_settings(monkeypatch):
    """StorageS3 builds its minio client from the settings, the service's own keys included."""
    from unittest.mock import MagicMock

    import common.storage as storage_module

    monkeypatch.setenv("STORAGE_BACKEND", "s3")
    monkeypatch.setenv("S3_ENDPOINT", "https://minio.corp.example:9443")
    monkeypatch.setenv("S3_REGION", "eu-west-1")
    monkeypatch.setenv("S3_BUCKET", "Nemesis-Files")
    monkeypatch.setenv("S3_ACCESS_KEY", "nemesis-web-api")
    monkeypatch.setenv("S3_SECRET_KEY", "s3cret")
    created = {}
    monkeypatch.setattr(storage_module, "Minio", lambda host, **kw: created.update(host=host, **kw) or MagicMock())
    store = storage_module.StorageS3()
    assert store.bucket_name == "nemesis-files"
    assert created["host"] == "minio.corp.example:9443" and created["secure"] is True
    assert created["region"] == "eu-west-1"
    creds = created["credentials"].retrieve()
    assert (creds.access_key, creds.secret_key, creds.session_token) == ("nemesis-web-api", "s3cret", None)
    assert storage_module.StorageS3(bucket_name="other").bucket_name == "other"


def test_storage_needs_the_service_keys(monkeypatch):
    """Without its keys a service fails at startup, not on its first transfer."""
    import common.storage as storage_module

    monkeypatch.delenv("S3_ACCESS_KEY", raising=False)
    monkeypatch.delenv("S3_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="S3_ACCESS_KEY and S3_SECRET_KEY"):
        storage_module.StorageS3()


def test_storage_settings_hide_the_secret_key(monkeypatch):
    monkeypatch.setenv("S3_SECRET_KEY", "s3cret")
    assert "s3cret" not in repr(load_settings(StorageSettings))
