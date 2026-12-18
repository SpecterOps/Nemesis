"""The pod's AWS web identity (common.aws_auth) and object storage with S3_AUTH=iam. STS is stubbed: no network."""

from datetime import UTC, datetime, timedelta

import botocore.session
import pytest
from botocore.stub import Stubber
from common import aws_auth
from common.aws_auth import AwsAuthError, WebIdentityS3Credentials, aws_session, web_identity

ROLE = "arn:aws:iam::123456789012:role/nemesis-web-api"


@pytest.fixture(autouse=True)
def _fresh_sessions():
    aws_auth._sessions.clear()
    yield
    aws_auth._sessions.clear()


@pytest.fixture
def identity(monkeypatch, tmp_path):
    token = tmp_path / "token"
    token.write_text("jwt-1")
    monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", str(token))
    monkeypatch.setenv("AWS_ROLE_ARN", ROLE)
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.setenv("HOSTNAME", "web-api-7d9f/x")
    # None of these may be used: only the web identity counts
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIASTATICFROMENV")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "static-secret")
    monkeypatch.setenv("HTTPS_PROXY", "http://egress-proxy:3128")
    return token


@pytest.fixture
def sts(monkeypatch):
    """Every STS client the module creates, stubbed; yields (stubber list, created clients)."""
    created = []
    stubbers: list[Stubber] = []
    real_create = botocore.session.Session.create_client

    def create_client(self, service_name, *args, **kwargs):
        client = real_create(self, service_name, *args, **kwargs)
        if service_name == "sts":
            created.append(client)
            stubber = Stubber(client)
            for response, params in pending:
                stubber.add_response("assume_role_with_web_identity", response, params)
            pending.clear()
            stubber.activate()
            stubbers.append(stubber)
        return client

    pending: list[tuple[dict, dict]] = []
    monkeypatch.setattr(botocore.session.Session, "create_client", create_client)
    return pending, created


def _response(n: int, minutes: int = 60) -> dict:
    return {
        "Credentials": {
            "AccessKeyId": f"ASIAKEY{n}xxxxxxxxx",
            "SecretAccessKey": f"secret-{n}",
            "SessionToken": f"session-{n}",
            "Expiration": datetime.now(UTC) + timedelta(minutes=minutes),
        }
    }


def _params(token: str) -> dict:
    return {"RoleArn": ROLE, "RoleSessionName": "web-api-7d9f-x", "WebIdentityToken": token}


@pytest.mark.parametrize(
    ("unset", "named"),
    [
        (("AWS_WEB_IDENTITY_TOKEN_FILE",), "AWS_WEB_IDENTITY_TOKEN_FILE is not set"),
        (("AWS_ROLE_ARN",), "AWS_ROLE_ARN is not set"),
        (("AWS_REGION",), "AWS_REGION is not set"),
        (("AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"), "AWS_WEB_IDENTITY_TOKEN_FILE, AWS_ROLE_ARN are not set"),
    ],
)
def test_a_missing_web_identity_is_named(monkeypatch, identity, unset, named):
    for name in unset:
        monkeypatch.delenv(name)
    with pytest.raises(AwsAuthError, match=named) as caught:
        web_identity("S3_AUTH=iam")
    assert "S3_AUTH=iam" in str(caught.value) and "never used" in str(caught.value)


def test_the_credentials_come_only_from_sts_with_the_token_file(identity, sts):
    pending, created = sts
    pending.append((_response(1), _params("jwt-1")))
    creds = aws_session("test").get_credentials().get_frozen_credentials()
    assert (creds.access_key, creds.secret_key, creds.token) == ("ASIAKEY1xxxxxxxxx", "secret-1", "session-1")
    client = created[0]
    # Regional, unsigned (the token is the proof) and direct: neither HTTPS_PROXY nor the storage proxy
    assert client.meta.endpoint_url == "https://sts.eu-west-1.amazonaws.com"
    assert client.meta.config.proxies == {}
    assert client.meta.config.signature_version is botocore.UNSIGNED


def test_the_credentials_refresh_re_reading_the_token_file(identity, sts):
    pending, _ = sts
    # About to expire: botocore refreshes before handing them out again
    pending.append((_response(1, minutes=5), _params("jwt-1")))
    provider = WebIdentityS3Credentials()
    first = provider.retrieve()
    assert (first.access_key, first.session_token) == ("ASIAKEY1xxxxxxxxx", "session-1")

    identity.write_text("jwt-2")  # the kubelet rotated the projected token
    pending.append((_response(2), _params("jwt-2")))
    second = provider.retrieve()
    assert (second.access_key, second.secret_key, second.session_token) == (
        "ASIAKEY2xxxxxxxxx",
        "secret-2",
        "session-2",
    )
    assert "secret" not in repr(provider) and "ASIA" not in repr(provider)


def test_one_session_per_identity(identity):
    assert aws_session("a") is aws_session("b")


def test_storage_iam_mode_signs_with_the_web_identity(monkeypatch, identity):
    import common.storage as storage_module

    monkeypatch.setenv("STORAGE_BACKEND", "s3")
    monkeypatch.setenv("S3_ENDPOINT", "https://s3.eu-west-1.amazonaws.com")
    monkeypatch.setenv("S3_PROXY_URL", "http://storage:pw@egress-proxy:3129")
    monkeypatch.setenv("S3_AUTH", "iam")
    monkeypatch.delenv("S3_ACCESS_KEY", raising=False)
    monkeypatch.delenv("S3_SECRET_KEY", raising=False)
    created = {}
    monkeypatch.setattr(storage_module, "Minio", lambda host, **kw: created.update(host=host, **kw) or object())
    storage_module.StorageS3()
    assert isinstance(created["credentials"], WebIdentityS3Credentials)
    # S3 itself still goes through the storage proxy
    assert created["http_client"].proxy.host == "egress-proxy"


def test_storage_iam_mode_without_a_web_identity_fails_at_startup(monkeypatch):
    import common.storage as storage_module

    monkeypatch.setenv("S3_AUTH", "IAM")
    for name in ("AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "S3_ACCESS_KEY", "S3_SECRET_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.setattr(storage_module, "Minio", lambda *a, **k: pytest.fail("no client without credentials"))
    with pytest.raises(AwsAuthError, match="AWS_WEB_IDENTITY_TOKEN_FILE, AWS_ROLE_ARN are not set"):
        storage_module.StorageS3()


def test_storage_static_mode_ignores_the_web_identity_and_needs_keys(monkeypatch, identity):
    import common.storage as storage_module

    monkeypatch.delenv("S3_AUTH", raising=False)
    monkeypatch.setenv("S3_ACCESS_KEY", "")
    monkeypatch.setenv("S3_SECRET_KEY", "s3cret")
    with pytest.raises(RuntimeError, match="S3_ACCESS_KEY and S3_SECRET_KEY"):
        storage_module.StorageS3()


def test_an_unknown_s3_auth_is_refused(monkeypatch):
    from common.settings import SettingsError, StorageSettings, load_settings

    monkeypatch.setenv("S3_AUTH", "instance-profile")
    with pytest.raises(SettingsError, match="S3_AUTH"):
        load_settings(StorageSettings)
