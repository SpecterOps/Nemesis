"""AWS credentials from the pod's web identity (IRSA on EKS): the only AWS credentials a Nemesis service uses.

The EKS pod identity webhook gives an annotated ServiceAccount's pods AWS_ROLE_ARN and AWS_WEB_IDENTITY_TOKEN_FILE
(a projected, regularly rotated token). Here the token is exchanged for the role's temporary credentials with STS
AssumeRoleWithWebIdentity at the regional endpoint, reached directly: never through HTTPS_PROXY or the storage proxy
(the cluster reaches STS through a VPC endpoint). The credentials refresh before they expire, re-reading the token
file each time.

Nothing else is tried: no static keys from the environment, no shared config files and no instance metadata (the
node's role). Without the web identity variables a caller fails at startup, naming the missing ones.

Used for object storage (S3_AUTH=iam, common.storage) and for RDS IAM authentication tokens (POSTGRES_AUTH=rds-iam,
common.db_auth). Tokens, keys and the credentials are never logged.
"""

import os
import threading
from dataclasses import dataclass
from typing import Any

import botocore.session
from botocore.config import Config
from botocore.credentials import (
    AssumeRoleWithWebIdentityCredentialFetcher,
    CredentialProvider,
    CredentialResolver,
    DeferredRefreshableCredentials,
)
from botocore.utils import FileWebIdentityTokenLoader
from minio.credentials import Credentials as MinioCredentials
from minio.credentials import Provider as MinioProvider

TOKEN_FILE_ENV = "AWS_WEB_IDENTITY_TOKEN_FILE"
ROLE_ARN_ENV = "AWS_ROLE_ARN"
REGION_ENV = "AWS_REGION"
_METHOD = "assume-role-with-web-identity"
# STS and the other AWS endpoints are reached directly: an empty proxy map keeps botocore from reading HTTPS_PROXY
_DIRECT = Config(proxies={}, retries={"max_attempts": 5, "mode": "standard"}, connect_timeout=10, read_timeout=30)


class AwsAuthError(RuntimeError):
    """The pod has no usable web identity (the message names what is missing)."""


@dataclass(frozen=True)
class WebIdentity:
    token_file: str
    role_arn: str
    region: str


def web_identity(purpose: str) -> WebIdentity:
    """The pod's web identity from its environment, or AwsAuthError naming each missing variable. PURPOSE says what
    needs it (for the message), e.g. "S3_AUTH=iam"."""
    values = {name: (os.environ.get(name) or "").strip() for name in (TOKEN_FILE_ENV, ROLE_ARN_ENV, REGION_ENV)}
    missing = [name for name, value in values.items() if not value]
    if missing:
        raise AwsAuthError(
            f"{purpose} needs the pod's AWS web identity, but {', '.join(missing)} "
            f"{'is' if len(missing) == 1 else 'are'} not set: give the pod's ServiceAccount an IAM role "
            "(eks.amazonaws.com/role-arn) and set AWS_REGION. The node's role is never used."
        )
    return WebIdentity(values[TOKEN_FILE_ENV], values[ROLE_ARN_ENV], values[REGION_ENV])


def _session_name() -> str:
    """The role session's name: the pod (HOSTNAME), so CloudTrail shows which pod acted. At most 64 characters of
    [\\w+=,.@-]."""
    name = "".join(c if c.isalnum() or c in "+=,.@-_" else "-" for c in os.environ.get("HOSTNAME", ""))
    return (name or "nemesis")[:64]


class _WebIdentityOnly(CredentialProvider):
    """The session's only credential provider: the web identity's refreshing credentials."""

    METHOD = _METHOD
    CANONICAL_NAME = None

    def __init__(self, credentials: DeferredRefreshableCredentials):
        super().__init__()
        self._credentials = credentials

    def load(self) -> DeferredRefreshableCredentials:
        return self._credentials


def _new_session(identity: WebIdentity) -> botocore.session.Session:
    session = botocore.session.Session()

    def create_sts_client(service_name: str, **kwargs: Any) -> Any:
        # The fetcher asks for an unsigned STS client (config=UNSIGNED); keep that and add the direct connection
        config = kwargs.pop("config", None)
        config = config.merge(_DIRECT) if config is not None else _DIRECT
        return session.create_client(service_name, region_name=identity.region, config=config, **kwargs)

    fetcher = AssumeRoleWithWebIdentityCredentialFetcher(
        client_creator=create_sts_client,
        web_identity_token_loader=FileWebIdentityTokenLoader(identity.token_file),  # read again at every refresh
        role_arn=identity.role_arn,
        extra_args={"RoleSessionName": _session_name()},
    )
    credentials = DeferredRefreshableCredentials(refresh_using=fetcher.fetch_credentials, method=_METHOD)
    session.register_component("credential_provider", CredentialResolver(providers=[_WebIdentityOnly(credentials)]))
    return session


_sessions: dict[WebIdentity, botocore.session.Session] = {}
_sessions_lock = threading.Lock()


def aws_session(purpose: str) -> botocore.session.Session:
    """A botocore session whose only credentials are the pod's web identity (one per identity, shared by the
    process). Raises AwsAuthError when the web identity variables are missing."""
    identity = web_identity(purpose)
    with _sessions_lock:
        session = _sessions.get(identity)
        if session is None:
            session = _sessions[identity] = _new_session(identity)
        return session


def aws_client(service_name: str, purpose: str) -> Any:
    """A botocore client of SERVICE_NAME in the pod's region, signed with the web identity, connecting directly."""
    identity = web_identity(purpose)
    return aws_session(purpose).create_client(service_name, region_name=identity.region, config=_DIRECT)


class WebIdentityS3Credentials(MinioProvider):
    """minio's credentials provider for the web identity: the current temporary credentials at each request
    (botocore refreshes them, once for all threads, before they expire)."""

    def __init__(self, purpose: str = "S3_AUTH=iam"):
        self._credentials = aws_session(purpose).get_credentials()

    def retrieve(self) -> MinioCredentials:
        frozen = self._credentials.get_frozen_credentials()
        return MinioCredentials(access_key=frozen.access_key, secret_key=frozen.secret_key, session_token=frozen.token)

    def __repr__(self) -> str:
        return f"{type(self).__name__}()"
