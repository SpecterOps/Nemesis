"""Request and response bodies of the connector routes."""

from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Part of the names of the tools the chatbot gets from the connector (<name>_<tool>), so short and plain
ConnectorName = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]*$")]
ConnectorKind = Literal["mcp_oauth", "static_bearer"]
MAX_SECRET_LENGTH = 8192


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CreateConnectorRequest(_Strict):
    name: ConnectorName
    kind: ConnectorKind = Field(
        description="How users connect: `mcp_oauth` (they approve access at the server, OAuth 2.1 as the MCP "
        "authorization specification describes it) or `static_bearer` (they paste a token of theirs)"
    )
    url: str = Field(max_length=2048, description="The MCP server's URL (streamable HTTP)")
    description: str = Field(default="", max_length=1024)
    enabled: bool = True
    client_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=1024,
        description="`mcp_oauth` only: the client Nemesis is registered as at the authorization server. Leave it "
        "out for servers that register clients themselves (dynamic client registration)",
    )
    client_secret: str | None = Field(default=None, min_length=1, max_length=MAX_SECRET_LENGTH)
    issuer: str | None = Field(
        default=None,
        max_length=2048,
        description="`mcp_oauth` with a `client_id` only, and then required: the issuer of the authorization server "
        "the client is registered at. Connecting fails if the MCP server names another one",
    )

    @field_validator("url")
    @classmethod
    def _usable_url(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.scheme not in ("https", "http") or not parts.hostname or parts.fragment:
            raise ValueError("must be an http(s) URL without a fragment")
        if parts.username or parts.password:
            raise ValueError("must not contain credentials")
        return value


class UpdateConnectorRequest(_Strict):
    description: str | None = Field(default=None, max_length=1024)
    enabled: bool | None = None


class ConnectorResponse(BaseModel):
    id: UUID
    name: str
    kind: ConnectorKind
    url: str
    description: str
    enabled: bool
    connected: bool = Field(description="Whether the caller has connected their account to it")
    connected_at: datetime | None


class ConnectRequest(_Strict):
    token: str | None = Field(
        default=None,
        min_length=1,
        max_length=MAX_SECRET_LENGTH,
        pattern=r"^[\x21-\x7e]+$",
        description="`static_bearer` connectors: the caller's own token for the server",
    )


class ConnectResponse(BaseModel):
    connected: bool
    authorization_url: str | None = Field(
        description="`mcp_oauth` connectors: where to send the browser to approve the connection"
    )
