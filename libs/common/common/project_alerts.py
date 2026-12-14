"""Build and validate the only notification URLs accepted for project alerts."""

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from string import Formatter
from urllib.parse import quote, unquote, urlsplit

from common.settings import ServiceSettings, cached_settings
from pydantic import BaseModel, ConfigDict, SecretStr

PROVIDERS = {
    "slack": "Slack",
    "discord": "Discord",
    "pushover": "Pushover",
    "matrix": "Matrix",
    "mattermost": "Mattermost",
    "signal": "Signal API",
    "telegram": "Telegram",
    "gotify": "Gotify",
    "whatsapp": "WhatsApp",
}
PROVIDER_HOSTS = {
    "discord": "discord.com",
    "pushover": "api.pushover.net",
    "telegram": "api.telegram.org",
    "whatsapp": "graph.facebook.com",
}
SERVER_PROVIDERS = frozenset({"matrix", "mattermost", "signal", "gotify"})
PHONE = r"\+[1-9][0-9]{6,14}"
TOKEN = r"[a-zA-Z0-9_-]{1,512}"
FIELDS = {
    "webhook_url": ("Incoming webhook URL", "", True),
    "token_a": ("Token A", r"[A-Z0-9]{1,64}", True),
    "token_b": ("Token B", r"[A-Z0-9]{1,64}", True),
    "token_c": ("Token C", r"[a-zA-Z0-9]{1,128}", True),
    "oauth_token": ("OAuth token", r"(?:xoxe\.)?xox[abp]-[a-zA-Z0-9-]{1,250}", True),
    "channel": ("Channel name or ID", r"#[a-z0-9_-]{1,80}|[CG][A-Z0-9]{8,31}", False),
    "webhook_id": ("Webhook ID", r"[0-9]{1,22}", False),
    "token": ("Token", TOKEN, True),
    "user_key": ("User or group key", r"[a-zA-Z0-9]{30}", True),
    "app_token": ("Application token", TOKEN, True),
    "device": ("Device", r"[a-zA-Z0-9_-]{1,25}", False),
    "username": ("Username", r"[a-zA-Z0-9_.@-]{1,128}", False),
    "password": ("Password", r"[^\x00-\x1f\x7f]{1,512}", True),
    "room": ("Room ID or alias", r"[!#][a-zA-Z0-9_.=+-]{1,255}(?::[a-zA-Z0-9.-]+(?::[0-9]{1,5})?)?", False),
    "channel_id": ("Channel ID", r"[a-z0-9]{26}", False),
    "sender": ("Sender phone number", PHONE, False),
    "signal_recipient": ("Recipient phone number or group ID", PHONE + r"|group\.[a-zA-Z0-9_=-]{1,128}", False),
    "bot_token": ("Bot token", r"[0-9]{1,22}:[a-zA-Z0-9_-]{20,100}", True),
    "chat_id": ("Chat ID", r"-?[0-9]{1,22}", False),
    "phone_id": ("Sender phone-number ID", r"[0-9]{1,24}", False),
    "whatsapp_recipient": ("Recipient phone number or group ID", PHONE + r"|#[a-zA-Z0-9_-]{1,128}", False),
    "template_name": ("Template name", r"[a-z0-9_]{1,128}", False),
    "language": ("Template language", r"[a-z]{2,3}(?:_[A-Z]{2})?", False),
}
# What a valid value looks like: the form's placeholder, and named when a value is refused
EXAMPLES = {
    "webhook_url": "https://hooks.slack.com/services/T…/B…/…",
    "token_a": "T12345678",
    "token_b": "B12345678",
    "oauth_token": "xoxb-…",
    "channel": "#security-alerts or C12345678",
    "webhook_id": "123456789012345678",
    "device": "work-phone",
    "room": "#alerts:matrix.example.org",
    "channel_id": "abcdefghijklmnopqrstuvwxyz",
    "sender": "+12025550120",
    "signal_recipient": "+12025550121",
    "bot_token": "123456789:…",
    "chat_id": "-1001234567890",
    "phone_id": "123456789012345",
    "whatsapp_recipient": "+12025550121",
    "template_name": "finding_alert",
    "language": "en_US",
}
SLACK_WEBHOOK = re.compile(r"https://hooks\.slack\.com/services/([A-Z0-9]{1,64})/([A-Z0-9]{1,64})/([a-zA-Z0-9]{1,128})")
SLACK_WEBHOOK_TOKENS = ("token_a", "token_b", "token_c")
SLACK_WEBHOOK_PATH = "slack://{token_a}/{token_b}/{token_c}"
PLACEHOLDER = r"(?:[A-Za-z0-9_.~-]|%[0-9A-F]{2})+"


@dataclass(frozen=True)
class Mode:
    label: str
    templates: tuple[str, ...]
    paste: bool = False

    @property
    def required(self) -> set[str]:
        return set.intersection(*(fields(path) for path in self.templates))

    @property
    def accepted(self) -> set[str]:
        return set.union(*(fields(path) for path in self.templates))


def fields(template: str) -> set[str]:
    return {name for _, name, _, _ in Formatter().parse(template) if name and name != "server"}


MODES = {
    "slack": {
        "webhook": Mode("Paste incoming webhook", (SLACK_WEBHOOK_PATH + "?footer=no",), paste=True),
        "webhook_tokens": Mode("Enter webhook tokens", (SLACK_WEBHOOK_PATH + "?footer=no",)),
        "legacy_webhook": Mode(
            "Legacy incoming webhook",
            (SLACK_WEBHOOK_PATH + "?footer=no", SLACK_WEBHOOK_PATH + "/{channel}?footer=no"),
            paste=True,
        ),
        "oauth": Mode("OAuth token", ("slack://{oauth_token}/{channel}?footer=no",)),
    },
    "discord": {"webhook": Mode("Webhook", ("discord://{webhook_id}/{token}?footer=no",))},
    "pushover": {
        "application": Mode(
            "Application", ("pover://{user_key}@{app_token}", "pover://{user_key}@{app_token}/{device}")
        )
    },
    "matrix": {
        "token": Mode("Access token", ("matrixs://{token}@{server}/{room}?discovery=no&e2ee=no",)),
        "password": Mode(
            "Username and password", ("matrixs://{username}:{password}@{server}/{room}?discovery=no&e2ee=no",)
        ),
    },
    "mattermost": {
        "webhook": Mode("Webhook", ("mmosts://{server}/{token}",)),
        "bot": Mode("Bot token", ("mmosts://{server}/{token}?mode=bot&to={channel_id}",)),
    },
    "signal": {
        "relay": Mode(
            "Relay",
            (
                "signals://{server}/{sender}/{signal_recipient}",
                "signals://{username}:{password}@{server}/{sender}/{signal_recipient}",
            ),
        )
    },
    "telegram": {"bot": Mode("Bot", ("tgram://{bot_token}/{chat_id}",))},
    "gotify": {"application": Mode("Application", ("gotifys://{server}/{app_token}",))},
    "whatsapp": {
        "cloud": Mode(
            "WhatsApp Cloud",
            (
                "whatsapp://{token}@{phone_id}/{whatsapp_recipient}",
                "whatsapp://{template_name}:{token}@{phone_id}/{whatsapp_recipient}",
                "whatsapp://{template_name}:{token}@{phone_id}/{whatsapp_recipient}?lang={language}",
            ),
        )
    },
}


@dataclass(frozen=True)
class Help:
    """What to enter for a method, shown in the form above its fields; `backticks` mark a literal value."""

    intro: str
    fields: dict[str, str]
    example: str = ""


SLACK_URL = "https://hooks.slack.com/services/T12345678/B12345678/ExampleWebhookToken123"
SLACK_CHANNEL = "A channel name like `#security-alerts`, or a channel ID like `C12345678`."
MATRIX_ROOM = "A room alias like `#alerts:matrix.example.org`, or a room ID starting with `!`."
PHONE_FORMAT = "in international format, like `+12025550120`"
HELP = {
    "slack": {
        "webhook": Help(
            "Paste the incoming webhook URL from your Slack app. Alerts go to the channel you picked when you "
            "created the webhook.",
            {"webhook_url": "The whole URL, exactly as Slack shows it."},
            SLACK_URL,
        ),
        "webhook_tokens": Help(
            "Your Slack incoming webhook URL ends in three segments after `/services/`. Enter them one by one.",
            {
                "token_a": "The first segment, like `T12345678`.",
                "token_b": "The second segment, like `B12345678`.",
                "token_c": "The last segment, like `ExampleWebhookToken123`.",
            },
            SLACK_URL,
        ),
        "legacy_webhook": Help(
            "Paste the incoming webhook URL of a Slack legacy custom integration. Unlike a Slack app's webhook, "
            "it can post to a channel of your choice.",
            {
                "webhook_url": "The whole URL, exactly as Slack shows it.",
                "channel": SLACK_CHANNEL + " Leave it empty to use the webhook's own channel.",
            },
            SLACK_URL,
        ),
        "oauth": Help(
            "Post as a Slack app or user with its OAuth token.",
            {
                "oauth_token": "Starts with `xoxb-`, `xoxp-` or `xoxa-`, like `xoxb-12345-example`.",
                "channel": SLACK_CHANNEL,
            },
        ),
    },
    "discord": {
        "webhook": Help(
            "Your Discord webhook URL ends in two segments after `/api/webhooks/`. Enter them one by one.",
            {
                "webhook_id": "The number, like `123456789012345678`.",
                "token": "The last segment, like `ExampleDiscordWebhookToken123`.",
            },
            "https://discord.com/api/webhooks/123456789012345678/ExampleDiscordWebhookToken123",
        ),
    },
    "pushover": {
        "application": Help(
            "Send through your own Pushover application.",
            {
                "user_key": "Your user key, or a group key: 30 letters and digits.",
                "app_token": "The API token of your Pushover application.",
                "device": "One device to alert, like `work-phone`. Leave it empty to alert every device.",
            },
        ),
    },
    "matrix": {
        "token": Help(
            "Post as a Matrix account, signed in with its access token.",
            {"token": "The account's access token.", "room": MATRIX_ROOM},
        ),
        "password": Help(
            "Post as a Matrix account, signed in with its username and password.",
            {
                "username": "The account that posts the alerts.",
                "password": "That account's password.",
                "room": MATRIX_ROOM,
            },
        ),
    },
    "mattermost": {
        "webhook": Help(
            "Your Mattermost incoming webhook URL ends in a token after `/hooks/`.",
            {"token": "That last segment, like `abcdefghijklmnopqrstuvwxyz`."},
            "https://mattermost.example.org/hooks/abcdefghijklmnopqrstuvwxyz",
        ),
        "bot": Help(
            "Post as a Mattermost bot account.",
            {
                "token": "The bot account's access token.",
                "channel_id": "The channel's ID, not its name: 26 lowercase letters and digits.",
            },
        ),
    },
    "signal": {
        "relay": Help(
            "Send through the Signal relay your deployment runs.",
            {
                "sender": f"The phone number registered with the relay, {PHONE_FORMAT}.",
                "signal_recipient": f"A phone number {PHONE_FORMAT}, or `group.` followed by a group's ID.",
                "username": "Only if the relay asks for a sign-in. Enter it together with the password.",
                "password": "Only if the relay asks for a sign-in. Enter it together with the username.",
            },
        ),
    },
    "telegram": {
        "bot": Help(
            "Post as a Telegram bot. Add the bot to the chat first.",
            {
                "bot_token": "The token BotFather gave the bot: digits, a colon, then letters and digits.",
                "chat_id": "The chat's numeric ID. A group's or channel's is negative, like `-1001234567890`.",
            },
        ),
    },
    "gotify": {
        "application": Help(
            "Send through a Gotify application.",
            {"app_token": "The application's token, from the Apps page of your Gotify server."},
        ),
    },
    "whatsapp": {
        "cloud": Help(
            "Send through the WhatsApp Cloud API.",
            {
                "token": "A WhatsApp Cloud API access token.",
                "phone_id": "The sender's phone-number ID, like `123456789012345`. It is not the phone number.",
                "whatsapp_recipient": f"A phone number {PHONE_FORMAT}, or `#` followed by a group's ID.",
                "template_name": "An approved message template, like `finding_alert`. Leave it empty to send "
                "plain text.",
                "language": "The template's language code, like `en_US`. Only with a template name.",
            },
        ),
    },
}


def parse_providers(value: str) -> tuple[str, ...]:
    names = tuple(dict.fromkeys(part.strip() for part in value.split(",") if part.strip()))
    if set(names) - PROVIDERS.keys():
        raise ValueError("PROJECT_ALERT_PROVIDERS contains an unsupported provider")
    return names


def parse_servers(value: str) -> dict[str, dict[str, str]]:
    """Return canonical authorities (plus a base path for Gotify and Mattermost)."""
    try:
        entries = json.loads(value)
        if not isinstance(entries, dict) or entries.keys() - SERVER_PROVIDERS:
            raise ValueError
        result = {}
        for provider, servers in entries.items():
            if not isinstance(servers, dict):
                raise ValueError
            result[provider] = {}
            for name, address in servers.items():
                if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name) or not isinstance(address, str):
                    raise ValueError
                endpoint = urlsplit(address)
                host = endpoint.hostname or ""
                if (
                    endpoint.scheme != "https"
                    or endpoint.username is not None
                    or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}", host)
                    or not re.fullmatch(r"[a-zA-Z0-9.:-]+", endpoint.netloc)
                    or any(c in address for c in "?#\r\n\t")
                    or endpoint.port == 0
                ):
                    raise ValueError
                path = endpoint.path.rstrip("/")
                if path and (
                    provider not in {"gotify", "mattermost"} or not re.fullmatch(r"(?:/[a-zA-Z0-9_-]+)+", path)
                ):
                    raise ValueError
                port = f":{endpoint.port}" if endpoint.port and endpoint.port != 443 else ""
                result[provider][name] = host + port + path
        return result
    except (ValueError, TypeError):
        raise ValueError("PROJECT_ALERT_SERVERS must map supported providers to named HTTPS endpoints") from None


class ProjectAlertSettings(ServiceSettings):
    project_alert_providers: str = ""
    project_alert_servers: str = "{}"


@dataclass(frozen=True)
class Policy:
    providers: tuple[str, ...]
    servers: dict[str, dict[str, str]]

    def catalog(self) -> list[dict]:
        return [
            {
                "provider": provider,
                "label": PROVIDERS[provider],
                "servers": sorted(self.servers.get(provider, {})),
                "modes": [
                    {
                        "mode": key,
                        "label": mode.label,
                        "help": HELP[provider][key].intro,
                        "example": HELP[provider][key].example,
                        "fields": self.describe_fields(mode, HELP[provider][key].fields),
                    }
                    for key, mode in MODES[provider].items()
                ],
            }
            for provider in self.providers
            if provider not in SERVER_PROVIDERS or self.servers.get(provider)
        ]

    @staticmethod
    def describe_fields(mode: Mode, explained: dict[str, str]) -> list[dict]:
        accepted = mode.accepted
        required = mode.required
        if mode.paste:
            accepted = (accepted - set(SLACK_WEBHOOK_TOKENS)) | {"webhook_url"}
            required = (required - set(SLACK_WEBHOOK_TOKENS)) | {"webhook_url"}
        return [
            {
                "name": name,
                "label": label,
                "secret": secret,
                "required": name in required,
                "example": EXAMPLES.get(name, ""),
                "help": explained[name],
            }
            for name, (label, _, secret) in FIELDS.items()
            if name in accepted
        ]


@lru_cache(maxsize=1)
def get_project_alert_policy() -> Policy:
    settings = cached_settings(ProjectAlertSettings)
    return Policy(parse_providers(settings.project_alert_providers), parse_servers(settings.project_alert_servers))


@lru_cache(maxsize=1)
def get_deployment_alert_policy() -> Policy:
    """Where the deployment's own alerts may go (Settings > Alerts): every provider, a self-hosted one at the servers
    PROJECT_ALERT_SERVERS names."""
    return Policy(tuple(PROVIDERS), get_project_alert_policy().servers)


class DestinationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: str
    mode: str
    server: str | None = None
    fields: dict[str, SecretStr]


def render(template: str, values: dict[str, str], server: str) -> str:
    for name, value in values.items():
        if not re.fullmatch(FIELDS[name][1], value):
            example = f" (for example {EXAMPLES[name]})" if name in EXAMPLES else ""
            raise ValueError(f"Invalid {FIELDS[name][0]}{example}")
    normalized = dict(values)
    channel = normalized.get("channel")
    if channel and not channel.startswith("#"):
        normalized["channel"] = "+" + channel
    encoded = {name: quote(value, safe="") for name, value in normalized.items()}
    return template.format(server=server, **encoded)


def build_destination(destination: DestinationInput, policy: Policy) -> str:
    provider = destination.provider
    if provider not in policy.providers:
        raise ValueError("This alert provider is disabled or unsupported")
    mode = MODES[provider].get(destination.mode)
    if mode is None:
        raise ValueError("Invalid configuration method for this alert provider")
    if provider in SERVER_PROVIDERS:
        server = policy.servers.get(provider, {}).get(destination.server or "")
        if not server:
            raise ValueError("Select an approved alert server")
    elif destination.server is None:
        server = ""
    else:
        raise ValueError("This provider uses a fixed server")

    values = {key: value.get_secret_value() for key, value in destination.fields.items()}
    if mode.paste:
        paste = values.pop("webhook_url", "")
        match = SLACK_WEBHOOK.fullmatch(paste) if len(paste) <= 300 else None
        if not match:
            raise ValueError(f"Enter a Slack incoming webhook URL in the exact format {EXAMPLES['webhook_url']}")
        if values.keys() & set(SLACK_WEBHOOK_TOKENS):
            raise ValueError("Enter the webhook URL or its component tokens")
        values.update(zip(SLACK_WEBHOOK_TOKENS, match.groups(), strict=True))
    for template in mode.templates:
        if values.keys() == fields(template):
            return render(template, values, server)
    raise ValueError("Enter all the fields required for this alert destination")


def destination_authority(url: str, policy: Policy) -> str | None:
    """Return the only HTTPS authority allowed by a canonical stored destination."""
    if len(url) > 8192:
        return None
    for provider in policy.providers:
        servers = policy.servers.get(provider, {}).values() if provider in SERVER_PROVIDERS else ("",)
        for server in servers:
            for mode_key, mode in MODES[provider].items():
                for template in mode.templates:
                    parts = []
                    for literal, name, _, _ in Formatter().parse(template):
                        parts.append(re.escape(literal))
                        if name:
                            parts.append(re.escape(server) if name == "server" else f"(?P<{name}>{PLACEHOLDER})")
                    if match := re.fullmatch("".join(parts), url):
                        values = {name: unquote(value) for name, value in match.groupdict().items()}
                        if channel := values.get("channel"):
                            values["channel"] = channel.removeprefix("+")
                        try:
                            if render(template, values, server) == url:
                                if server:
                                    return server.partition("/")[0]
                                if provider == "slack":
                                    return "slack.com" if mode_key == "oauth" else "hooks.slack.com"
                                return PROVIDER_HOSTS[provider]
                        except ValueError:
                            pass
    return None
