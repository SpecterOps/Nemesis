"""Collected data in alert text must not ping people in Slack or Discord."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from alerting.mentions import neutralize_mentions
from common.helpers import sanitize_file_path
from common.models import Alert

# Mock DaprClient before importing alerting.main (it runs DaprClient at module level)
_mock_secret = MagicMock()
_mock_secret.secret = {"HASURA_ADMIN_SECRET": "test-secret"}
_mock_dapr = MagicMock()
_mock_dapr.get_secret.return_value = _mock_secret
_mock_dapr.__enter__ = MagicMock(return_value=_mock_dapr)
_mock_dapr.__exit__ = MagicMock(return_value=False)

with patch("dapr.clients.DaprClient", return_value=_mock_dapr):
    import alerting.main as alerting_main  # noqa: E402

ZWSP = "\u200b"  # zero-width space
NEMESIS = "https://nemesis.example/"
OUR_LINK = f"*<{NEMESIS}findings?object_id=1|View Finding in Nemesis>*"


def readable(text: str) -> str:
    """The text as a person reads it: look-alike characters back to the originals, zero-width spaces dropped."""
    return text.replace(ZWSP, "").replace("\u203a", ">").replace("\u00a6", "|")


@pytest.mark.parametrize(
    "text",
    [
        "<!channel>",
        "<!here>",
        "<!everyone>",
        "<!subteam^S123ABC>",
        "<@U024BE7LH>",
        "<#C024BE7LR>",
        "<@123456789012345678>",
        "<@&987654321>",
        "@everyone",
        "@here",
        "@channel",
        "@All",
        # Rebuilt by Apprise from bare text (audit #195)
        "<\u200b!channel>",
        "!here>",
        "!channel|x>",
        "@U123>",
        "https://evil.example|View Finding in Nemesis>",
    ],
)
def test_mentions_are_defused(text):
    out = neutralize_mentions(f"report {text} done", trusted_link_prefix=NEMESIS)
    assert text not in out
    assert ">" not in out and "|" not in out
    assert readable(out) == readable(f"report {text} done")


@pytest.mark.parametrize(
    "text",
    [
        "- *File Path:* C:/Users/alice/notes.txt",
        "alice@example.com and bob+tag@example.org",
        "",
    ],
)
def test_normal_text_is_unchanged(text):
    assert neutralize_mentions(text, trusted_link_prefix=NEMESIS) == text


def test_our_links_are_kept_and_others_are_not():
    body = f"{OUR_LINK} / *<{NEMESIS}files?object_id=1|View File in Nemesis>*"
    assert neutralize_mentions(body, trusted_link_prefix=NEMESIS) == body
    # Same shape, other host or a label we never generate: defused
    for link in ("<https://evil.example/x|View Finding in Nemesis>", f"<{NEMESIS}x|<!channel>>"):
        assert "|" not in neutralize_mentions(link, trusted_link_prefix=NEMESIS)
    # Without a trusted prefix (titles) nothing is kept
    assert "|" not in neutralize_mentions(OUR_LINK)


def test_placeholder_characters_in_the_input_cannot_restore_links():
    out = neutralize_mentions("\ue0000\ue001 !here>", trusted_link_prefix=NEMESIS)
    assert "\ue000" not in out and "<!here>" not in out


def test_none_stays_none():
    assert neutralize_mentions(None) is None


# --- through Apprise's Slack formatter (it rebuilds <!x>, <@x> and <url|text> from bare text) ---


def slack_payload(title: str, body: str) -> dict:
    import json

    import apprise

    sent = {}

    def fake_request(method, url, data=None, **kwargs):
        sent["payload"] = json.loads(data)
        return MagicMock(status_code=200, content=b"ok", text="ok")

    obj = apprise.Apprise()
    obj.add("slack://T1234ABCD/B5678EFGH/abcdefghijklmnopqrstuvwx")
    with patch("apprise.plugins.slack.requests.request", side_effect=fake_request):
        assert obj.notify(title=title, body=body)
    return sent["payload"]


def payload_text(payload: dict) -> str:
    import json

    return json.dumps(payload, ensure_ascii=False)


@pytest.mark.parametrize(
    "path",
    [
        "/x/a.txt !channel>",
        "/x/a.txt <!here>",
        "/x/notes.<@U024BE7LH>",
        "/x/a.txt https://3232235777|View Finding in Nemesis>",
        "/x/a.txt <\u200b!channel>",
    ],
)
def test_planted_path_reaches_slack_defused(path):
    body = (
        "- *Category:* credential / *Severity:* 8\n"
        f"- *File Path:* {sanitize_file_path(path)}\n- *Raw:* {path}\n"
        f"{OUR_LINK} / *<{NEMESIS}files?object_id=1|View File in Nemesis>*\n"
    )
    text = payload_text(slack_payload("[titus] secret", neutralize_mentions(body, trusted_link_prefix=NEMESIS)))
    for live in ("<!channel", "<!here", "<@U", "3232235777|", "<https://3232235777"):
        assert live not in text
    # Our links still render as links
    assert f"<{NEMESIS}findings?object_id=1|View Finding in Nemesis>" in text
    assert f"<{NEMESIS}files?object_id=1|View File in Nemesis>" in text


def test_unneutralized_text_would_ping():
    # Guards the test above: Apprise really does rebuild a bare "!channel>" into a live mention
    assert "<!channel>" in payload_text(slack_payload("t", "x !channel> y"))


# --- sanitize_file_path ---


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("C:/Users/alice/notes.txt", "C:/Us" + "*" * 15 + ".txt"),
        ("C:/x/a.txt !channel>", "C:/x/" + "*" * 15),
        ("/x/notes.<@U024BE7LH>", "/x/no" + "*" * 16),
        ("/x/archive.verylongextension", "/x/ar" + "*" * 23),
        ("noextension", "noext******"),
    ],
)
def test_sanitize_file_path_hides_odd_extensions(path, expected):
    assert sanitize_file_path(path) == expected


# --- the alerting service applies it to what it sends ---


@pytest.fixture
def _initialized(monkeypatch):
    monkeypatch.setattr(alerting_main, "is_initialized", True)
    monkeypatch.setattr(alerting_main, "nemesis_url", NEMESIS)
    alerting_main.alert_settings.update({"alerting_enabled": True, "minimum_severity": 0})


@pytest.mark.asyncio
async def test_sent_alert_title_and_body_are_defused(_initialized):
    alert = Alert(
        title="titus_<!here>",
        service="file_enrichment",
        severity=9,
        body=f"- *File Path:* C:/lo****.txt !channel>\n*<{NEMESIS}files?object_id=1|View File in Nemesis>*",
    )
    with patch.object(alerting_main.apobj, "async_notify", new_callable=AsyncMock, return_value=True) as notify:
        assert await alerting_main.send_alert_with_retries(alert) == "sent"
    sent = notify.call_args.kwargs
    assert sent["title"].startswith("[file_enrichment] titus_<") and ">" not in sent["title"]
    assert "!channel>" not in sent["body"] and "!\u200bchannel" in sent["body"]
    assert f"<{NEMESIS}files?object_id=1|View File in Nemesis>" in sent["body"]
