"""Stop collected data (file names, project names, finding text) from pinging people or adding links in chat alerts.

Alert text carries strings taken from collected files. Slack notifies on `<!channel>`, `<!here>`, `<@U123>` and
`<!subteam^ID>`, and renders `<url|text>` as a link showing only `text`; Discord notifies on `@everyone`, `@here`,
`<@123>` and `<@&role>`. Apprise's Slack plugin also *rebuilds* those from bare text, with the leading `<` optional
(`!here>`, `@U123>`, `https://evil|View Finding>`), so breaking the `<` is not enough (audit #195).

Every one of those forms ends in `>` (or Apprise's `&gt;`), and the link form needs a `|`. In untrusted text, `>` and
`|` become look-alike characters and a `!`/`@` that starts a word gets a zero-width space, so nothing can be turned
back into markup and `@everyone`/`!channel` are no longer keywords. Our own links (`<{NEMESIS_URL}...|label>`) are
set aside first and put back unchanged.
"""

import re

_ZWSP = "\u200b"  # zero-width space
_GT = "\u203a"  # › single right-pointing angle quotation mark
_PIPE = "\u00a6"  # ¦ broken bar
# Placeholders for our own links while the rest is defused (private-use characters, stripped from the input first)
_HOLD_OPEN, _HOLD_CLOSE = "\ue000", "\ue001"
_HOLD = re.compile(f"{_HOLD_OPEN}(\\d+){_HOLD_CLOSE}")

# "!" or "@" starting a token (Slack <!here>, <!subteam^ID>, <@U123>; Discord @everyone, <@&role>)
_TOKEN_START = re.compile(r"(?<![\w.+-])([!@])(?=[\w&^#])")
# A link label we generate: a fixed phrase or an object ID
_SAFE_LABEL = r"[A-Za-z0-9 _.:-]{1,80}"
_SAFE_URL_TAIL = r"[A-Za-z0-9/_.?=&%:-]*"


def _trusted_link(prefix: str) -> re.Pattern:
    return re.compile(r"<(" + re.escape(prefix) + _SAFE_URL_TAIL + r")\|(" + _SAFE_LABEL + r")>")


def neutralize_mentions(text: str | None, trusted_link_prefix: str | None = None) -> str | None:
    """Return text with chat mentions and links defused; None stays None.

    Args:
        text: Alert title or body.
        trusted_link_prefix: Our own base URL (NEMESIS_URL, ending in "/"); `<url|label>` links under it are kept.
    """
    if not text:
        return text
    text = text.replace(_HOLD_OPEN, "").replace(_HOLD_CLOSE, "")

    kept: list[str] = []
    if trusted_link_prefix:

        def hold(match: re.Match) -> str:
            kept.append(match.group(0))
            return f"{_HOLD_OPEN}{len(kept) - 1}{_HOLD_CLOSE}"

        text = _trusted_link(trusted_link_prefix).sub(hold, text)

    text = text.replace(">", _GT).replace("|", _PIPE)
    text = _TOKEN_START.sub(lambda m: m.group(1) + _ZWSP, text)
    return _HOLD.sub(lambda m: kept[int(m.group(1))], text)
