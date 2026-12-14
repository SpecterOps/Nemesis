"""Send one validated alert (to a project's or the deployment's destination) with a forced proxy and without logging
user credentials."""

import asyncio
import json
import os
import sys
from asyncio.subprocess import DEVNULL, PIPE
from collections.abc import Generator
from contextlib import contextmanager
from urllib.parse import urlsplit

import requests


async def deliver_project_alert(url: str, authority: str, title: str | None, body: str) -> bool:
    proxy = os.getenv("HTTPS_PROXY") or os.getenv("https_proxy")
    if not proxy:
        return False
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "alerting.project_delivery",
        stdin=PIPE,
        stdout=DEVNULL,
        stderr=DEVNULL,
        env={
            "HTTPS_PROXY": proxy,
            "HTTP_PROXY": proxy,
            "NO_PROXY": "",
            "https_proxy": proxy,
            "http_proxy": proxy,
            "no_proxy": "",
            "PYTHONDONTWRITEBYTECODE": "1",
        },
    )
    try:
        await asyncio.wait_for(
            process.communicate(
                json.dumps({"url": url, "authority": authority, "title": title, "body": body}).encode()
            ),
            timeout=20,
        )
    except (TimeoutError, asyncio.CancelledError) as error:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        await process.wait()
        if isinstance(error, asyncio.CancelledError):
            raise
        return False
    return process.returncode == 0


def https_authority(url: str) -> tuple[str, int]:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None:
        raise ValueError("Expected an HTTPS URL without user information")
    return parsed.hostname, parsed.port if parsed.port is not None else 443


@contextmanager
def restrict_project_requests(authority: str, proxy: str) -> Generator[None]:
    """Guard Requests in the one-shot worker, including provider lookups before the send."""
    expected = https_authority(f"https://{authority}")
    original_send = requests.sessions.Session.send

    def send(self: requests.Session, request: requests.PreparedRequest, **kwargs) -> requests.Response:
        try:
            if not request.url or https_authority(request.url) != expected or "Host" in (request.headers or {}):
                raise ValueError
        except ValueError:
            raise requests.exceptions.InvalidURL(
                "Project alert request was outside its approved HTTPS destination"
            ) from None

        kwargs.update(allow_redirects=False, proxies={"https": proxy}, verify=True)
        return original_send(self, request, **kwargs)

    requests.sessions.Session.send = send
    try:
        yield
    finally:
        requests.sessions.Session.send = original_send


def main() -> bool:
    import apprise

    payload = json.load(sys.stdin)
    proxy = os.getenv("HTTPS_PROXY")
    if not proxy:
        return False
    with restrict_project_requests(payload["authority"], proxy):
        asset = apprise.AppriseAsset(secure_logging=True, http_redirects=False, storage_mode="memory")
        notifier = apprise.Apprise(asset=asset)
        if not notifier.add(payload["url"]) or len(notifier) != 1:
            return False
        return bool(
            notifier.notify(body=payload["body"], title=payload["title"] or "", notify_type=apprise.NotifyType.WARNING)
        )


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
