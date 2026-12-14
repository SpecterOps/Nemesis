"""Where the deployment's alerts go (Settings > Alerts), set like a project's destination and write-only like it: the
Apprise URL holds the provider's credentials, so only its provider is ever shown."""

from typing import Any, Literal

from common.auth.principal import Principal
from common.project_alerts import PROVIDERS

# alerts: finding alerts of projects without a destination of their own; feedback: file feedback (without its own
# destination, it goes with the alerts)
Purpose = Literal["alerts", "feedback"]
PURPOSES: tuple[Purpose, ...] = ("alerts", "feedback")


def list_destinations(conn: Any) -> list[dict[str, Any]]:
    """Each purpose with the provider its destination uses, or None when none is set."""
    with conn.cursor() as cur:
        cur.execute("SELECT purpose, provider FROM auth.deployment_alert_destinations")
        saved = dict(cur.fetchall())
    return [
        {
            "purpose": purpose,
            "provider": saved.get(purpose),
            "provider_label": PROVIDERS.get(saved[purpose], saved[purpose]) if purpose in saved else None,
        }
        for purpose in PURPOSES
    ]


def set_destination(
    conn: Any, principal: Principal, purpose: Purpose, provider: str | None, apprise_url: str | None
) -> list[dict[str, Any]]:
    """Send the deployment's alerts of PURPOSE to APPRISE_URL (built for PROVIDER); None: to no destination."""
    with conn.cursor() as cur:
        if apprise_url is None:
            cur.execute("DELETE FROM auth.deployment_alert_destinations WHERE purpose = %s", (purpose,))
        else:
            cur.execute(
                """
                INSERT INTO auth.deployment_alert_destinations (purpose, provider, apprise_url, updated_by)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (purpose) DO UPDATE
                SET provider = EXCLUDED.provider, apprise_url = EXCLUDED.apprise_url,
                    updated_by = EXCLUDED.updated_by, updated_at = now()
                """,
                (purpose, provider, apprise_url, principal.user_id),
            )
    return list_destinations(conn)
