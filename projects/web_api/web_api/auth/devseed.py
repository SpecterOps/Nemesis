"""The development environment's accounts and example projects (`start dev --seed`, which sets NEMESIS_DEV_ACCOUNTS).

Accounts: one per seeded system role (held through a grant), named after it in lower case with that name as its
password (admin:admin, ...), and lead:lead, an Operator with a global access grant of Lead. They are rewritten at every
such start, as the bootstrap admin is.

Example projects show what each role sees: each is written once, with its grants, and left alone afterwards (edit or
delete it like any project).
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from common.auth.roles import LEAD, MANAGER, OPERATOR, PM, PROJECT, SEEDED_ROLES, SUPPORT, SYSTEM_ROLES
from common.logger import get_logger
from common.workspaces import SWITCHES
from web_api.auth.projects import RETAINED_RETENTION_DAYS
from web_api.auth.service import SEED_LOCK, ensure_local_account

logger = get_logger(__name__)

# (username, system role, project role of its global access grant)
DEV_ACCOUNTS: tuple[tuple[str, str, str | None], ...] = (
    *((role.name.lower(), role.name, None) for role in SYSTEM_ROLES),
    (LEAD.lower(), OPERATOR, LEAD),
)

# Every account with a project role of its own name (lead reaches every project through its global grant)
_TEAM = ((OPERATOR.lower(), OPERATOR), (MANAGER.lower(), MANAGER), (PM.lower(), PM), (SUPPORT.lower(), SUPPORT))
_RETAINED_BY_DEFAULT = {role.name for role in SEEDED_ROLES if role.kind == PROJECT and role.retention_access}


@dataclass(frozen=True)
class DevProject:
    name: str
    description: str
    starts_days: int  # from today: negative in the past
    ends_days: int
    raw_retention_days: int
    grants: tuple[tuple[str, str], ...]  # (username, project role)


DEV_PROJECTS: tuple[DevProject, ...] = (
    DevProject(
        "example-active",
        "Running. operator works with the data; manager and pm manage who is on it and its dates "
        "without seeing the data; support reads it and manages its tools and dates; lead holds everything.",
        -14,
        60,
        90,
        _TEAM,
    ),
    DevProject(
        "example-retention",
        "Ended ten days ago and in its retention: takes no new data. Only grants with retention access still read "
        "it: support's and lead's. operator no longer does.",
        -120,
        -10,
        90,
        _TEAM,
    ),
    DevProject(
        "example-unassigned",
        "Nobody is granted access here: manager, pm, support and admin see its details only (projects:ViewAll), "
        "operator doesn't see it at all, lead reaches it through a global access grant.",
        -7,
        30,
        90,
        (),
    ),
)


def seed(conn: Any) -> None:
    """Write DEV_ACCOUNTS (every time) and DEV_PROJECTS (those missing, with their grants and tool switches)."""
    now = datetime.now(UTC)
    with conn.cursor() as cur:
        cur.execute(SEED_LOCK)
        for username, role, global_role in DEV_ACCOUNTS:
            if not ensure_local_account(cur, username, username, role, global_role=global_role):
                logger.warning("A development account's name is taken by a single sign-on or service account: skipped")
        for project in DEV_PROJECTS:
            starts_at = now + timedelta(days=project.starts_days)
            cur.execute(
                "INSERT INTO projects (name, description, starts_at, ends_at, raw_retention_days, "
                "retained_retention_days) VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT ((lower(name))) DO NOTHING "
                "RETURNING id",
                (
                    project.name,
                    project.description,
                    starts_at,
                    now + timedelta(days=project.ends_days),
                    project.raw_retention_days,
                    RETAINED_RETENTION_DAYS,
                ),
            )
            row = cur.fetchone()
            if row is None:
                continue  # written by an earlier seed: left as it is now
            (project_id,) = row
            for tool, spec in SWITCHES.items():
                cur.execute(
                    "INSERT INTO auth.project_tools (project_id, tool, enabled) VALUES (%s, %s, %s) "
                    "ON CONFLICT DO NOTHING",
                    (project_id, tool, spec.default_in_project),
                )
            for username, role in project.grants:
                # From the project's start, so that the grants of a project that has already ended are on record
                cur.execute(
                    """
                    INSERT INTO auth.grants (project_id, user_id, role_id, starts_at, retention_access)
                    SELECT %(project)s, u.id, r.id, %(starts_at)s, %(retained)s
                    FROM auth.users u, auth.roles r
                    WHERE lower(u.username) = lower(%(user)s) AND u.kind = 'user' AND u.oidc_issuer IS NULL
                      AND r.name = %(role)s AND r.kind = %(kind)s
                    """,
                    {
                        "project": project_id,
                        "user": username,
                        "role": role,
                        "kind": PROJECT,
                        "starts_at": starts_at,
                        "retained": role in _RETAINED_BY_DEFAULT,
                    },
                )
