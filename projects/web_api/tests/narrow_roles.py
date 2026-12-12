"""Project roles narrower than the seeded four, as an administrator would make them in Settings > Roles: what the
database-backed tests grant to check that a person sees one tool's data and nothing of the others."""

from typing import Any

from common.auth.roles import OPERATOR, PROJECT, PROJECT_ROLES, SeededRole
from common.workspaces import MCP, TOOLS

FILES_VIEWER = SeededRole("Files Viewer", PROJECT, "Reads in the Files tool", TOOLS["files"].read_actions)
FINDINGS_VIEWER = SeededRole("Findings Viewer", PROJECT, "Reads in the Findings tool", TOOLS["findings"].read_actions)
# The Operator without approving MCP actions: who sees only their own actions
OPERATOR_NO_APPROVALS = SeededRole(
    "Operator Without Approvals",
    PROJECT,
    "Works with the data in every tool, without approving MCP actions",
    next(r for r in PROJECT_ROLES if r.name == OPERATOR).permissions - frozenset(MCP.actions),
)
NARROW_ROLES = (FILES_VIEWER, FINDINGS_VIEWER, OPERATOR_NO_APPROVALS)


def ensure_narrow_roles(owner: Any) -> None:
    """Write the narrow roles that are missing (they are left in the test database, like the seeded ones)."""
    for role in NARROW_ROLES:
        created = owner.execute(
            "INSERT INTO auth.roles (name, kind, description, builtin) VALUES (%s, %s, %s, FALSE) "
            "ON CONFLICT (name, kind) DO NOTHING RETURNING id",
            (role.name, role.kind, role.description),
        ).fetchone()
        if created is not None:
            for permission in sorted(p.value for p in role.permissions):
                owner.execute(
                    "INSERT INTO auth.role_permissions (role_id, permission) VALUES (%s, %s)", (created[0], permission)
                )
