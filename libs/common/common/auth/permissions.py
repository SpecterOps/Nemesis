"""Permission names and the built-in roles.

A role is a named set of permissions. The three built-in roles are written to the database at startup and can't be
edited; other roles are created through the API from the permissions below. A permission is `area:Action`.
"""

from dataclasses import dataclass
from enum import StrEnum


class Permission(StrEnum):
    FILES_READ = "files:Read"
    FILES_UPLOAD = "files:Upload"
    FILES_ANNOTATE = "files:Annotate"  # tags, feedback, dismissing a suggested collection
    FINDINGS_READ = "findings:Read"
    FINDINGS_TRIAGE = "findings:Triage"
    CREDENTIALS_READ = "credentials:Read"  # browser logins and cookies, DPAPI key material
    CREDENTIALS_SUBMIT = "credentials:Submit"
    ENRICHMENTS_RUN = "enrichments:Run"
    AGENTS_RUN = "agents:Run"
    REPORTS_READ = "reports:Read"
    CHATBOT_USE = "chatbot:Use"
    YARA_MANAGE = "yara:Manage"
    SETTINGS_MANAGE = "settings:Manage"  # alert settings, agent prompts, symbol stores
    SYSTEM_READ = "system:Read"  # queues, workflows, storage and service status
    SYSTEM_CLEANUP = "system:Cleanup"  # deletes data
    # The operations tools (Grafana, RabbitMQ, LiteLLM, Phoenix, Hasura's console): they see every project's data
    SYSTEM_OPERATE = "system:Operate"
    PROJECTS_MANAGE = "projects:Manage"  # create projects, assign members
    PROJECTS_ACCESS_ALL = "projects:AccessAll"  # every project, without being a member
    USERS_MANAGE = "users:Manage"
    ROLES_MANAGE = "roles:Manage"
    TOKENS_MANAGE = "tokens:Manage"  # the caller's own API tokens
    CONNECTORS_MANAGE = "connectors:Manage"
    MCP_RUN_SQL = "mcp:RunSql"  # the MCP server's read-only SQL tool (docs/mcp.md)


# Permissions that reach every project's data, whatever the caller's memberships: a role may only hold them together
# with PROJECTS_ACCESS_ALL, and an API token limited to some projects can't use them.
# - chatbot:Use and system:Operate read data without a project filter.
# - system:Cleanup deletes data of every project.
# - users:Manage sets passwords and issues service-account tokens for accounts in any project.
# - projects:Manage creates projects, whose names are unique across every project: a creator who couldn't see them
#   all would learn the names of projects that aren't theirs from the refusals.
# - mcp:RunSql: the MCP server's SQL tool reads every project until it can be confined to the caller's (docs/mcp.md).
REQUIRES_ALL_PROJECTS = frozenset(
    {
        Permission.CHATBOT_USE,
        Permission.SYSTEM_OPERATE,
        Permission.SYSTEM_CLEANUP,
        Permission.USERS_MANAGE,
        Permission.PROJECTS_MANAGE,
        Permission.MCP_RUN_SQL,
    }
)

# What each permission needs next to it in a role. The chatbot's tools read files, findings and decrypted credentials,
# so it is only for those who may read all three.
REQUIRES: dict[Permission, frozenset[Permission]] = {
    p: frozenset({Permission.PROJECTS_ACCESS_ALL}) for p in REQUIRES_ALL_PROJECTS
} | {
    Permission.CHATBOT_USE: frozenset(
        {
            Permission.PROJECTS_ACCESS_ALL,
            Permission.FILES_READ,
            Permission.FINDINGS_READ,
            Permission.CREDENTIALS_READ,
        }
    )
}


@dataclass(frozen=True)
class BuiltinRole:
    name: str
    description: str
    permissions: frozenset[Permission]


_OPERATOR = frozenset(
    {
        Permission.FILES_READ,
        Permission.FILES_UPLOAD,
        Permission.FILES_ANNOTATE,
        Permission.FINDINGS_READ,
        Permission.FINDINGS_TRIAGE,
        Permission.CREDENTIALS_READ,
        Permission.CREDENTIALS_SUBMIT,
        Permission.ENRICHMENTS_RUN,
        Permission.AGENTS_RUN,
        Permission.TOKENS_MANAGE,
    }
)
_MANAGER = _OPERATOR | {
    Permission.PROJECTS_ACCESS_ALL,
    Permission.PROJECTS_MANAGE,
    Permission.REPORTS_READ,
    Permission.CHATBOT_USE,
    Permission.YARA_MANAGE,
    Permission.SYSTEM_READ,
    Permission.MCP_RUN_SQL,
}

OPERATOR = "Operator"
MANAGER = "Manager"
ADMIN = "Admin"

BUILTIN_ROLES: tuple[BuiltinRole, ...] = (
    BuiltinRole(OPERATOR, "Works with the data of the projects they are assigned to", _OPERATOR),
    BuiltinRole(MANAGER, "Sees every project; creates projects and assigns people to them", _MANAGER),
    BuiltinRole(ADMIN, "Everything, including users, roles and system settings", frozenset(Permission)),
)


def validate_permissions(names: list[str] | set[str] | frozenset[str]) -> frozenset[Permission]:
    """The permissions named, or ValueError naming the unknown ones or a combination that isn't allowed."""
    unknown = sorted(set(names) - {p.value for p in Permission})
    if unknown:
        raise ValueError(f"Unknown permission(s): {', '.join(unknown)}")
    permissions = frozenset(Permission(name) for name in names)
    for permission in sorted(permissions & REQUIRES.keys()):
        missing = sorted(p.value for p in REQUIRES[permission] - permissions)
        if missing:
            raise ValueError(f"{permission.value} requires {', '.join(missing)}")
    return permissions
