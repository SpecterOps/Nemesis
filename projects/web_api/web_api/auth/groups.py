"""Groups of accounts, so that one grant reaches many.

A group with an `oidc_group` follows the identity provider: at each single sign-on, a user joins or leaves it as the
groups in their token say (web_api.auth.sso), so its members are not edited here. Grants are given to groups in
Nemesis either way. Deleting a group deletes its grants (their history stays).

A group that holds system-role grants gives their permissions to its members, so changing who is in it is giving or
taking those permissions: adding or removing a member, changing which provider group it follows and deleting it need
the caller to hold every permission its system-role grants give (not revoked or ended, scheduled ones included), as
giving the grants themselves does. Groups that hold only project grants are managed with groups:Manage alone.

Functions take a psycopg connection of web-api's own pool (get_db_pool; one transaction per call).
"""

from typing import Any
from uuid import UUID

from common.auth.principal import Principal
from fastapi import HTTPException
from psycopg.errors import ForeignKeyViolation, UniqueViolation
from web_api.auth.grants import SYSTEM_ROLES_HELD

# The group's system-role grants not revoked or ended (scheduled ones included): what managing its members is judged by
_SYSTEM_GRANTS = """
    FROM auth.grants sg JOIN auth.role_permissions rp ON rp.role_id = sg.role_id
    WHERE sg.group_id = %s AND sg.role_kind = 'system' AND sg.revoked_at IS NULL
      AND (sg.ends_at IS NULL OR now() < sg.ends_at)
"""

_GROUP_SELECT = f"""
    SELECT g.id, g.name, g.description, g.oidc_group,
           (SELECT count(*) FROM auth.group_members m WHERE m.group_id = g.id), g.created_at,
           ARRAY(SELECT DISTINCT rp.permission {_SYSTEM_GRANTS.replace("%s", "g.id")})
    FROM auth.groups g
"""  # noqa: S608  # constant SQL


def _group_row(row: tuple) -> dict[str, Any]:
    group_id, name, description, oidc_group, members, created_at, permissions = row
    return {
        "id": group_id,
        "name": name,
        "description": description,
        "oidc_group": oidc_group,
        "members": members,
        "created_at": created_at,
        "permissions": sorted(permissions),
    }


def list_groups(conn: Any) -> list[dict[str, Any]]:
    with conn.cursor() as cur:
        cur.execute(_GROUP_SELECT + " ORDER BY lower(g.name)")
        return [_group_row(row) for row in cur.fetchall()]


def _get_group(cur: Any, group_id: UUID, *, lock: bool = False) -> dict[str, Any]:
    cur.execute(_GROUP_SELECT + " WHERE g.id = %s" + (" FOR UPDATE OF g" if lock else ""), (group_id,))
    row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Group not found")
    return _group_row(row)


def get_group(conn: Any, group_id: UUID) -> dict[str, Any]:
    with conn.cursor() as cur:
        return _get_group(cur, group_id)


def _within_callers(cur: Any, principal: Principal, group_id: UUID) -> None:
    """403 unless the caller holds every permission the group's system-role grants give or will give. The group is
    locked (by _get_group) first: a grant to it waits for this transaction."""
    cur.execute("SELECT DISTINCT rp.permission " + _SYSTEM_GRANTS, (group_id,))
    beyond = sorted({row[0] for row in cur.fetchall()} - principal.permissions)
    if beyond:
        raise HTTPException(
            status_code=403,
            detail=f"The group's system roles give permissions you don't hold: {', '.join(beyond)}",
        )


def _conflict(e: UniqueViolation) -> HTTPException:
    if e.diag.constraint_name == "groups_oidc_group_key":
        return HTTPException(status_code=409, detail="Another group already follows that identity provider group")
    return HTTPException(status_code=409, detail="A group with that name already exists")


def create_group(conn: Any, name: str, description: str, oidc_group: str | None) -> dict[str, Any]:
    with conn.cursor() as cur:
        try:
            cur.execute(
                "INSERT INTO auth.groups (name, description, oidc_group) VALUES (%s, %s, %s) RETURNING id",
                (name.strip(), description, oidc_group),
            )
        except UniqueViolation as e:
            raise _conflict(e) from e
        (group_id,) = cur.fetchone()
        return _get_group(cur, group_id)


def update_group(conn: Any, principal: Principal, group_id: UUID, changes: dict[str, Any]) -> dict[str, Any]:
    """Apply CHANGES (name, description, oidc_group; only the keys present, oidc_group None: stop following). Which
    provider group it follows decides its members: changing it is guarded like changing them."""
    with conn.cursor() as cur:
        group = _get_group(cur, group_id, lock=True)
        if "oidc_group" in changes and changes["oidc_group"] != group["oidc_group"]:
            _within_callers(cur, principal, group_id)
        try:
            if changes.get("name") is not None:
                cur.execute("UPDATE auth.groups SET name = %s WHERE id = %s", (changes["name"].strip(), group_id))
            if changes.get("description") is not None:
                cur.execute("UPDATE auth.groups SET description = %s WHERE id = %s", (changes["description"], group_id))
            if "oidc_group" in changes:
                cur.execute("UPDATE auth.groups SET oidc_group = %s WHERE id = %s", (changes["oidc_group"], group_id))
        except UniqueViolation as e:
            raise _conflict(e) from e
        return _get_group(cur, group_id)


def delete_group(conn: Any, principal: Principal, group_id: UUID) -> None:
    with conn.cursor() as cur:
        _get_group(cur, group_id, lock=True)
        _within_callers(cur, principal, group_id)
        cur.execute("DELETE FROM auth.groups WHERE id = %s", (group_id,))


def list_members(conn: Any, group_id: UUID) -> list[dict[str, Any]]:
    with conn.cursor() as cur:
        _get_group(cur, group_id)
        cur.execute(
            f"""
            SELECT u.id, u.username, u.display_name, u.kind, {SYSTEM_ROLES_HELD}, u.disabled, u.email, m.added_at
            FROM auth.group_members m JOIN auth.users u ON u.id = m.user_id
            WHERE m.group_id = %s ORDER BY lower(u.username)
            """,  # noqa: S608  # constant SQL, values bound
            (group_id,),
        )
        columns = ("id", "username", "display_name", "kind", "roles", "disabled", "email", "added_at")
        return [dict(zip(columns, row, strict=True)) for row in cur.fetchall()]


def _editable_members(cur: Any, principal: Principal, group_id: UUID) -> None:
    if _get_group(cur, group_id, lock=True)["oidc_group"] is not None:
        raise HTTPException(
            status_code=409,
            detail="This group follows the identity provider: its members change when they sign in",
        )
    _within_callers(cur, principal, group_id)


def add_member(conn: Any, principal: Principal, group_id: UUID, user_id: UUID) -> None:
    with conn.cursor() as cur:
        _editable_members(cur, principal, group_id)
        try:
            cur.execute(
                "INSERT INTO auth.group_members (group_id, user_id) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                (group_id, user_id),
            )
        except ForeignKeyViolation as e:
            raise HTTPException(status_code=404, detail="User not found") from e


def remove_member(conn: Any, principal: Principal, group_id: UUID, user_id: UUID) -> None:
    with conn.cursor() as cur:
        _editable_members(cur, principal, group_id)
        cur.execute("DELETE FROM auth.group_members WHERE group_id = %s AND user_id = %s", (group_id, user_id))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="The user is not in the group")
