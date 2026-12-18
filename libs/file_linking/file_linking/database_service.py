"""
Database service layer for file linking system.

Handles all database operations for file_listings and file_linkings tables. Both are kept per project: the same
source (host) in two projects has two separate sets of rows, so nothing learned in one project shows in another.
"""

from enum import StrEnum
from uuid import UUID

import asyncpg
from common.logger import get_logger
from common.models2.api import is_known_source

logger = get_logger(__name__)


class FileListingStatus(StrEnum):
    NEEDS_TO_BE_COLLECTED = "needs_to_be_collected"
    NOT_EXISTS = "not_exists"
    COLLECTED = "collected"
    NOT_WANTED = "not_wanted"


class FileLinkingDatabaseService:
    """Service for managing file listings and linkings in the database."""

    def __init__(self, connection_pool: asyncpg.Pool):
        self.pool = connection_pool

    async def add_file_listing(
        self,
        project_id: UUID,
        source: str,
        path: str,
        status: FileListingStatus,
        object_id: UUID | None = None,
        conn=None,
    ) -> bool:
        """
        Add or update entry in file_listings table.

        Args:
            project_id: ID of the project the file belongs to
            source: Source identifier (e.g., agent_id/source)
            path: File path
            status: Current collection status
            object_id: UUID if file is already collected
            conn: Optional database connection to use (for transactions)

        Returns:
            bool: True if successful, False otherwise
        """
        # Files from an unknown origin are never grouped as one host's listing
        if is_known_source(source) and path:
            try:
                # Use single upsert query for better performance
                # UPDATE only executes on actual conflicts, not on every call
                upsert_query = """
                    INSERT INTO file_listings (project_id, source, path, object_id, status)
                    VALUES ($1, $2, $3, $4, $5)
                    ON CONFLICT (project_id, source, path_lower)
                    DO UPDATE SET
                        object_id = CASE
                            WHEN file_listings.status = 'collected' THEN file_listings.object_id
                            ELSE EXCLUDED.object_id
                        END,
                        status = CASE
                            WHEN file_listings.status = 'collected' THEN file_listings.status
                            ELSE EXCLUDED.status
                        END,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE file_listings.status != 'collected' OR EXCLUDED.status = 'collected'
                """

                if conn:
                    # Use provided connection (part of transaction)
                    await conn.execute(upsert_query, project_id, source, path, object_id, status.value)
                else:
                    # Acquire new connection
                    async with self.pool.acquire() as conn:
                        await conn.execute(upsert_query, project_id, source, path, object_id, status.value)

                logger.debug("Added/updated file listing", status=status.value, object_id=object_id)
                return True

            except Exception as e:
                logger.exception(
                    "Error adding file listing", status=status.value, object_id=object_id, error=type(e).__name__
                )
                return False

        return False

    async def add_file_linking(
        self,
        project_id: UUID,
        source: str,
        file_path_1: str,
        file_path_2: str,
        link_type: str | None = None,
        conn=None,
    ) -> bool:
        """
        Add relationship between two files in file_linkings table.

        Args:
            project_id: ID of the project the file belongs to
            source: Source identifier
            file_path_1: First file path
            file_path_2: Second file path (linked to first)
            link_type: Type of relationship (optional)
            conn: Optional database connection to use (for transactions)

        Returns:
            bool: True if successful, False otherwise
        """
        # Files from an unknown origin are never linked as if from one host
        if is_known_source(source) and file_path_1 and file_path_2:
            try:
                # Use single upsert query for better performance
                # UPDATE only executes on actual conflicts, not on every call
                upsert_query = """
                    INSERT INTO file_linkings (project_id, source, file_path_1, file_path_2, link_type)
                    VALUES ($1, $2, $3, $4, $5)
                    ON CONFLICT (project_id, source, file_path_1, file_path_2)
                    DO UPDATE SET
                        link_type = EXCLUDED.link_type,
                        updated_at = CURRENT_TIMESTAMP
                """

                if conn:
                    # Use provided connection (part of transaction)
                    await conn.execute(upsert_query, project_id, source, file_path_1, file_path_2, link_type)
                else:
                    # Acquire new connection
                    async with self.pool.acquire() as conn:
                        await conn.execute(upsert_query, project_id, source, file_path_1, file_path_2, link_type)

                logger.debug("Added file linking", link_type=link_type)
                return True

            except Exception as e:
                logger.exception("Error adding file linking", link_type=link_type, error=type(e).__name__)
                return False

        return False

    async def get_placeholder_entries(self, project_id: UUID, source: str) -> list[dict]:
        """
        Query entries containing any known placeholders for a project's source.

        Dynamically reads the PLACEHOLDERS registry to build the query.

        Args:
            project_id: ID of the project the file belongs to
            source: Source identifier

        Returns:
            List of dicts with 'table_name' and 'path' keys

        Example:
            [
                {'table_name': 'file_listings', 'path': '/C:/Users/<WINDOWS_USERNAME>/...'},
                {'table_name': 'file_linkings', 'path': '/C:/Users/<WINDOWS_SECURITY_IDENTIFIER>/...'}
            ]
        """
        try:
            # Import PLACEHOLDERS dynamically to avoid circular dependency
            from .placeholder_resolver import PLACEHOLDERS

            if not PLACEHOLDERS:
                return []

            # Build LIKE conditions from PLACEHOLDERS array for each table
            placeholder_conditions_listings = " OR ".join(
                [f"file_listings.path LIKE '%{p.name}%'" for p in PLACEHOLDERS]
            )
            placeholder_conditions_linkings = " OR ".join(
                [f"file_linkings.file_path_2 LIKE '%{p.name}%'" for p in PLACEHOLDERS]
            )

            query = f"""
                SELECT 'file_listings' as table_name, path
                FROM file_listings
                WHERE project_id = $1 AND source = $2 AND ({placeholder_conditions_listings})
                UNION
                SELECT 'file_linkings' as table_name, file_path_2 as path
                FROM file_linkings
                WHERE project_id = $1 AND source = $2 AND ({placeholder_conditions_linkings})
            """  # noqa: S608  # placeholder names are constants

            # Use asyncpg for async operations
            async with self.pool.acquire() as conn:
                rows = await conn.fetch(query, project_id, source)
                results = [{"table_name": row["table_name"], "path": row["path"]} for row in rows]

                logger.debug("Queried placeholder entries", count=len(results))
                return results

        except Exception as e:
            logger.exception("Error querying placeholder entries", error=type(e).__name__)
            return []

    async def get_collected_files(self, project_id: UUID, source: str) -> list[str]:
        """
        Get all file paths that have been collected for a project's source.

        Used for backward resolution to check if a real file exists
        before inserting a placeholder path.

        Args:
            project_id: ID of the project the file belongs to
            source: Source identifier

        Returns:
            List of file paths with status='collected'
        """
        try:
            query = """
                SELECT DISTINCT path
                FROM file_listings
                WHERE project_id = $1 AND source = $2
                AND status = 'collected'
                AND object_id IS NOT NULL
            """

            async with self.pool.acquire() as conn:
                rows = await conn.fetch(query, project_id, source)
                paths = [row["path"] for row in rows]

                logger.debug("Queried collected files", count=len(paths))
                return paths

        except Exception as e:
            logger.exception("Error querying collected files", error=type(e).__name__)
            return []

    async def update_file_listing_path(
        self, project_id: UUID, source: str, old_path: str, new_path: str, conn=None
    ) -> bool:
        """
        Update path in file_listings table.

        Used to replace placeholder paths with resolved real paths. When a listing already has the new path (the real
        file was listed first), the placeholder's row is removed instead: the real file's row stands for it.

        Args:
            project_id: ID of the project the file belongs to
            source: Source identifier
            old_path: Current path (with placeholders)
            new_path: New path (resolved)
            conn: Optional database connection to use (for transactions)

        Returns:
            bool: True if successful, False otherwise
        """
        try:
            query = """
                WITH existing AS (
                    SELECT 1 FROM file_listings
                    WHERE project_id = $1 AND source = $2 AND path_lower = LOWER($4) AND LOWER($4) <> LOWER($3)
                ), moved AS (
                    UPDATE file_listings
                    SET path = $4, updated_at = CURRENT_TIMESTAMP
                    WHERE project_id = $1 AND source = $2 AND path_lower = LOWER($3) AND NOT EXISTS (SELECT 1 FROM existing)
                )
                DELETE FROM file_listings
                WHERE project_id = $1 AND source = $2 AND path_lower = LOWER($3) AND EXISTS (SELECT 1 FROM existing)
                  AND status <> 'collected'
            """

            if conn:
                # Use provided connection (part of transaction)
                await conn.execute(query, project_id, source, old_path, new_path)
            else:
                # Acquire new connection
                async with self.pool.acquire() as conn:
                    await conn.execute(query, project_id, source, old_path, new_path)

            logger.info("Updated file listing path")
            return True

        except Exception as e:
            logger.exception("Error updating file listing path", error=type(e).__name__)
            return False

    async def update_file_linking_path(
        self, project_id: UUID, source: str, old_path: str, new_path: str, conn=None
    ) -> bool:
        """
        Update file_path_2 in file_linkings table.

        Used to replace placeholder paths with resolved real paths. A placeholder linking whose file already has the
        same linking to the new path is removed instead.

        Args:
            project_id: ID of the project the file belongs to
            source: Source identifier
            old_path: Current path (with placeholders)
            new_path: New path (resolved)
            conn: Optional database connection to use (for transactions)

        Returns:
            bool: True if successful, False otherwise
        """
        try:
            query = """
                WITH placeholder AS (
                    SELECT linking_id, file_path_1 FROM file_linkings
                    WHERE project_id = $1 AND source = $2 AND LOWER(file_path_2) = LOWER($3) AND file_path_2 <> $4
                ), duplicate AS (
                    SELECT p.linking_id FROM placeholder p
                    WHERE EXISTS (
                        SELECT 1 FROM file_linkings l
                        WHERE l.project_id = $1 AND l.source = $2 AND l.file_path_1 = p.file_path_1 AND l.file_path_2 = $4
                    )
                ), dropped AS (
                    DELETE FROM file_linkings WHERE linking_id IN (SELECT linking_id FROM duplicate)
                )
                UPDATE file_linkings
                SET file_path_2 = $4, updated_at = CURRENT_TIMESTAMP
                WHERE linking_id IN (SELECT linking_id FROM placeholder)
                  AND linking_id NOT IN (SELECT linking_id FROM duplicate)
            """

            if conn:
                # Use provided connection (part of transaction)
                await conn.execute(query, project_id, source, old_path, new_path)
            else:
                # Acquire new connection
                async with self.pool.acquire() as conn:
                    await conn.execute(query, project_id, source, old_path, new_path)

            logger.info("Updated file linking path")
            return True

        except Exception as e:
            logger.exception("Error updating file linking path", error=type(e).__name__)
            return False
