# enrichment_modules/chromium_cookies/analyzer.py
import csv
import sqlite3
import tempfile
from datetime import UTC, datetime
from typing import TYPE_CHECKING, ClassVar
from uuid import UUID

from chromium import convert_chromium_timestamp, process_chromium_cookies
from common.logger import get_logger
from common.models import EnrichmentResult, Transform
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from common.untrusted_sqlite import read_schema_objects_async, read_untrusted_sqlite_async, require_tables
from file_enrichment_modules.module_loader import EnrichmentModule

if TYPE_CHECKING:
    from nemesis_dpapi import DpapiManager

logger = get_logger(__name__)


def _read_report_data(conn: sqlite3.Connection) -> dict:
    conn.text_factory = lambda x: x.decode("utf-8", errors="replace")
    require_tables(conn, "cookies")
    # Chromium timestamps count microseconds from 1601-01-01, which is 11644473600 s before the Unix epoch
    now_chromium = int((datetime.now(UTC).timestamp() + 11644473600) * 1000000)
    return {
        "cookie_count": conn.execute("SELECT COUNT(*) FROM cookies").fetchone()[0],
        # Count of non-expired cookies at time of processing. Session cookies store expires_utc = 0 (no expiry), so
        # they count as live, not expired.
        "non_expired_count": conn.execute(
            "SELECT COUNT(*) FROM cookies WHERE expires_utc IS NULL OR expires_utc = 0 OR expires_utc > ?",
            (now_chromium,),
        ).fetchone()[0],
        "recent": conn.execute("""
            SELECT host_key, name, last_access_utc
            FROM cookies
            ORDER BY last_access_utc DESC
            LIMIT 10
        """).fetchall(),
        "export": conn.execute("""
            SELECT creation_utc, host_key, source_port, path, name, expires_utc,
                   last_access_utc, last_update_utc, is_secure, is_httponly,
                   is_persistent, samesite
            FROM cookies
        """).fetchall(),
    }


class ChromeCookiesParser(EnrichmentModule):
    name: str = "chrome_cookies_parser"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        # the workflows this module should automatically run in
        self.workflows = ["default"]

        self.dpapi_manager: DpapiManager = None  # ty: ignore[invalid-assignment]  # set by file_enrichment at startup
        self.asyncpg_pool = None

        # Schema objects Chromium creates in every Cookies database
        self.required_schema = {"cookies": "table", "cookies_unique_index": "index"}

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Determine if this module should run.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file
        """

        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

        if "sqlite 3.x database" not in file_enriched.magic_type.lower():
            return False

        if file_enriched.is_plaintext:
            return False

        # Recognize the database by its schema: SQLite can keep the schema anywhere in the file, and
        # reading only the schema keeps memory flat however large the collected file is
        if file_path:
            schema = await read_schema_objects_async(file_path)
        else:
            async with self.storage.download(file_enriched.object_id, project_id=file_enriched.project_id) as temp_file:
                schema = await read_schema_objects_async(temp_file.name)

        return all(schema.get(name) == kind for name, kind in self.required_schema.items())

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process Chrome Cookies database.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file
        """
        file_enriched = None
        try:
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
            enrichment_result = EnrichmentResult(module_name=self.name, dependencies=self.dependencies)
            transforms = []

            # Use the chromium library to process and insert into database
            await process_chromium_cookies(object_id, file_path, self.dpapi_manager, self.asyncpg_pool)

            # Configure SQLite to handle non-UTF8 data for report generation
            def adapt_bytes(b):
                return b.hex() if b is not None else None

            def convert_bytes(hex_str):
                return bytes.fromhex(hex_str) if hex_str is not None else None

            sqlite3.register_adapter(bytes, adapt_bytes)
            sqlite3.register_converter("BLOB", convert_bytes)

            # The collected database is untrusted: read it read-only, time-limited and off the event loop
            if file_path:
                data = await read_untrusted_sqlite_async(
                    file_path, _read_report_data, detect_types=sqlite3.PARSE_DECLTYPES
                )
            else:
                async with self.storage.download(
                    file_enriched.object_id, project_id=file_enriched.project_id
                ) as temp_file:
                    data = await read_untrusted_sqlite_async(
                        temp_file.name, _read_report_data, detect_types=sqlite3.PARSE_DECLTYPES
                    )

            # Generate summary report
            report_lines = []

            # Cookies summary
            report_lines.append("# Chrome Cookies Summary")
            report_lines.append(f"\nTotal cookies: {data['cookie_count']}")
            report_lines.append(f"Non-expired cookies (at time of processing): {data['non_expired_count']}")

            # Most recently accessed cookies
            report_lines.append("\n## Most Recently Accessed Cookies")
            report_lines.append("\n| Last Access Time | Host | Cookie Name |")
            report_lines.append("| ---------------- | ---- | ----------- |")
            for host_key, name, last_access_utc in data["recent"]:
                last_access_iso = convert_chromium_timestamp(last_access_utc, True)
                # Escape pipe characters to prevent table formatting issues
                safe_host = host_key.replace("|", "\\|") if host_key else ""
                safe_name = name.replace("|", "\\|") if name else ""
                report_lines.append(f"| {last_access_iso} | {safe_host} | {safe_name} |")

            # Create summary report transform
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as tmp_report:
                tmp_report.write("\n".join(report_lines))
                tmp_report.flush()
                report_object_id = await self.storage.upload_file(tmp_report.name, project_id=file_enriched.project_id)

                transforms.append(
                    Transform(
                        type="finding_summary",
                        object_id=report_object_id,
                        metadata={
                            "file_name": f"{file_enriched.file_name}.md",
                            "display_type_in_dashboard": "markdown",
                            "default_display": True,
                        },
                    )
                )

            # Export cookies table
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="") as tmp_cookies:
                writer = csv.writer(tmp_cookies)
                writer.writerow(
                    [
                        "creation_utc",
                        "host_key",
                        "source_port",
                        "path",
                        "name",
                        "expires_utc",
                        "last_access_utc",
                        "last_update_utc",
                        "is_secure",
                        "is_httponly",
                        "is_persistent",
                        "samesite",
                    ]
                )
                for row in data["export"]:
                    # Convert Chromium timestamps to ISO format
                    creation_utc = convert_chromium_timestamp(row[0], True) if row[0] else None
                    expires_utc = convert_chromium_timestamp(row[5], True) if row[5] else None
                    last_access_utc = convert_chromium_timestamp(row[6], True) if row[6] else None
                    last_update_utc = convert_chromium_timestamp(row[7], True) if row[7] else None

                    writer.writerow(
                        [
                            creation_utc,
                            row[1],
                            row[2],
                            row[3],
                            row[4],
                            expires_utc,
                            last_access_utc,
                            last_update_utc,
                            row[8],
                            row[9],
                            row[10],
                            row[11],
                        ]
                    )
                tmp_cookies.flush()
                cookies_object_id = await self.storage.upload_file(
                    tmp_cookies.name, project_id=file_enriched.project_id
                )

                transforms.append(
                    Transform(
                        type="chromium_cookies",
                        object_id=cookies_object_id,
                        metadata={
                            "file_name": f"{file_enriched.file_name}_chromium_cookies.csv",
                            "offer_as_download": True,
                        },
                    )
                )

            enrichment_result.transforms = transforms
            return enrichment_result

        except Exception:
            logger.exception(
                "Error processing Chrome Cookies database",
                object_id=object_id,
            )


def create_enrichment_module() -> EnrichmentModule:
    return ChromeCookiesParser()
