# enrichment_modules/chromium_logins/analyzer.py
import csv
import sqlite3
import tempfile
from typing import TYPE_CHECKING, ClassVar
from uuid import UUID

if TYPE_CHECKING:
    pass

from chromium import convert_chromium_timestamp, process_chromium_logins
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
    require_tables(conn, "logins")
    return {
        "login_count": conn.execute("SELECT COUNT(*) FROM logins").fetchone()[0],
        # Count of logins with non-empty password_value
        "password_count": conn.execute("SELECT COUNT(*) FROM logins WHERE password_value IS NOT NULL").fetchone()[0],
        "recent": conn.execute("""
            SELECT origin_url, username_value, date_last_used
            FROM logins
            ORDER BY date_last_used DESC
            LIMIT 10
        """).fetchall(),
        "export": conn.execute("""
            SELECT origin_url, username_value, signon_realm, date_created,
                   date_last_used, date_password_modified, times_used
            FROM logins
        """).fetchall(),
    }


class ChromeLoginsParser(EnrichmentModule):
    name: str = "chrome_logins_parser"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        # the workflows this module should automatically run in
        self.workflows = ["default"]

        self.dpapi_manager: DpapiManager = None  # ty: ignore[invalid-assignment]  # set by file_enrichment at startup
        self.asyncpg_pool = None

        # Tables Chromium creates in every Login Data database
        self.required_schema = {"logins": "table", "insecure_credentials": "table"}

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
        """Process Chrome Login Data database.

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
            await process_chromium_logins(object_id, file_path, self.dpapi_manager, self.asyncpg_pool)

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

            # Logins summary
            report_lines.append("# Chrome Logins Summary")
            report_lines.append(f"\nTotal logins: {data['login_count']}")
            report_lines.append(f"\nLogins with saved passwords: {data['password_count']}")

            # Most recently used logins
            report_lines.append("\n## Most Recently Used Logins")
            report_lines.append("\n| Last Used Time | Origin URL | Username |")
            report_lines.append("| -------------- | ---------- | -------- |")
            for origin_url, username_value, date_last_used in data["recent"]:
                last_used_iso = convert_chromium_timestamp(date_last_used, True)
                # Escape pipe characters to prevent table formatting issues
                safe_origin = origin_url.replace("|", "\\|") if origin_url else ""
                safe_username = username_value.replace("|", "\\|") if username_value else ""
                report_lines.append(f"| {last_used_iso} | {safe_origin} | {safe_username} |")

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

            # Export logins table
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="") as tmp_logins:
                writer = csv.writer(tmp_logins)
                writer.writerow(
                    [
                        "origin_url",
                        "username_value",
                        "signon_realm",
                        "date_created",
                        "date_last_used",
                        "date_password_modified",
                        "times_used",
                    ]
                )
                for row in data["export"]:
                    # Convert Chromium timestamps to ISO format
                    date_created = convert_chromium_timestamp(row[3], True) if row[3] else None
                    date_last_used = convert_chromium_timestamp(row[4], True) if row[4] else None
                    date_password_modified = convert_chromium_timestamp(row[5], True) if row[5] else None

                    writer.writerow(
                        [row[0], row[1], row[2], date_created, date_last_used, date_password_modified, row[6]]
                    )
                tmp_logins.flush()
                logins_object_id = await self.storage.upload_file(tmp_logins.name, project_id=file_enriched.project_id)

                transforms.append(
                    Transform(
                        type="chromium_logins",
                        object_id=logins_object_id,
                        metadata={
                            "file_name": f"{file_enriched.file_name}_chromium_logins.csv",
                            "offer_as_download": True,
                        },
                    )
                )

            enrichment_result.transforms = transforms
            return enrichment_result

        except Exception:
            logger.exception(
                "Error processing Chrome Login Data database",
                object_id=object_id,
            )


def create_enrichment_module() -> EnrichmentModule:
    return ChromeLoginsParser()
