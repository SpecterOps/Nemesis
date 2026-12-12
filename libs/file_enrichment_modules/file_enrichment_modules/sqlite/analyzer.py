# enrichment_modules/sqlite/analyzer.py
import base64
import sqlite3
import tempfile
from typing import Any, ClassVar
from uuid import UUID

from common.logger import get_logger
from common.models import EnrichmentResult, Transform
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from common.untrusted_sqlite import generated_columns, read_untrusted_sqlite_async
from file_enrichment_modules.module_loader import EnrichmentModule

logger = get_logger(__name__)

# Longest sample value kept in the results; collected values can be megabytes long
MAX_VALUE_CHARS = 1024


def safe_str_conversion(value: Any) -> str:
    """Convert any value to a string representation of at most about MAX_VALUE_CHARS characters."""
    if value is None:
        return "NULL"

    # For bytes, try to decode as UTF-8, fallback to base64
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            # Base64 of 3n bytes is 4n characters
            head = value[: MAX_VALUE_CHARS * 3 // 4]
            encoded = f"<binary:{base64.b64encode(head).decode('ascii')}>"
            return encoded if len(head) == len(value) else f"{encoded}...[{len(value) - len(head)} more bytes]"

    text = value if isinstance(value, str) else str(value)
    if len(text) <= MAX_VALUE_CHARS:
        return text
    return f"{text[:MAX_VALUE_CHARS]}...[{len(text) - MAX_VALUE_CHARS} more]"


def quote_identifier(name: str) -> str:
    """Quote a table name read from the file so it can't change the meaning of the query."""
    return '"' + name.replace('"', '""') + '"'


def get_table_data(cursor: sqlite3.Cursor, table: str, sample_size: int = 3) -> dict:
    """Get schema and sample data for a single table."""
    try:
        # A generated column's expression runs on every read and can build a huge value per row
        generated = generated_columns(cursor.connection, table)
        if generated:
            return {"schema": [], "column_types": [], "data": [], "error": f"generated columns: {', '.join(generated)}"}

        # Get columns
        col_data = cursor.execute(f"PRAGMA table_info({quote_identifier(table)});").fetchall()
        columns = [c[1] for c in col_data]
        column_types = [c[2] for c in col_data]

        # Get sample rows with proper type handling
        cursor.execute(f"SELECT * FROM {quote_identifier(table)} LIMIT {sample_size};")  # noqa: S608  # table name quoted by quote_identifier; sample_size an int
        raw_data = cursor.fetchall()

        # Convert each value safely to string
        rows = []
        for row in raw_data:
            safe_row = [safe_str_conversion(value) for value in row]
            rows.append(safe_row)

        return {"schema": columns, "column_types": column_types, "data": rows}
    except (sqlite3.OperationalError, sqlite3.DataError) as e:
        # DataError: a value is longer than the untrusted-database size limit ("string or blob too big")
        if str(e) == "interrupted":
            raise  # the time budget ran out; stop reading the rest of the database
        logger.warning(f"Error getting data for table {table}: {type(e).__name__}")
        return {"schema": [], "column_types": [], "data": [], "error": str(e)}


def format_sqlite_data(database_data: dict) -> str:
    """Format SQLite data into a human-readable string."""
    output = []
    for table, data in database_data.items():
        output.append(f"Table: {table}")

        if "error" in data:
            output.append(f"Error reading table: {data['error']}")
            output.append("")
            continue

        # Show schema with column types
        schema_with_types = [
            f"{col} ({type_})" for col, type_ in zip(data["schema"], data["column_types"], strict=True)
        ]
        output.append(f"Schema: {', '.join(schema_with_types)}")

        output.append("Data:")
        for row in data["data"]:
            # Handle potentially long binary data by truncating
            formatted_row = []
            for value in row:
                if value.startswith("<binary:"):
                    formatted_value = value[:50] + "..." if len(value) > 50 else value
                else:
                    formatted_value = value
                formatted_row.append(formatted_value)
            output.append(f"   {', '.join(formatted_row)}")
        output.append("")  # Empty line between tables

    return "\n".join(output)


def read_database(conn: sqlite3.Connection) -> dict:
    """Schema and sample rows of every table in the database."""
    # Handle binary data properly to avoid UTF-8 decode errors
    conn.text_factory = lambda x: x.decode("utf-8", errors="replace") if isinstance(x, bytes) else x
    cursor = conn.cursor()
    tables = [t[0] for t in cursor.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()]
    return {table: get_table_data(cursor, table) for table in tables}


class SqliteParser(EnrichmentModule):
    name: str = "sqlite_parser"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None
        # the workflows this module should automatically run in
        self.workflows = ["default"]

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Determine if this module should run."""
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)
        should_run = (
            "sqlite 3.x database" in file_enriched.magic_type.lower()
            or file_enriched.file_name.lower().endswith(".sqlite")
        )
        return should_run and not file_enriched.is_plaintext

    async def _analyze_sqlite_database(self, file_path: str, file_enriched) -> EnrichmentResult | None:
        """Analyze SQLite database file and generate enrichment result.

        Args:
            file_path: Path to the SQLite database file to analyze
            file_enriched: File enrichment data

        Returns:
            EnrichmentResult or None if analysis fails
        """
        enrichment_result = EnrichmentResult(module_name=self.name, dependencies=self.dependencies)

        try:
            # The collected database is untrusted: read it read-only, time-limited and off the event loop
            database_data = await read_untrusted_sqlite_async(file_path, read_database)
            # Store the raw parsed data
            enrichment_result.results = database_data

            # Create human-readable display
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as tmp_display_file:
                display = format_sqlite_data(database_data)
                tmp_display_file.write(display)
                tmp_display_file.flush()

                object_id = await self.storage.upload_file(tmp_display_file.name, project_id=file_enriched.project_id)

                displayable_parsed = Transform(
                    type="displayable_parsed",
                    object_id=object_id,
                    metadata={
                        "file_name": f"{file_enriched.file_name}.txt",
                        "display_type_in_dashboard": "monaco",
                        "default_display": True,
                    },
                )
            enrichment_result.transforms = [displayable_parsed]

            return enrichment_result

        except Exception:
            logger.exception("Error analyzing SQLite database", object_id=file_enriched.object_id)
            return None

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process SQLite database file using the state store.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file

        Returns:
            EnrichmentResult or None if processing fails
        """
        try:
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

            # Use provided file_path if available, otherwise download
            if file_path:
                return await self._analyze_sqlite_database(file_path, file_enriched)
            else:
                async with self.storage.download(
                    file_enriched.object_id, project_id=file_enriched.project_id
                ) as temp_file:
                    return await self._analyze_sqlite_database(temp_file.name, file_enriched)

        except Exception:
            logger.exception(message="Error processing SQLite database")
            return None


def create_enrichment_module() -> EnrichmentModule:
    return SqliteParser()
