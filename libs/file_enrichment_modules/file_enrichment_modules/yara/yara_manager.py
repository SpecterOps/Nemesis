import glob
import os
import threading
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import plyara
import yara_x
from common.dependency_checks import check_directory_exists
from common.logger import get_logger
from common.settings import cached_settings
from file_enrichment_modules.settings import YaraSettings
from plyara import utils as plyara_utils

if TYPE_CHECKING:
    import asyncpg

logger = get_logger(__name__)

_settings = cached_settings(YaraSettings)
YARA_RULES_FOLDER_PATH = _settings.yara_rules_folder_path
# Occurrences yara-x records per string while scanning. Bounds the scan's memory on files that repeat a matched string
# millions of times; a rule's `#a` count is capped at this value too, so only conditions needing more occurrences of
# one string than this (`#a > 10000`) behave differently.
YARA_MAX_MATCHES_PER_PATTERN = _settings.yara_max_matches_per_pattern
check_directory_exists(YARA_RULES_FOLDER_PATH)


def compile_rule_groups(
    compiler: yara_x.Compiler, groups: dict[str, list[tuple[str, str]]]
) -> tuple[list[tuple[str, str]], list[tuple[str, str, str]]]:
    """Add rules to `compiler`, one namespace per group (a rule file, or a source in the database).

    Rules in a group are compiled together, so a rule can use the private/global helper rules of its own file, whatever
    order they are stored in: rules that fail are retried after the rest of the group, until a pass adds nothing new.
    A rule that still fails (a syntax error, or a reference to a rule that does not compile) is skipped without
    dropping the rest of its group.

    Args:
        compiler: The compiler to add the rules to
        groups: namespace -> [(rule_name, rule_text)]

    Returns:
        ([(namespace, rule_name)] added, [(namespace, rule_name, error)] skipped)
    """
    added: list[tuple[str, str]] = []
    failed: list[tuple[str, str, str]] = []
    for namespace, rules in groups.items():
        compiler.new_namespace(namespace)
        pending = list(rules)
        errors: dict[str, str] = {}
        while pending:
            still_pending = []
            for rule_name, rule_text in pending:
                try:
                    # A failed add_source leaves the compiler unchanged
                    compiler.add_source(rule_text, origin=namespace)
                    added.append((namespace, rule_name))
                except Exception as e:
                    errors[rule_name] = str(e)
                    still_pending.append((rule_name, rule_text))
            if len(still_pending) == len(pending):
                break
            pending = still_pending
        failed.extend((namespace, rule_name, errors[rule_name]) for rule_name, _ in pending)
    return added, failed


# Records each rule's compile status after a load: the error of each rule that failed ($1 names, $2 errors), NULL for
# every other rule (compiled, disabled, or added after the load read the rules: the version check reloads for that).
# Only changed values are written, so workers that load the same rules write once between them, and the ruleset
# version triggers ignore compile_error: writing it never causes another reload.
_RECORD_COMPILE_STATUS = """
    UPDATE yara_rules AS r
    SET compile_error = failed.error
    FROM yara_rules AS y
    LEFT JOIN unnest($1::text[], $2::text[]) AS failed(name, error) ON failed.name = y.name
    WHERE r.name = y.name AND r.compile_error IS DISTINCT FROM failed.error
"""


class YaraRuleManager:
    _thread_local = threading.local()

    def __init__(self):
        self.parser = plyara.Plyara()
        self._compiled_rules: yara_x.Rules | None = None
        self.asyncpg_pool: asyncpg.Pool | None = None  # Connection pool for database operations
        # yara_ruleset.version when the rules in use were read from the database (None: not loaded yet)
        self.loaded_version: int | None = None

    async def initialize(self):
        """Initialize the Yara rule manager by loading and compiling rules.

        This should be called after asyncpg_pool is set. The disk rules are stored first, so the version the load
        records already counts them: the first version check does not load the same rules again.
        """
        logger.debug("Initializing YaraRuleManager")
        await self._process_disk_rules()
        await self.load_db_rules()

    async def ruleset_version(self) -> int:
        """The rule set's current version (yara_ruleset), counted up by the database whenever the rules change."""
        if not self.asyncpg_pool:
            raise RuntimeError("No asyncpg pool available to read the yara ruleset version")
        async with self.asyncpg_pool.acquire() as conn:
            version = await conn.fetchval("SELECT version FROM yara_ruleset")
        if version is None:
            raise RuntimeError("yara_ruleset has no row")
        return version

    async def reload_if_changed(self) -> bool:
        """Load the rules again when their version differs from the one in use; returns whether it loaded them.

        A failure (reading the version, or loading) raises and keeps the rules in use; the next call tries again."""
        version = await self.ruleset_version()
        if version == self.loaded_version:
            return False
        await self._load_db_rules(version)
        return True

    def _get_scanner(self) -> yara_x.Scanner | None:
        """Get or create this thread's scanner for the current rules.

        Scanners are per thread (a yara_x.Scanner is not thread safe), and a reload runs on whichever thread handles
        the notification, so each thread rebuilds its scanner when the compiled rules it was made from are replaced:
        clearing only the reloading thread's scanner left the module worker threads scanning with the old rules."""
        rules = self._compiled_rules
        if not rules:
            return None
        if getattr(self._thread_local, "rules", None) is not rules:
            scanner = yara_x.Scanner(rules)
            scanner.set_timeout(60)
            scanner.max_matches_per_pattern(YARA_MAX_MATCHES_PER_PATTERN)
            self._thread_local.scanner = scanner
            self._thread_local.rules = rules
        return self._thread_local.scanner

    def _clear_scanner(self):
        """Drop this thread's scanner; other threads rebuild theirs when they see the rules change (_get_scanner)."""
        for attr in ("scanner", "rules"):
            if hasattr(self._thread_local, attr):
                delattr(self._thread_local, attr)

    async def _process_disk_rules(self):
        """Load Yara rules from disk and insert into database if they don't exist."""
        try:
            disk_sources = {}
            disk_rules = {}  # Store rule name to content mapping
            file_groups: dict[str, list[tuple[str, str]]] = {}  # file -> [(rule_name, rule_text)] in file order

            # First load and parse all disk rules (only .yar and .yara extensions are supported)
            yara_file_paths = glob.glob(f"{YARA_RULES_FOLDER_PATH}**/*.yar*", recursive=True)
            for path in yara_file_paths:
                logger.info("Loading yara rules from disk")
                try:
                    with open(path) as fh:
                        rules = fh.read()
                        # Try to parse the rule to get its name
                        parsed_rules = self.parser.parse_string(rules)
                        for parsed_rule in parsed_rules:
                            rule_name = parsed_rule.get("rule_name")
                            if rule_name:
                                if rule_name in disk_sources:
                                    logger.warning(
                                        "Duplicate yara rule name on disk; keeping the first",
                                        rule=rule_name,
                                    )
                                    continue
                                rule_text = plyara_utils.rebuild_yara_rule(parsed_rule)
                                disk_rules[rule_name] = rule_text
                                disk_sources[rule_name] = path
                                file_groups.setdefault(path, []).append((rule_name, rule_text))
                except Exception as e:
                    logger.warning("Error parsing Yara file", error=type(e).__name__)
                    continue
                finally:
                    self.parser.clear()

            if disk_rules:
                # Validate each file as a unit (its rules may reference each other); only rules that compile are stored
                compiler = yara_x.Compiler()
                _, failed = compile_rule_groups(compiler, file_groups)
                for _path, rule_name, error in failed:
                    logger.warning("Skipping yara rule that does not compile", rule=rule_name, error=error)
                    disk_rules.pop(rule_name, None)
                logger.info(f"Validated {len(disk_rules)} disk rules", skipped=len(failed))

                # Insert rules into database if they don't exist
                if not self.asyncpg_pool:
                    logger.warning("No asyncpg pool available, cannot insert disk rules into database")
                    return

                async with self.asyncpg_pool.acquire() as conn:
                    for rule_name, rule_text in disk_rules.items():
                        try:
                            # Try to insert the rule if it doesn't exist
                            await conn.execute(
                                """
                                INSERT INTO yara_rules
                                    (name, content, source, enabled, alert_enabled, created_at, updated_at)
                                VALUES
                                    ($1, $2, $3, true, true, $4, $5)
                                ON CONFLICT (name) DO NOTHING
                                """,
                                rule_name,
                                rule_text.strip(),
                                disk_sources[rule_name],
                                datetime.now(UTC),
                                datetime.now(UTC),
                            )
                        except Exception as e:
                            logger.warn("Error inserting disk rule", rule=rule_name)
                            logger.debug(f"Error inserting disk rule: {type(e).__name__}", rule=rule_name)
                            continue

                logger.info(f"Processed {len(disk_rules)} disk rules")

        except Exception:
            logger.exception(message="Error processing disk rules")
            raise

    async def get_rule_content(self, rule_name: str) -> str | None:
        """
        Retrieve the content of a Yara rule by name.

        Args:
            rule_name: Name of the rule to retrieve

        Returns:
            The rule content if found, None otherwise
        """
        if not self.asyncpg_pool:
            logger.warning("No asyncpg pool available, cannot retrieve rule content")
            return None

        try:
            async with self.asyncpg_pool.acquire() as conn:
                result = await conn.fetchrow(
                    """
                    SELECT content
                    FROM yara_rules
                    WHERE name = $1
                    """,
                    rule_name,
                )
                return result["content"] if result else None
        except Exception as e:
            logger.exception(f"Error retrieving rule: {type(e).__name__}", rule=rule_name)
            return None

    async def load_db_rules(self):
        """Load all enabled rules from database and compile them, recording the rule set version they are."""
        if not self.asyncpg_pool:
            logger.warning("No asyncpg pool available, cannot load rules from database")
            return
        await self._load_db_rules(await self.ruleset_version())

    async def _load_db_rules(self, version: int):
        """Compile the enabled rules, use them, and record each rule's compile status and `version` as loaded.

        `version` must be read before the rules: a change made while they load then counts as not loaded yet, and the
        next version check loads the rules again. If reading or building the rules fails, the rules in use are kept;
        after any failure the version is not recorded, so the next check loads them again."""
        if not self.asyncpg_pool:
            raise RuntimeError("No asyncpg pool available to load the yara rules")

        compiler = yara_x.Compiler()

        async with self.asyncpg_pool.acquire() as conn:
            rules = await conn.fetch("""
                SELECT name, content, source
                FROM yara_rules
                WHERE enabled = true
                ORDER BY name
            """)

        logger.info(f"Loading {len(rules)} yara rules from the database")

        # Compile each source (a rule file, or rules added through the API) as its own namespace, so rules can use
        # the helper rules they were written with; one bad rule only skips itself
        groups: dict[str, list[tuple[str, str]]] = {}
        for rule in rules:
            groups.setdefault(rule["source"] or "database", []).append((rule["name"], rule["content"]))

        added, failed = compile_rule_groups(compiler, groups)
        for _source, rule_name, error in failed:
            # yara-x's message can quote the rule: it goes to the database (compile_error) and the debug log only
            logger.warning("Yara rule does not compile; skipping it", rule=rule_name)
            logger.debug("Yara rule compile error", rule=rule_name, error=error)
        valid_rules = len(added)

        # Build before replacing anything: if it fails, the rules in use stay
        compiled = compiler.build() if valid_rules > 0 else None
        if compiled is None:
            logger.warning("No valid rules to compile")
        self._compiled_rules = compiled
        # Other threads rebuild their scanners when they see the rules change (_get_scanner)
        self._clear_scanner()
        logger.info(
            f"{valid_rules} valid yara rules compiled from the database",
            skipped=len(failed),
            ruleset_version=version,
        )

        async with self.asyncpg_pool.acquire() as conn:
            await conn.execute(
                _RECORD_COMPILE_STATUS,
                [rule_name for _source, rule_name, _error in failed],
                [error for _source, _rule_name, error in failed],
            )
        self.loaded_version = version

    def match(self, target) -> list[yara_x.Rule]:
        """
        Performs Yara matching on the given target.
        Target can be either a file path string or raw data.
        """
        scanner = self._get_scanner()
        if not scanner:
            logger.debug("No Yara rules compiled")
            return []
        try:
            # Check if target is a string that could be a file path
            if isinstance(target, str) and os.path.isfile(target):
                return list(scanner.scan_file(target).matching_rules)
            else:
                # Treat as raw data
                if isinstance(target, str):
                    target = target.encode()
                return list(scanner.scan(target).matching_rules)
        except Exception as e:
            logger.exception(f"Error during Yara scanning: {type(e).__name__}")
            return []
