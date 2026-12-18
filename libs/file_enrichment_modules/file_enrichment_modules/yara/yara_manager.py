"""Each project's YARA rules, compiled for scanning its files.

A project's rules (yara_rules) run only on its own files, and only while the YARA tool (common.workspaces.YARA) is
on for the deployment and in the project. Each project's rule set has a version (yara_rulesets), counted up by the
database whenever its rules change: a scan compiles the project's rules again when the version differs from the one
it has compiled, and the watcher compiles the versions whose compile status is not recorded yet, so a saved rule's
status shows within YARA_RULESET_CHECK_SECONDS.

The rule files mounted at YARA_RULES_FOLDER_PATH are the seed: each rule that compiles is stored in yara_seed_rules
at start, and copied into each project when it is created (the database does it), or at start for the projects
created before there were any.
"""

import asyncio
import glob
import os
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from uuid import UUID

import plyara
import yara_x
from common.dependency_checks import check_directory_exists
from common.logger import get_logger
from common.settings import cached_settings
from common.workspaces import YARA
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

# Compiled rule sets kept per worker process, the most recently used projects' (a project dropped is compiled again
# at its next scan)
MAX_CACHED_PROJECTS = 32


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


def _compile(groups: dict[str, list[tuple[str, str]]]):
    """Compile GROUPS: (rules or None when none compiles, [(namespace, rule_name)] added, failures)."""
    compiler = yara_x.Compiler()
    added, failed = compile_rule_groups(compiler, groups)
    return (compiler.build() if added else None), added, failed


def read_disk_rules(folder: str) -> dict[str, tuple[str, str]]:
    """The rules of the .yar/.yara files under FOLDER that compile: name -> (rule text, file). Each file is compiled
    as a unit (its rules may use each other); a name already read from another file is skipped."""
    parser = plyara.Plyara()
    rules: dict[str, tuple[str, str]] = {}
    file_groups: dict[str, list[tuple[str, str]]] = {}  # file -> [(rule_name, rule_text)] in file order
    for path in glob.glob(f"{folder}**/*.yar*", recursive=True):
        try:
            with open(path) as fh:
                parsed_rules = parser.parse_string(fh.read())
            for parsed_rule in parsed_rules:
                rule_name = parsed_rule.get("rule_name")
                if not rule_name:
                    continue
                if rule_name in rules:
                    logger.warning("Duplicate yara rule name on disk; keeping the first", rule=rule_name)
                    continue
                rule_text = plyara_utils.rebuild_yara_rule(parsed_rule)
                rules[rule_name] = (rule_text, path)
                file_groups.setdefault(path, []).append((rule_name, rule_text))
        except Exception as e:
            logger.warning("Error parsing Yara file", error=type(e).__name__)
        finally:
            parser.clear()

    if file_groups:
        _, failed = compile_rule_groups(yara_x.Compiler(), file_groups)
        for _path, rule_name, error in failed:
            logger.warning("Skipping yara rule that does not compile", rule=rule_name, error=error)
            rules.pop(rule_name, None)
    return rules


@dataclass(frozen=True, eq=False)
class ProjectRules:
    """One project's compiled rules, as of rule set VERSION."""

    project_id: UUID
    version: int
    rules: yara_x.Rules | None  # None: no rule compiles (or the project has none enabled)
    # name -> rule text of each rule in use, for the findings
    texts: dict[str, str] = field(default_factory=dict)


# Whether the YARA tool is on for the project (the rule of common.auth.access.switched_on), and its rule set's version
# ($1 the project, $2 the tool's name)
_SCAN_STATE = """
    SELECT COALESCE((SELECT ts.enabled FROM auth.tool_settings ts WHERE ts.tool = $2), FALSE)
           AND COALESCE((SELECT pt.enabled FROM auth.project_tools pt
                         WHERE pt.project_id = $1 AND pt.tool = $2), FALSE)
           AND COALESCE((SELECT p.state = 'active' FROM projects p WHERE p.id = $1), FALSE) AS enabled,
           (SELECT rs.version FROM yara_rulesets rs WHERE rs.project_id = $1) AS version
"""

# The rule sets of the projects still holding their data whose compile status is not recorded for their version
_PENDING = """
    SELECT rs.project_id, rs.version
    FROM yara_rulesets rs JOIN projects p ON p.id = rs.project_id
    WHERE p.state = 'active' AND rs.checked_version IS DISTINCT FROM rs.version
"""

# Records the compile status of each of project $1's rules after a load: the error of each rule that failed ($2 names,
# $3 errors), NULL for every other rule (compiled, disabled, or added after the load read the rules: the version
# check loads them again). Only changed values are written, so workers that load the same rules write once between
# them, and the rule set version triggers ignore compile_error: writing it never causes another load.
_RECORD_COMPILE_STATUS = """
    UPDATE yara_rules AS r
    SET compile_error = failed.error
    FROM yara_rules AS y
    LEFT JOIN unnest($2::text[], $3::text[]) AS failed(name, error) ON failed.name = y.name
    WHERE y.project_id = $1 AND r.project_id = y.project_id AND r.name = y.name
      AND r.compile_error IS DISTINCT FROM failed.error
"""

_RECORD_CHECKED_VERSION = """
    UPDATE yara_rulesets SET checked_version = $2
    WHERE project_id = $1 AND (checked_version IS NULL OR checked_version < $2)
"""

# The seed rules become those on disk: the ones gone are removed, the others written
_DROP_OTHER_SEED_RULES = "DELETE FROM yara_seed_rules WHERE NOT (name = ANY ($1::text[]))"
_WRITE_SEED_RULE = """
    INSERT INTO yara_seed_rules (name, content, source) VALUES ($1, $2, $3)
    ON CONFLICT (name) DO UPDATE SET content = EXCLUDED.content, source = EXCLUDED.source
    WHERE (yara_seed_rules.content, yara_seed_rules.source) IS DISTINCT FROM (EXCLUDED.content, EXCLUDED.source)
"""


class YaraRuleManager:
    _thread_local = threading.local()

    def __init__(self):
        self.asyncpg_pool: asyncpg.Pool | None = None  # Connection pool for database operations
        # project id -> its compiled rules, least recently used first
        self._cache: OrderedDict[UUID, ProjectRules] = OrderedDict()
        self._cache_lock = threading.Lock()  # scans run on several worker threads

    def _pool(self) -> "asyncpg.Pool":
        if not self.asyncpg_pool:
            raise RuntimeError("No asyncpg pool available for the yara rules")
        return self.asyncpg_pool

    async def initialize(self):
        """Store the rules on disk as the seed rules, and copy them into the projects that have not had them.

        Call after asyncpg_pool is set. Projects' rules are compiled when first needed."""
        logger.debug("Initializing YaraRuleManager")
        await self.store_seed_rules()
        seeded = await self._pool().fetchval("SELECT seed_yara_rules()")
        if seeded:
            logger.info("Copied the seed yara rules into projects", project_count=seeded)

    async def store_seed_rules(self) -> int:
        """Make yara_seed_rules the rules on disk that compile; returns how many."""
        rules = read_disk_rules(YARA_RULES_FOLDER_PATH)
        async with self._pool().acquire() as conn, conn.transaction():
            await conn.execute(_DROP_OTHER_SEED_RULES, list(rules))
            await conn.executemany(
                _WRITE_SEED_RULE, [(name, text.strip(), path) for name, (text, path) in rules.items()]
            )
        logger.info(f"Stored {len(rules)} seed yara rules from disk")
        return len(rules)

    async def rules_for(self, project_id: UUID) -> ProjectRules | None:
        """The compiled rules of project PROJECT_ID, compiled again if they changed; None while the YARA tool is off
        for it (or the project no longer holds its data)."""
        row = await self._pool().fetchrow(_SCAN_STATE, project_id, YARA.name)
        if not row or not row["enabled"]:
            return None
        version = row["version"] if row["version"] is not None else 0
        with self._cache_lock:
            cached = self._cache.get(project_id)
            if cached is not None and cached.version == version:
                self._cache.move_to_end(project_id)
                return cached
        return await self._load(project_id, version)

    async def compile_pending(self) -> int:
        """Compile the rule sets whose compile status is not recorded for their current version, recording it (the
        watcher's check). Returns how many were compiled; a project that fails is logged and tried at the next check."""
        rows = await self._pool().fetch(_PENDING)
        compiled = 0
        for row in rows:
            try:
                await self._load(row["project_id"], row["version"])
                compiled += 1
            except Exception as e:
                logger.warning("Compiling a project's yara rules failed", error=type(e).__name__)
        return compiled

    async def _load(self, project_id: UUID, version: int) -> ProjectRules:
        """Compile project PROJECT_ID's enabled rules as rule set VERSION, keep them, and record each rule's compile
        status and VERSION as checked.

        VERSION must be read before the rules: a change made while they load then counts as not loaded yet, and the
        next scan or check loads the rules again. If reading or building the rules fails, it raises and the rules
        kept are left as they were; if recording the status fails, the next check tries again."""
        pool = self._pool()
        rows = await pool.fetch(
            "SELECT name, content, source FROM yara_rules WHERE project_id = $1 AND enabled ORDER BY name",
            project_id,
        )

        # Compile each source (a rule file, or rules added by hand) as its own namespace, so rules can use the helper
        # rules they were written with; one bad rule only skips itself
        groups: dict[str, list[tuple[str, str]]] = {}
        for rule in rows:
            groups.setdefault(rule["source"] or "database", []).append((rule["name"], rule["content"]))
        compiled, added, failed = await asyncio.to_thread(_compile, groups)
        for _source, rule_name, error in failed:
            # yara-x's message can quote the rule: it goes to the database (compile_error) and the debug log only
            logger.warning("Yara rule does not compile; skipping it", rule=rule_name)
            logger.debug("Yara rule compile error", rule=rule_name, error=error)

        content = {rule["name"]: rule["content"] for rule in rows}
        loaded = ProjectRules(project_id, version, compiled, {name: content[name] for _source, name in added})
        with self._cache_lock:
            current = self._cache.get(project_id)
            # Another thread may have compiled a newer version meanwhile: keep the newest
            if current is None or current.version <= version:
                self._cache[project_id] = loaded
                self._cache.move_to_end(project_id)
            while len(self._cache) > MAX_CACHED_PROJECTS:
                self._cache.popitem(last=False)
        logger.info(
            f"{len(added)} valid yara rules compiled for a project",
            skipped=len(failed),
            ruleset_version=version,
        )

        try:
            async with pool.acquire() as conn, conn.transaction():
                await conn.execute(
                    _RECORD_COMPILE_STATUS,
                    project_id,
                    [rule_name for _source, rule_name, _error in failed],
                    [error for _source, _rule_name, error in failed],
                )
                await conn.execute(_RECORD_CHECKED_VERSION, project_id, version)
        except Exception as e:
            # The rules are in use all the same; the watcher's next check records the status
            logger.warning("Recording the yara rules' compile status failed", error=type(e).__name__)
        return loaded

    def _get_scanner(self, project_rules: ProjectRules) -> yara_x.Scanner | None:
        """This thread's scanner for PROJECT_RULES.

        Scanners are per thread (a yara_x.Scanner is not thread safe) and per project, and are made again when the
        project's rules were compiled again (on any thread) since."""
        if project_rules.rules is None:
            return None
        scanners: dict[UUID, tuple[yara_x.Rules, yara_x.Scanner]] = getattr(self._thread_local, "scanners", None) or {}
        self._thread_local.scanners = scanners
        cached = scanners.get(project_rules.project_id)
        if cached is not None and cached[0] is project_rules.rules:
            return cached[1]
        scanner = yara_x.Scanner(project_rules.rules)
        scanner.set_timeout(60)
        scanner.max_matches_per_pattern(YARA_MAX_MATCHES_PER_PATTERN)
        scanners[project_rules.project_id] = (project_rules.rules, scanner)
        # Only the projects still cached keep a scanner
        with self._cache_lock:
            for stale in set(scanners) - set(self._cache) - {project_rules.project_id}:
                del scanners[stale]
        return scanner

    def match(self, project_rules: ProjectRules, target) -> list[yara_x.Rule]:
        """Match PROJECT_RULES against TARGET: a file path, or the data itself."""
        scanner = self._get_scanner(project_rules)
        if not scanner:
            logger.debug("No Yara rules compiled")
            return []
        try:
            if isinstance(target, str) and os.path.isfile(target):
                return list(scanner.scan_file(target).matching_rules)
            if isinstance(target, str):
                target = target.encode()
            return list(scanner.scan(target).matching_rules)
        except Exception as e:
            logger.exception(f"Error during Yara scanning: {type(e).__name__}")
            return []
