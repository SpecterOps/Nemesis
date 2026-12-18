"""Command line: `seed`, `run`, `cleanup`, `validate`, `summarize`. Run with `uv run --project tools/mcp_evals mcp-evals ...`."""

import argparse
import json
import os
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from mcp_evals import report, runner, seed
from mcp_evals.client import DEFAULT_BASE_URL, ApiError, NemesisClient
from mcp_evals.scoring import BudgetGuard, Prices
from mcp_evals.tasks import DEFAULT_TASKS_PATH, TaskFileError, load_tasks, validate_tasks

DEFAULT_OUT_DIR = Path(__file__).resolve().parent.parent / "out"


def _client(args: argparse.Namespace, user: str, password_env: str, password: str | None) -> NemesisClient:
    """A client signed in as USER; the password is PASSWORD, else the environment variable, else the username (the
    development accounts' password). It is never printed."""
    client = NemesisClient(args.base_url)
    return client.login(user, password or os.environ.get(password_env) or user)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--base-url", default=os.environ.get("NEMESIS_EVAL_URL", DEFAULT_BASE_URL))
    p.add_argument("--user", default="lead", help="the working account (a Lead of the project); default: lead")
    p.add_argument("--password", help="its password; better: NEMESIS_EVAL_PASSWORD (default: the username)")
    p.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mcp-evals", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("seed", help="create the project, upload the synthetic files, write the manifest")
    _common(p)
    p.add_argument("--creator-user", default="pm", help="an account with projects:Create (pm or admin)")
    p.add_argument("--creator-password", help="or NEMESIS_EVAL_CREATOR_PASSWORD (default: the username)")
    p.add_argument("--force", action="store_true", help="seed again (new files, new source) even if a manifest exists")
    p.add_argument("--seed", help="make the dataset from this seed (default: random)")
    p.add_argument("--timeout", type=float, default=600.0, help="seconds to wait for enrichment")

    p = sub.add_parser("run", help="run the tasks as Nemesis agents and score them")
    _common(p)
    p.add_argument("--admin-user", default="admin", help="an account with settings:Manage, to save the definitions")
    p.add_argument("--admin-password", help="or NEMESIS_EVAL_ADMIN_PASSWORD (default: the username)")
    p.add_argument("--skip-definitions", action="store_true", help="do not create or update the agent definitions")
    p.add_argument("--tasks", type=Path, default=DEFAULT_TASKS_PATH)
    p.add_argument("--only", help="comma-separated task ids")
    p.add_argument("--limit", type=int, help="run at most this many tasks")
    p.add_argument("--model", help="the definitions' model (default: the deployment's default)")
    p.add_argument("--label", default="default", help="the model class's name in the results (e.g. strong, small)")
    p.add_argument("--budget", type=float, default=2.00, help="USD; stop starting tasks once this is spent")
    p.add_argument(
        "--input-price", type=float, default=Prices.input_per_mtok, help="USD/Mtok when a run reports no cost"
    )
    p.add_argument("--output-price", type=float, default=Prices.output_per_mtok)
    p.add_argument("--max-tool-calls", type=int, default=25)
    p.add_argument("--max-requests", type=int, default=20)
    p.add_argument("--timeout", type=int, default=300, help="per-run timeout in seconds")
    p.add_argument("--results", type=Path, help="JSONL to append to (default: out/results-<label>-<time>.jsonl)")
    p.add_argument("--dry-run", action="store_true", help="print what would run; call nothing")

    p = sub.add_parser("cleanup", help="delete the agent definitions `run` created (not the project, files or runs)")
    p.add_argument("--base-url", default=os.environ.get("NEMESIS_EVAL_URL", DEFAULT_BASE_URL))
    p.add_argument("--admin-user", default="admin", help="an account with settings:Manage")
    p.add_argument("--admin-password", help="or NEMESIS_EVAL_ADMIN_PASSWORD (default: the username)")
    p.add_argument("--yes", action="store_true", help="delete without asking")
    p.add_argument("--dry-run", action="store_true", help="only print what would be deleted")

    p = sub.add_parser("validate", help="check the tasks file against the manifest (or the design), offline")
    p.add_argument("--tasks", type=Path, default=DEFAULT_TASKS_PATH)
    p.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)

    p = sub.add_parser("summarize", help="print the markdown summary of a results JSONL")
    p.add_argument("results", type=Path)
    p.add_argument("--budget", type=float)
    return parser


def _manifest_or_design(out_dir: Path) -> tuple[dict, bool]:
    try:
        return seed.load_manifest(out_dir), True
    except seed.SeedError:
        return seed.design_manifest(), False


def cmd_seed(args: argparse.Namespace) -> int:
    worker = _client(args, args.user, "NEMESIS_EVAL_PASSWORD", args.password)
    creator = worker
    if args.creator_user != args.user:
        creator = _client(args, args.creator_user, "NEMESIS_EVAL_CREATOR_PASSWORD", args.creator_password)
    seed.seed(worker, creator, args.out_dir, force=args.force, seed_value=args.seed, timeout=args.timeout)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    manifest, live = _manifest_or_design(args.out_dir)
    problems = validate_tasks(load_tasks(args.tasks), manifest)
    for problem in problems:
        print(f"problem: {problem}")
    print(
        f"{'OK' if not problems else 'FAILED'}: tasks checked against the {'seeded' if live else 'designed'} manifest"
    )
    return 1 if problems else 0


def cmd_run(args: argparse.Namespace) -> int:
    manifest, live = _manifest_or_design(args.out_dir)
    if not live and not args.dry_run:
        print("No manifest: run `seed` first", file=sys.stderr)
        return 2
    tasks = load_tasks(args.tasks)
    problems = validate_tasks(tasks, manifest)
    if problems:
        print("\n".join(f"problem: {p}" for p in problems), file=sys.stderr)
        return 2
    if args.only:
        wanted = {t.strip() for t in args.only.split(",") if t.strip()}
        unknown = wanted - {t.id for t in tasks}
        if unknown:
            print(f"Unknown task ids: {sorted(unknown)}", file=sys.stderr)
            return 2
        tasks = [t for t in tasks if t.id in wanted]
    if args.limit is not None:
        tasks = tasks[: args.limit]
    opts = runner.RunOptions(
        model=args.model,
        label=args.label,
        max_requests=args.max_requests,
        max_tool_calls=args.max_tool_calls,
        timeout_seconds=args.timeout,
        prices=Prices(args.input_price, args.output_price),
    )
    results_path = args.results or args.out_dir / f"results-{args.label}-{datetime.now(UTC):%Y%m%dT%H%M%S}.jsonl"
    if args.dry_run:
        if not live:
            print("(No manifest yet: the prompts below use the designed answer key, with a placeholder source)")
        print(f"Dry run: {len(tasks)} tasks, model {args.model or 'deployment default'}, budget ${args.budget:.2f}")
        print(f"Would sign in to {args.base_url} as {args.user}, project {manifest['project']['name']}")
        print(f"Would write {results_path}")
        for name, injection in ((runner.READONLY_AGENT, False), (runner.INJECTION_AGENT, True)):
            body = runner.definition(name, opts, injection=injection)
            print(f"Would save definition {name}: {len(body['toolsets'][0]['tools'])} tools, limits {body['limits']}")
        for task in tasks:
            print(f"- [{task.kind}] {task.id}: {runner.task_prompt(task, manifest)}")
        return 0
    worker = _client(args, args.user, "NEMESIS_EVAL_PASSWORD", args.password)
    if not args.skip_definitions:
        admin = _client(args, args.admin_user, "NEMESIS_EVAL_ADMIN_PASSWORD", args.admin_password)
        runner.ensure_definitions(admin, opts)
    budget = BudgetGuard(args.budget)
    results, stopped = runner.run_tasks(worker, tasks, manifest, opts, budget, results_path)
    print()
    print(report.summarize(results, budget=args.budget, stopped=stopped))
    print(f"Results: {results_path}")
    return 0


def cmd_cleanup(args: argparse.Namespace, confirm: Callable[[str], str] = input) -> int:
    admin = _client(args, args.admin_user, "NEMESIS_EVAL_ADMIN_PASSWORD", args.admin_password)
    names = ", ".join(runner.DEFINITIONS)
    if args.dry_run:
        outcomes = runner.cleanup_definitions(admin, dry_run=True)
    else:
        if not args.yes:
            print(f"Will delete the agent definitions {names} on {args.base_url} (runs, project and files stay).")
            if confirm("Continue? [y/N] ").strip().lower() not in ("y", "yes"):
                print("Aborted; nothing deleted")
                return 1
        outcomes = runner.cleanup_definitions(admin)
    for o in outcomes:
        print(f"{o.name}: {o.status}" + (f" ({o.detail})" if o.detail else ""))
    return 1 if any(o.status == "error" for o in outcomes) else 0


def cmd_summarize(args: argparse.Namespace) -> int:
    print(report.summarize(report.load_results(args.results), budget=args.budget))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handler = {
        "seed": cmd_seed,
        "run": cmd_run,
        "cleanup": cmd_cleanup,
        "validate": cmd_validate,
        "summarize": cmd_summarize,
    }[args.command]
    try:
        return handler(args)
    except (ApiError, seed.SeedError, TaskFileError, json.JSONDecodeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
