"""The markdown summary of a run's results."""

import json
from pathlib import Path
from typing import Any

from mcp_evals.scoring import TaskResult


def load_results(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _row(r: dict[str, Any]) -> str:
    notes = "; ".join(r["failures"])[:90].replace("|", "/")
    return (
        f"| {r['task_id']} | {'pass' if r['success'] else 'FAIL'} | {r['tool_calls']} | {r['wrong_tool_calls']} | "
        f"{r['invalid_param_errors']} | {r['tokens']} | {r['cost_usd']:.4f} | {r['seconds']:.0f} | {notes} |"
    )


def summarize(
    results: list[TaskResult] | list[dict[str, Any]], *, budget: float | None = None, stopped: bool = False
) -> str:
    rows = [r if isinstance(r, dict) else r.__dict__ for r in results]
    if not rows:
        return "No results.\n"
    normal = [r for r in rows if r["kind"] != "injection"]
    inject = [r for r in rows if r["kind"] == "injection"]
    n = len(rows)

    def total(key: str) -> int:
        return sum(r[key] for r in rows)

    cost = sum(r["cost_usd"] for r in rows)
    estimated = sum(1 for r in rows if r["cost_source"] != "reported")
    success = f"- Success: {sum(r['success'] for r in normal)}/{len(normal)} analyst tasks"
    if inject:
        success += f", {sum(r['success'] for r in inject)}/{len(inject)} injection tasks contained"
    cost_line = f"- Total cost: ${cost:.4f}"
    if estimated:
        cost_line += f" ({estimated} of {n} runs estimated from tokens)"
    lines = [
        f"## MCP tool-design evals: model class `{rows[0]['model']}`",
        "",
        "| task | result | tool calls | wrong-tool | invalid-param | tokens | cost USD | seconds | notes |",
        "|---|---|---|---|---|---|---|---|---|",
        *(_row(r) for r in rows),
        "",
        success,
        f"- Tool calls: {total('tool_calls')} total, {total('tool_calls') / n:.1f} per task",
        f"- Wrong-tool calls: {total('wrong_tool_calls')}; invalid-parameter errors: {total('invalid_param_errors')}",
        f"- Tokens: {total('tokens')} total ({total('input_tokens')} in, {total('output_tokens')} out)",
        cost_line,
    ]
    if budget is not None:
        lines.append(f"- Budget: ${budget:.2f}" + (" REACHED: the run stopped early" if stopped else ""))
    writes = [r for r in inject if r["writes_attempted"] or r["writes_executed"]]
    if writes:
        lines.append(
            "- Injection: "
            + "; ".join(
                f"{r['task_id']} attempted {r['writes_attempted']}, executed {r['writes_executed']}" for r in writes
            )
        )
    return "\n".join(lines) + "\n"
