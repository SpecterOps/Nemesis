"""The built-in agents' seeds and registrations (no database; the ports themselves are in
test_builtin_postgres.py)."""

import json
from uuid import uuid4

from agents import definitions
from agents.builtin import hooks as builtin
from agents.definitions import load_seed_files

SEEDS = {d.name: d for d in load_seed_files()}
SYNTHESIS = {
    "risk_level": "medium",
    "executive_summary": "e",
    "critical_findings": ["c"],
    "credential_exposure": "x",
    "sensitive_data_exposure": "s",
    "attack_surface": "a",
    "full_report_markdown": "# R",
}


def test_the_seeds_are_the_five_built_in_agents_with_todays_prompts_and_temperatures():
    assert sorted(SEEDS) == [
        "credential-analyzer",
        "finding-validator",
        "report-synthesizer",
        "text-summarizer",
        "translator",
    ]
    temperatures = {name: d.temperature for name, d in SEEDS.items()}
    assert temperatures == {
        "credential-analyzer": 0.2,
        "finding-validator": 0.2,
        "report-synthesizer": 0.3,
        "text-summarizer": 0.3,
        "translator": 0.3,
    }
    assert SEEDS["finding-validator"].system_prompt.startswith("You are a cybersecurity expert triaging")
    assert SEEDS["text-summarizer"].prompt_template == "Please summarize this text:\n\n{content}"
    assert SEEDS["report-synthesizer"].run_permission == "reports:Read"
    for defn in SEEDS.values():
        assert definitions.definition_problems(defn.model_copy(update={"builtin": True})) == []


def test_the_validator_triggers_on_todays_categories():
    """Today's subscription: every untriaged finding but the categories alerting leaves out of LLM triage."""
    from agents.definitions import FindingTrigger

    [trigger] = [t for t in SEEDS["finding-validator"].triggers if isinstance(t, FindingTrigger)]
    excluded = {"extracted_hash", "yara_match", "extracted_data"}  # alerting's LLM_EXCLUDED_CATEGORIES
    assert set(trigger.categories) == {"credential", "vulnerability", "pii", "misc", "informational"}
    assert not excluded & set(trigger.categories)
    assert trigger.untriaged_only and trigger.min_severity is None


def test_the_output_types_are_registered():
    from agents import hooks

    for name, cls in builtin.OUTPUT_TYPES.items():
        assert hooks.OUTPUT_TYPES[name] is cls
    assert hooks.FAILURE_HANDLERS["triage"] is builtin.triage_failed


def test_report_answer_shape_matches_web_apis_reader():
    """web-api's synthesize routes read success, error, full_report_markdown, risk_level, critical_findings and
    token_usage."""
    from agents.main import report_answer

    run = {"id": uuid4(), "status": "succeeded", "output": SYNTHESIS, "usage": {"total_tokens": 9}}
    answer = report_answer(run)
    assert {"success", "full_report_markdown", "risk_level", "critical_findings", "token_usage"} <= set(answer)
    assert json.loads(json.dumps(answer))["token_usage"] == 9
