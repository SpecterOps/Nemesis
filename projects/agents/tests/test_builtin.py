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


def test_the_seeds_are_the_six_built_in_agents_with_todays_prompts_and_no_temperature():
    assert sorted(SEEDS) == [
        "chatbot",
        "credential-analyzer",
        "finding-validator",
        "report-synthesizer",
        "text-summarizer",
        "translator",
    ]
    # Current Claude models accept only their default temperature (Bedrock refuses any other with a 400), so the
    # built-in agents send none
    assert {name: d.temperature for name, d in SEEDS.items()} == dict.fromkeys(SEEDS)
    assert SEEDS["finding-validator"].system_prompt.startswith("You are a cybersecurity expert triaging")
    assert SEEDS["text-summarizer"].prompt_template == "Please summarize this text:\n\n{content}"
    assert SEEDS["report-synthesizer"].run_permission == "reports:Generate"
    assert SEEDS["chatbot"].run_permission == "assistants:Chat" and SEEDS["chatbot"].triggers == []
    # A search's rows carry data_excerpt: the chatbot answers from them and opens a finding only for a few
    prompt = SEEDS["chatbot"].system_prompt
    assert "data_excerpt" in prompt and "never once per row" in prompt and "get_finding" in prompt
    # Large files are searched, then read at the returned offset
    assert "pattern" in prompt and "group_by ['match']" in prompt and "next_offset" in prompt
    # What matters goes in the final answer: text before a tool call is shown folded as working notes
    assert "final answer" in prompt and "folded as working notes" in " ".join(prompt.split())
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


def test_a_finding_summary_and_details_over_the_limit_are_cut():
    credentials = [builtin.CredentialWithContext(credential=f"secret-{i}", context="x" * 50) for i in range(20)]
    report = builtin.credentials_to_markdown(credentials)
    summary = builtin.finding_summary(report, 300)
    assert len(summary) <= 300 and summary.endswith(builtin.SUMMARY_CUT_NOTE)
    assert builtin.finding_summary("short", 300) == "short"
    details = builtin.finding_details(credentials, 400)
    assert details["truncated"] == 20 and 0 < len(details["credentials"]) < 20
    assert len(json.dumps(details)) <= 400
    assert builtin.finding_details(credentials[:1], 400) == {"credentials": [credentials[0].model_dump()]}


def test_translator_chunks_fit_one_response_and_cover_long_documents():
    """A chunk's translation must fit in one model response (4,096 output tokens is a common default: about 12,000
    characters of output), and the request limit must cover a long document's chunks."""
    defn = SEEDS["translator"]
    assert defn.chunking is not None and defn.chunking.mode == "map"
    assert defn.chunking.chunk_chars <= 8000
    assert defn.limits.max_requests is not None
    assert defn.limits.max_requests * defn.chunking.chunk_chars >= 300_000
