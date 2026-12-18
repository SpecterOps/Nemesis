"""Agent definitions (agents/definitions.py): the model, every refusal on save, the untrusted-read rule, the
defaults filled in from the settings, and the seed files. Storage is tested against Postgres in
test_definitions_postgres.py."""

import pytest
from agents import hooks
from agents.definitions import (
    FILE_TRIGGER_NEEDS_A_FILTER,
    AgentDefinition,
    DefinitionError,
    FindingTrigger,
    WritePolicy,
    duration_seconds,
    effective_budget,
    effective_limits,
    effective_write_policy,
    load_seed_files,
    parse_definition,
    placeholders,
    receives_untrusted_content,
)
from agents.settings import RuntimeSettings
from common import agent_policy
from pydantic import ValidationError


def base(**fields) -> dict:
    return {"name": "my-agent", "display_name": "My agent", "input_kind": "text", **fields}


def nemesis(*tools: str) -> list[dict]:
    return [{"server": "nemesis", "tools": list(tools)}]


def refused(data: dict) -> list[str]:
    with pytest.raises(DefinitionError) as e:
        parse_definition(data)
    return e.value.problems


@pytest.fixture
def settings(monkeypatch) -> RuntimeSettings:
    for name in ("AGENT_MAX_BUDGET", "AGENT_BUDGET_DURATION", "AGENT_MAX_ATTEMPTS"):
        monkeypatch.delenv(name, raising=False)
    return RuntimeSettings()


# --- a definition that passes ---


def test_a_minimal_definition_takes_the_defaults():
    defn = parse_definition(base())
    assert defn.model == "default" and defn.input_builder == "none" and defn.output_handler == "none"
    assert defn.run_permission == "assistants:RunAnalysis" and defn.enabled and not defn.builtin
    assert defn.toolsets == [] and defn.single_shot
    assert defn.chunking.mode == "none" and defn.triggers == []


def test_a_full_definition_round_trips_through_json():
    data = base(
        service_account="triage-agent",
        input_kind="finding_id",
        input_builder="finding_summary",
        prompt_template="Finding {finding_name} ({category}, {severity}) in {file_path}:\n{summary}",
        toolsets=nemesis("get_finding", "triage_finding", "tag_file"),
        write_policy={"triage_finding": "auto", "tag_file": "auto", "create_finding": "approve"},
        allow_auto_after_untrusted_read=True,
        output_schema={"type": "object", "properties": {"decision": {"type": "string"}}, "required": ["decision"]},
        output_handler="findings",
        chunking={"mode": "map_reduce", "chunk_chars": 20000},
        triggers=[
            {"type": "finding", "categories": ["credential"], "min_severity": 5},
            {"type": "manual"},
        ],
        limits={"max_requests": 5, "timeout_seconds": 90},
        budget={"max_budget": 2.5, "budget_duration": "7d"},
    )
    defn = parse_definition(data)
    assert isinstance(defn.triggers[0], FindingTrigger) and defn.triggers[0].untriaged_only is True
    assert AgentDefinition.model_validate(defn.model_dump(mode="json")) == defn


def test_the_transform_handler_takes_an_optional_type_and_title():
    defn = parse_definition(
        base(
            input_kind="object_id",
            output_handler="transform",
            write_policy=TRANSFORM_POLICY,
            transform_type="text_summary",
            transform_title="Text Summary",
        )
    )
    assert (defn.transform_type, defn.transform_title) == ("text_summary", "Text Summary")
    plain = parse_definition(base(input_kind="object_id", output_handler="transform", write_policy=TRANSFORM_POLICY))
    assert (plain.transform_type, plain.transform_title) == (None, None)  # the runner derives them from the name


# The transform handler writes with add_transform, which needs a policy
TRANSFORM_POLICY = {"add_transform": "auto"}


@pytest.mark.parametrize(
    "handler, tools",
    [
        ("transform", ["add_transform"]),
        ("translation", ["add_transform"]),
        ("triage", ["triage_finding"]),
        ("findings", ["create_finding"]),
        ("credential_analysis", ["add_transform", "create_finding"]),
    ],
)
def test_a_handler_without_a_policy_for_its_tools_is_refused(handler, tools):
    data = base(input_kind="object_id", output_handler=handler)
    if handler == "triage":
        data = base(input_kind="finding_id", output_handler=handler)
    problems = refused(data)
    assert [p for p in problems if "output_handler writes with" in p] == [
        f"the {handler} output_handler writes with {tool!r}, which has no write_policy (auto, approve or deny)"
        for tool in tools
    ]
    data["write_policy"] = dict.fromkeys(tools, "approve")
    try:
        problems = []
        parse_definition(data)
    except DefinitionError as e:  # (a built-in-only handler is refused for that)
        problems = e.problems
    assert not [p for p in problems if "output_handler writes with" in p]


SEEDS = {seed.name: seed for seed in load_seed_files()}


def test_the_handlers_tools_are_allowed_and_carry_their_policy_but_are_no_toolset():
    defn = SEEDS["credential-analyzer"]
    defn = defn.model_copy(update={"write_policy": {"add_transform": "auto", "create_finding": "approve"}})
    assert defn.toolsets == [] and defn.single_shot  # the model is offered nothing
    assert defn.handler_tools() == {("nemesis", "add_transform"), ("nemesis", "create_finding")}
    assert effective_write_policy(defn) == {"add_transform": "auto", "create_finding": "approve"}


def test_every_registered_output_handler_has_its_tools_in_the_shared_map():
    from agents import hooks  # noqa: PLC0415
    from agents.builtin import hooks as _builtin  # noqa: F401, PLC0415

    assert set(hooks.OUTPUT_HANDLERS) <= set(agent_policy.HANDLER_TOOLS)


@pytest.mark.parametrize("bad", ["Text Summary", "text-summary", "", "_x", "x" * 65])
def test_refuses_a_transform_type_that_is_not_a_slug(bad):
    assert refused(
        base(input_kind="object_id", output_handler="transform", write_policy=TRANSFORM_POLICY, transform_type=bad)
    )


def test_refuses_a_blank_transform_title():
    assert refused(
        base(input_kind="object_id", output_handler="transform", write_policy=TRANSFORM_POLICY, transform_title="  ")
    )


def test_refuses_the_transform_handler_on_an_input_that_is_not_a_file():
    problems = refused(base(input_kind="text", output_handler="transform"))
    assert any("input_kind must be 'object_id'" in p for p in problems)


def test_refuses_transform_settings_without_the_transform_handler():
    problems = refused(base(input_kind="object_id", transform_type="text_summary"))
    assert any("for the transform output_handler" in p for p in problems)


# --- refusals (§14 Testing, "Definition validation") ---


def test_refuses_an_unknown_input_builder():
    assert any("input_builder 'mystery'" in p for p in refused(base(input_builder="mystery")))


def test_refuses_an_unknown_output_handler():
    assert any("output_handler 'mystery'" in p for p in refused(base(output_handler="mystery")))


def test_a_builtin_may_name_a_registered_builtin_hook_and_a_ui_defined_one_may_not(monkeypatch):
    monkeypatch.setitem(hooks.INPUT_BUILDERS, "triage_consensus", hooks.INPUT_BUILDERS["none"])
    assert parse_definition(base(input_builder="triage_consensus", builtin=True)).input_builder == "triage_consensus"
    problems = refused(base(input_builder="triage_consensus"))
    assert any("for built-in agents only" in p for p in problems)


def test_refuses_an_unknown_mcp_server():
    assert any("MCP server 'elsewhere'" in p for p in refused(base(toolsets=[{"server": "elsewhere", "tools": ["x"]}])))


@pytest.mark.parametrize("tool", ["no_such_tool", "*", "read_*", "start_agent"])
def test_refuses_an_unknown_tool_or_a_wildcard(tool):
    assert any(f"no tool {tool!r}" in p for p in refused(base(toolsets=nemesis(tool))))


def test_refuses_an_empty_tool_list_and_a_tool_or_server_listed_twice():
    assert refused(base(toolsets=nemesis()))
    assert any("listed twice" in p for p in refused(base(toolsets=nemesis("browse", "browse"))))
    assert any(
        "listed twice" in p
        for p in refused(
            base(toolsets=[{"server": "nemesis", "tools": ["browse"]}, {"server": "nemesis", "tools": ["get_file"]}])
        )
    )


def test_refuses_a_write_tool_without_a_policy():
    problems = refused(base(toolsets=nemesis("search_files", "tag_file")))
    assert problems == ["write tool 'tag_file' has no write_policy (auto, approve or deny)"]


def test_run_agent_is_a_write_tool_that_reads_untrusted_content():
    """An agent may start other agents (web-api's run_agent) with a write policy for it; since it returns another
    agent's output, its `auto` becomes `approve` without the override."""
    assert refused(base(toolsets=nemesis("run_agent"))) == [
        "write tool 'run_agent' has no write_policy (auto, approve or deny)"
    ]
    defn = parse_definition(base(toolsets=nemesis("run_agent"), write_policy={"run_agent": "auto"}))
    assert effective_write_policy(defn) == {"run_agent": "approve"}
    trusting = parse_definition(
        base(toolsets=nemesis("run_agent"), write_policy={"run_agent": "auto"}, allow_auto_after_untrusted_read=True)
    )
    assert effective_write_policy(trusting) == {"run_agent": "auto"}


def test_refuses_a_policy_for_a_tool_that_is_not_an_allowlisted_write_tool():
    assert any(
        "'read_file'" in p for p in refused(base(toolsets=nemesis("read_file"), write_policy={"read_file": "auto"}))
    )
    assert any("'tag_file'" in p for p in refused(base(write_policy={"tag_file": "auto"})))


def test_refuses_a_policy_that_is_not_auto_approve_or_deny():
    assert refused(base(toolsets=nemesis("tag_file"), write_policy={"tag_file": "sometimes"}))


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "not-a-type"},
        {"type": "object", "properties": {"a": {"type": 5}}},
        {"type": "object", "required": "decision"},
        {"type": "string"},  # valid JSON Schema, but a structured output is an object
    ],
)
def test_refuses_a_bad_output_schema(schema):
    assert any("output_schema" in p for p in refused(base(output_schema=schema)))


@pytest.mark.parametrize(
    ("trigger", "input_kind"),
    [({"type": "finding"}, "finding_id"), ({"type": "file", "extensions": [".txt"]}, "object_id")],
)
def test_refuses_a_finding_or_file_trigger_without_a_service_account(trigger, input_kind):
    assert any("needs a service_account" in p for p in refused(base(triggers=[trigger], input_kind=input_kind)))
    assert parse_definition(base(triggers=[trigger], service_account="triage-agent", input_kind=input_kind))


def test_a_manual_trigger_needs_no_service_account():
    assert parse_definition(base(triggers=[{"type": "manual"}]))


def test_the_action_decided_trigger_is_refused_as_not_built_yet():
    """The model keeps the type (so a stored row that names it reads back with its problem), but nothing saves it."""
    assert refused(base(triggers=[{"type": "action_decided"}])) == [
        "the action_decided trigger is not built yet (see docs/agents.md#not-built-yet)"
    ]


FILE_AGENT = {"input_kind": "object_id", "service_account": "file-agent", "prompt_template": "{content}"}


@pytest.mark.parametrize(
    "trigger",
    [
        {"extensions": ["docx"]},
        {"mime_types": ["application/pdf"]},
        {"tags": ["keep"], "has_findings": True},
        {"extensions": [".DOCX"], "mime_types": ["text/plain"], "tags": ["a"], "has_findings": False},
    ],
)
def test_a_file_trigger_with_a_filter_is_saved(trigger):
    defn = parse_definition(base(**FILE_AGENT, triggers=[{"type": "file", **trigger}]))
    assert defn.triggers[0].type == "file"


@pytest.mark.parametrize(
    "trigger",
    [{}, {"has_findings": True}, {"extensions": [], "mime_types": [], "tags": []}],
)
def test_a_file_trigger_needs_a_mime_type_extension_or_tag_filter(trigger):
    problems = refused(base(**FILE_AGENT, triggers=[{"type": "file", **trigger}]))
    assert problems == [FILE_TRIGGER_NEEDS_A_FILTER]


def test_a_file_trigger_needs_object_id_input():
    problems = refused(base(**{**FILE_AGENT, "input_kind": "text", "prompt_template": "{text}"},
                            triggers=[{"type": "file", "extensions": ["docx"]}]))  # fmt: skip
    assert problems == ["a file trigger starts runs on files: input_kind must be 'object_id'"]


@pytest.mark.parametrize("values", [[""], ["x" * 256], ["a"] * 101, "docx"])
def test_a_file_triggers_lists_are_bounded(values):
    assert refused(base(**FILE_AGENT, triggers=[{"type": "file", "extensions": values}]))


def test_a_test_runs_snapshot_makes_auto_approve_and_keeps_approve_and_deny():
    from agents.definitions import for_test_run  # noqa: PLC0415

    defn = parse_definition(
        base(
            input_kind="object_id",
            input_builder="file_text",
            output_handler="transform",
            prompt_template="{content}",
            toolsets=nemesis("search_files", "tag_file", "create_finding"),
            write_policy={"tag_file": "auto", "create_finding": "deny", "add_transform": "approve"},
            allow_auto_after_untrusted_read=True,
        )
    )
    snapshot = for_test_run(defn)
    held = {"tag_file": "approve", "create_finding": "deny", "add_transform": "approve"}  # only auto changes
    assert {t: p.value for t, p in snapshot.write_policy.items()} == held
    assert snapshot.allow_auto_after_untrusted_read is False and snapshot.toolsets == defn.toolsets
    assert {t: p.value for t, p in effective_write_policy(snapshot).items()} == held


def test_refuses_an_unknown_trigger_type_or_field():
    assert refused(base(triggers=[{"type": "cron"}]))
    assert refused(base(triggers=[{"type": "finding", "categorys": []}], service_account="triage-agent"))


def test_refuses_placeholders_its_input_kind_does_not_fill():
    problems = refused(base(input_kind="text", prompt_template="Summarize {text} from {file_path}"))
    assert any("{file_path}" in p and "'text'" in p for p in problems)
    assert parse_definition(base(input_kind="object_id", prompt_template="Summarize {content} from {file_path}"))


def test_placeholders_are_plain_names():
    assert placeholders('Use {content}; JSON like {"a": 1} or {{literal}} and { spaced } are not') == {
        "content",
        "literal",
    }


def test_refuses_a_bad_name_permission_and_limits():
    assert refused(base(name="Not A Slug"))
    assert any("run_permission" in p for p in refused(base(run_permission="agents:Everything")))
    assert any("run_permission" in p for p in refused(base(run_permission="agents:Run")))  # the old name
    assert refused(base(limits={"max_requests": 0}))
    assert refused(base(limits={"max_requests": 3, "unknown": 1}))
    assert refused(base(budget={"budget_duration": "1 month"}))
    assert refused(base(display_name="   "))
    assert refused(base(chunking={"mode": "split"}))


def test_every_problem_is_listed_at_once():
    problems = refused(
        base(input_builder="mystery", toolsets=nemesis("tag_file"), triggers=[{"type": "file"}], prompt_template="{x}")
    )
    # the builder, tag_file's policy, and the file trigger's account, filter and input kind, and the placeholder
    assert len(problems) == 6, problems


# --- the untrusted-read rule (§9), as a table ---

W = ("triage_finding", "tag_file", "add_transform", "create_finding")


@pytest.mark.parametrize(
    ("tools", "builder", "override", "expected"),
    [
        # No file-derived content: auto stays auto
        (("search_files",), "none", False, dict.fromkeys(W, "auto")),
        # A content-returning tool: only tag_file and add_transform keep auto
        (
            ("read_file",),
            "none",
            False,
            {"triage_finding": "approve", "tag_file": "auto", "add_transform": "auto", "create_finding": "approve"},
        ),
        (("get_finding",), "none", False, {**dict.fromkeys(W, "approve"), "tag_file": "auto", "add_transform": "auto"}),
        # An input builder other than none counts as file-derived content
        (
            ("search_files",),
            "file_text",
            False,
            {**dict.fromkeys(W, "approve"), "tag_file": "auto", "add_transform": "auto"},
        ),
        (
            ("search_files",),
            "finding_summary",
            False,
            {**dict.fromkeys(W, "approve"), "tag_file": "auto", "add_transform": "auto"},
        ),
        # The override keeps auto
        (("read_file",), "file_text", True, dict.fromkeys(W, "auto")),
    ],
)
def test_untrusted_read_rule(tools, builder, override, expected):
    defn = parse_definition(
        base(
            input_kind="object_id",
            input_builder=builder,
            toolsets=nemesis(*tools, *W),
            write_policy=dict.fromkeys(W, "auto"),
            allow_auto_after_untrusted_read=override,
        )
    )
    assert {tool: policy.value for tool, policy in effective_write_policy(defn).items()} == expected


def test_the_rule_never_loosens_approve_or_deny():
    defn = parse_definition(
        base(
            input_builder="file_text",
            input_kind="object_id",
            toolsets=nemesis("tag_file", "triage_finding", "run_enrichment"),
            write_policy={"tag_file": "approve", "triage_finding": "deny", "run_enrichment": "approve"},
            allow_auto_after_untrusted_read=True,
        )
    )
    assert effective_write_policy(defn) == {
        "tag_file": WritePolicy.APPROVE,
        "triage_finding": WritePolicy.DENY,
        "run_enrichment": WritePolicy.APPROVE,
    }


def test_receives_untrusted_content():
    assert not receives_untrusted_content(parse_definition(base(toolsets=nemesis("search_files", "browse"))))
    assert receives_untrusted_content(parse_definition(base(toolsets=nemesis("search_content"))))
    assert receives_untrusted_content(parse_definition(base(input_kind="object_id", input_builder="file_text")))


# --- parity with web-api: the policy web-api's MCP server builds from the stored row (common.agent_policy) ---


def as_web_api_reads(defn: AgentDefinition) -> agent_policy.AgentPolicy:
    """The policy web-api's caller check builds for a run of DEFN: common.agent_policy over the columns as stored
    (the JSON the definition is saved as)."""
    row = defn.model_dump(mode="json")
    return agent_policy.agent_policy(
        toolsets=row["toolsets"],
        write_policy=row["write_policy"],
        input_builder=row["input_builder"],
        allow_auto_after_untrusted_read=row["allow_auto_after_untrusted_read"],
        output_handler=row["output_handler"],
    )


def parity_cases() -> list[AgentDefinition]:
    """The built-in seeds (their only tools their handler's), and each again with tools and write policies on the
    nemesis server, with and without the override."""
    seeds = load_seed_files()
    cases = list(seeds)
    for seed in seeds:
        if seed.name == "chatbot":
            continue  # read-only: no write tools may be added to it (test_chat.py)
        for tools, override in (
            (("search_files", "read_file"), False),
            (("search_files",), False),
            (("get_finding",), True),
        ):
            cases.append(
                parse_definition(
                    {
                        **seed.model_dump(),
                        "toolsets": nemesis(*tools, *W, "run_enrichment"),
                        "write_policy": {**seed.write_policy, **dict.fromkeys(W, "auto"), "run_enrichment": "deny"},
                        "allow_auto_after_untrusted_read": override,
                    }
                )
            )
    return cases


@pytest.mark.parametrize(
    "defn", parity_cases(), ids=lambda d: f"{d.name}-{len(d.toolsets)}-{d.allow_auto_after_untrusted_read}"
)
def test_the_agents_service_and_web_api_compute_the_same_policy(defn):
    web_api = as_web_api_reads(defn)
    assert dict(web_api.write_policy) == effective_write_policy(defn)
    assert web_api.tools == {
        tool for server, tool in defn.allowed_tools() | defn.handler_tools() if server == "nemesis"
    }
    assert web_api.receives_untrusted_content == receives_untrusted_content(defn)


def test_the_builtin_seeds_policies():
    """The seeds offer the model no tools (single-shot); their runs' tokens may call only their handler's tools,
    each `auto`. The finding-validator and credential-analyzer read untrusted content and keep `auto` by the
    override; the summarizer and translator write with add_transform, which stays `auto` after untrusted reads."""
    expected = {
        "finding-validator": {"triage_finding": WritePolicy.AUTO},
        "credential-analyzer": {"add_transform": WritePolicy.AUTO, "create_finding": WritePolicy.AUTO},
        "text-summarizer": {"add_transform": WritePolicy.AUTO},
        "translator": {"add_transform": WritePolicy.AUTO},
        "report-synthesizer": {},
        "chatbot": {},
    }
    seeds = {seed.name: seed for seed in load_seed_files()}
    assert set(seeds) == set(expected)
    for name, seed in seeds.items():
        policy = as_web_api_reads(seed)
        if name == "chatbot":  # a tool loop over the read tools, no writes (test_chat.py)
            assert not seed.single_shot and not policy.write_policy
            assert policy.write_policy_for("tag_file") is WritePolicy.DENY
            continue
        assert seed.toolsets == [] and seed.single_shot
        assert policy.tools == set(expected[name])
        assert {tool: policy.write_policy_for(tool) for tool in policy.tools} == expected[name], name
        assert policy.write_policy_for("tag_file") is WritePolicy.DENY


# --- defaults (§15 Q3) ---


def test_a_single_shot_agent_takes_the_single_shot_defaults(settings):
    limits = effective_limits(parse_definition(base()), settings)
    assert (limits.max_requests, limits.timeout_seconds, limits.max_tool_calls) == (3, 60, None)
    assert (limits.max_attempts, limits.max_total_tokens) == (2, 300_000)
    assert (limits.max_concurrent_runs, limits.max_runs_per_hour) == (2, 500)


def test_a_tool_loop_takes_the_tool_loop_defaults(settings):
    limits = effective_limits(parse_definition(base(toolsets=nemesis("search_files"))), settings)
    assert (limits.max_requests, limits.max_tool_calls, limits.timeout_seconds) == (30, 50, 600)


def test_the_definition_wins_over_the_defaults(settings):
    defn = parse_definition(base(limits={"max_requests": 7, "max_attempts": 1, "max_concurrent_runs": 9}))
    limits = effective_limits(defn, settings)
    assert (limits.max_requests, limits.max_attempts, limits.max_concurrent_runs, limits.timeout_seconds) == (
        7,
        1,
        9,
        60,
    )


def test_budget_defaults_and_overrides(settings):
    assert effective_budget(parse_definition(base()), settings).model_dump() == {
        "max_budget": 10,
        "budget_duration": "30d",
    }
    defn = parse_definition(base(budget={"max_budget": 0}))
    assert effective_budget(defn, settings).max_budget == 0  # a zero budget is a budget, not "unset"


def test_duration_seconds():
    assert duration_seconds("30d") == 30 * 86400 and duration_seconds("12h") == 43200
    assert duration_seconds("5m") == 300 and duration_seconds("90s") == 90
    with pytest.raises(ValueError, match="Not a budget period"):
        duration_seconds("1mo")


@pytest.mark.parametrize("permission", ["settings:Manage", "users:Manage", "system:Read", "project:View"])
def test_the_run_permission_must_be_a_tool_permission(permission):
    """Whoever a run acts as holds it in the run's project: a system or project permission names no tool."""
    problems = refused(base(run_permission=permission))
    assert any("run_permission" in p and "tool permission" in p for p in problems)


@pytest.mark.parametrize("permission", ["assistants:RunAnalysis", "assistants:RunTriage", "reports:Generate"])
def test_a_tool_permission_is_a_run_permission(permission):
    assert parse_definition(base(run_permission=permission)).run_permission == permission


# --- seed files ---


def test_the_builtin_agents_run_permissions():
    """Triage needs assistants:RunTriage (what the Agent project role holds), a report reports:Generate, and the file
    agents assistants:RunAnalysis."""
    assert {d.name: d.run_permission for d in load_seed_files()} == {
        "chatbot": "assistants:Chat",
        "credential-analyzer": "assistants:RunAnalysis",
        "finding-validator": "assistants:RunTriage",
        "report-synthesizer": "reports:Generate",
        "text-summarizer": "assistants:RunAnalysis",
        "translator": "assistants:RunAnalysis",
    }


def test_the_builtin_directory_loads(tmp_path):
    assert sorted(d.name for d in load_seed_files()) == [
        "chatbot",
        "credential-analyzer",
        "finding-validator",
        "report-synthesizer",
        "text-summarizer",
        "translator",
    ]


def test_seed_files_load_as_builtins(tmp_path):
    (tmp_path / "triage.yaml").write_text(
        "display_name: Triage\ninput_kind: finding_id\nservice_account: triage-agent\n"
        "triggers:\n  - type: finding\n    categories: [credential]\n"
    )
    (tmp_path / "notes.txt").write_text("not a seed")
    [seed] = load_seed_files(tmp_path)
    assert seed.name == "triage" and seed.builtin and seed.triggers[0].type == "finding"


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("- just a list\n", "expected a mapping"),
        ("name: other\ndisplay_name: X\ninput_kind: text\n", "doesn't match the file name"),
        ("display_name: X\ninput_kind: text\ninput_builder: mystery\n", "mystery"),
    ],
)
def test_a_bad_seed_file_is_named(tmp_path, text, match):
    (tmp_path / "bad.yaml").write_text(text)
    with pytest.raises(ValueError, match=match) as e:
        load_seed_files(tmp_path)
    assert "bad.yaml" in str(e.value)


def test_model_validation_raises_a_validation_error_too():
    with pytest.raises(ValidationError):
        AgentDefinition.model_validate(base(input_builder="mystery"))
