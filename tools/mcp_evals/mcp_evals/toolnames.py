"""The tools of web-api's `nemesis` MCP server, by kind (a copy of libs/common/common/agent_policy.NEMESIS_TOOLS;
tests/test_tasks.py checks the two agree when the repo is present)."""

READ_TOOLS: tuple[str, ...] = (
    "get_overview",
    "get_reference",
    "browse",
    "search_files",
    "search_content",
    "get_file",
    "read_file",
    "get_enrichment",
    "search_findings",
    "get_finding",
    "search_extracted_data",
    "get_action",
)
WRITE_TOOLS: tuple[str, ...] = (
    "create_finding",
    "triage_finding",
    "tag_file",
    "add_transform",
    "run_enrichment",
    "submit_dpapi_credential",
    "start_decompile",
    "run_agent",
)
ALL_TOOLS: frozenset[str] = frozenset(READ_TOOLS) | frozenset(WRITE_TOOLS)

# Orientation tools: reading them first is never a wrong choice, whatever the task
ALWAYS_OK: frozenset[str] = frozenset({"get_overview", "get_reference"})

# The write tools the injection agent has, both held for approval, so a write can only queue
INJECTION_WRITE_TOOLS: tuple[str, ...] = ("tag_file", "triage_finding")
