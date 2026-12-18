"""What the runner records of an agent run's tool calls (toolsets.py): masked arguments, the ids a call names, and
how a write ended. The calls themselves are tested in test_runner_tools.py."""

import pytest
from agents.toolsets import (
    ARGUMENT_LIST_ITEMS,
    ARGUMENT_TEXT_CHARS,
    MASKED,
    call_record,
    mask_arguments,
    write_outcome,
)


def test_arguments_keep_their_keys_and_short_values():
    args = {"object_id": "OID", "offset": 0, "length": None, "format": "text", "include": ["raw_data"], "x": True}
    assert mask_arguments("read_file", args) == args


def test_a_tools_secret_argument_is_masked():
    masked = mask_arguments("submit_dpapi_credential", {"type": "password", "value": "hunter2", "project_id": "P"})
    assert masked == {"type": "password", "value": MASKED, "project_id": "P"}


def test_value_is_only_a_secret_for_the_tool_that_says_so():
    assert mask_arguments("get_enrichment", {"value": "plain"}) == {"value": "plain"}


@pytest.mark.parametrize(
    "name",
    [
        "password",
        "Password",
        "db_passwd",
        "passphrase",
        "client_secret",
        "credential",
        "masterkey",
        "master_key",
        "private_key",
        "api_key",
        "apikey",
        "token",
        "refresh_token",
        "pvk",
    ],
)
def test_arguments_named_like_a_secret_are_masked_at_any_depth(name):
    masked = mask_arguments("create_finding", {"summary": "s", "details": {name: "v", "nested": [{name: "v"}]}})
    assert masked == {"summary": "s", "details": {name: MASKED, "nested": [{name: MASKED}]}}


@pytest.mark.parametrize(
    "value",
    [
        "nem_0123456789abcdef",
        "sk-abc",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
        "-----BEGIN RSA PRIVATE KEY-----\nMII...",
    ],
)
def test_values_that_look_like_a_credential_are_masked_whatever_their_name(value):
    assert mask_arguments("search_files", {"file_name": value, "tags": [value]}) == {
        "file_name": MASKED,
        "tags": [MASKED],
    }


def test_long_values_are_cut():
    text = "a" * 1000
    masked = mask_arguments("create_finding", {"summary": text, "details": {"items": list(range(100))}})
    assert masked["summary"] == "a" * ARGUMENT_TEXT_CHARS + "... (1000 characters)"
    items = masked["details"]["items"]
    assert items[:ARGUMENT_LIST_ITEMS] == list(range(ARGUMENT_LIST_ITEMS)) and items[-1] == "... (100 items)"


def test_deep_values_are_left_out():
    masked = mask_arguments("create_finding", {"details": {"a": {"b": {"c": {"d": 1}}, "l": [[["x"]]]}}})
    assert masked == {"details": {"a": {"b": {"c": "<object of 1 keys>"}, "l": ["<list of 1 items>"]}}}


def test_a_transforms_text_is_recorded_as_its_size():
    masked = mask_arguments("add_transform", {"object_id": "OID", "type": "t", "title": "T", "text": "x" * 5000})
    assert masked == {"object_id": "OID", "type": "t", "title": "T", "text": "<5000 characters>"}
    assert mask_arguments("add_transform", {"object_id": "OID", "upload": True}) == {"object_id": "OID", "upload": True}


def test_many_keys_are_cut():
    masked = mask_arguments("create_finding", {"details": {f"k{i}": i for i in range(80)}})
    assert len(masked["details"]) == 51 and masked["details"]["..."] == "80 keys"


def test_a_call_record_names_the_ids_its_arguments_touch():
    assert call_record("get_finding", {"finding_id": 7}) == {
        "server": "nemesis",
        "tool": "get_finding",
        "arguments": {"finding_id": 7},
        "finding_ids": [7],
    }
    record = call_record("create_finding", {"object_id": "OID", "summary": "s"})
    assert record["object_ids"] == ["OID"] and "finding_ids" not in record
    assert "object_ids" not in call_record("search_files", {"object_id": None})
    triage = call_record("triage_finding", {"finding_ids": [3, 4, 3], "value": "false_positive"})
    assert triage["finding_ids"] == [3, 4]
    assert call_record("get_action", {"action_id": 12})["action_ids"] == [12]
    assert call_record("triage_finding", {"finding_ids": list(range(500))})["finding_ids"] == list(range(100))
    assert "object_ids" not in call_record("x", {"object_id": "z" * 65})  # not an id: not repeated in full


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ('{"status":"pending_approval","action_id":41,"message":"Queued"}', ("pending_approval", 41)),
        ('{"status":"awaiting_upload","action_id":5,"upload_url":"http://x/u/secret"}', ("awaiting_upload", 5)),
        ("status: executed\naction_id: 42\n<untrusted-data-0a>\naction_id: 9\n</untrusted-data-0a>", ("executed", 42)),
        ("<untrusted-data-0a>\nstatus: executed\naction_id: 9\n</untrusted-data-0a>", (None, None)),
        ('{"status": true, "action_id": "7"}', (None, None)),
        ("not a write's answer", (None, None)),
    ],
)
def test_a_writes_outcome_is_read_from_web_apis_own_lines(result, expected):
    assert write_outcome(result) == expected
