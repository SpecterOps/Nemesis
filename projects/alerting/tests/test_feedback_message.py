"""Tests for the file feedback alert message."""

from alerting.main import build_feedback_message

OBJECT_ID = "0f8fad5b-d9cb-469f-a165-70867728950e"


def _feedback(**overrides):
    feedback = {
        "object_id": OBJECT_ID,
        "username": "alice",
        "automated": False,
        "missing_parser": False,
        "missing_file_viewer": False,
        "sensitive_info_not_detected": False,
        "timestamp": "2026-11-20T00:00:00+00:00",
        "files_enriched": {"project_id": "3f2a9c4e-1b7d-4e8a-9c6f-2d5b8a1e7c30"},
    }
    feedback.update(overrides)
    return feedback


def test_message_includes_project_link_user_and_issues():
    body = build_feedback_message(
        _feedback(missing_parser=True, missing_file_viewer=True, sensitive_info_not_detected=True),
        "https://nemesis.example/",
        "op-blue",
    )
    assert body.split("\n") == [
        f"*object_id:* <https://nemesis.example/files/{OBJECT_ID}|{OBJECT_ID}>",
        "*project:* op-blue",
        "*user*: alice",
        "- 📄 Missing parser",
        "- 👁️ Missing file viewer",
        "- 🔒 Sensitive information not detected",
    ]


def test_message_without_issues_has_only_header_lines():
    body = build_feedback_message(_feedback(), "https://nemesis.example/", "op-blue")
    assert body.count("\n") == 2
    assert "*project:* op-blue" in body


def test_unknown_project_name_falls_back_to_unknown():
    # The project's name could not be read (no file row, no project, database unavailable)
    for name in (None, ""):
        assert "*project:* unknown" in build_feedback_message(_feedback(), "https://n/", name)
    assert "*project:* unknown" in build_feedback_message(_feedback(), "https://n/")
