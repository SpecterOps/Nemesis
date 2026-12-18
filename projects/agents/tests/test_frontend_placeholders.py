"""The agent editor's placeholder table in the frontend (Settings/agentDraft.js) equals definitions.PLACEHOLDERS. The
JS file keeps it as a plain literal so this can read it as text."""

import re
from pathlib import Path

import pytest
from agents.definitions import PLACEHOLDERS

FRONTEND_FILE = Path(__file__).resolve().parents[3] / "projects/frontend/src/components/Settings/agentDraft.js"

pytestmark = pytest.mark.skipif(
    not FRONTEND_FILE.exists(), reason=f"{FRONTEND_FILE} is not mounted (service images don't carry the frontend)"
)


def test_the_placeholders_per_input_kind_match():
    text = FRONTEND_FILE.read_text(encoding="utf-8")
    match = re.search(r"export const PLACEHOLDERS = \{(.*?)^\};", text, re.S | re.M)
    assert match, "PLACEHOLDERS not found in agentDraft.js"
    found = {
        kind: set(re.findall(r"'(\w+)'", names))
        for kind, names in re.findall(r"^\s*(\w+): \[(.*?)\],?\s*$", match.group(1), re.M)
    }
    assert found == {kind.value: set(names) for kind, names in PLACEHOLDERS.items()}
