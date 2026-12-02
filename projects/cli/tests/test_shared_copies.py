"""nemesis_cli/shared/ holds copies of libs/common modules so the CLI installs without the server library.

Each copy must equal its original, apart from `from common.X import` becoming `from .X import`.
"""

import re
from pathlib import Path

import pytest

CLI_DIR = Path(__file__).resolve().parent.parent
SHARED = CLI_DIR / "nemesis_cli" / "shared"
COMMON = CLI_DIR.parent.parent / "libs" / "common" / "common"

COPIES = {
    "api.py": "models2/api.py",
    "env_hints.py": "env_hints.py",
    "settings.py": "settings.py",
    "log_safety.py": "log_safety.py",
}


def expected_copy(original: str) -> str:
    return re.sub(r"^from common\.(\w+) import ", r"from .\1 import ", original, flags=re.MULTILINE)


@pytest.mark.parametrize(("copy", "original"), sorted(COPIES.items()))
def test_copy_matches_libs_common(copy, original):
    source = COMMON / original
    if not source.is_file():
        pytest.skip(f"{source} is not available (not running from a Nemesis checkout)")
    assert (SHARED / copy).read_text() == expected_copy(source.read_text()), (
        f"nemesis_cli/shared/{copy} differs from libs/common/common/{original}. Edit the original, then re-copy it "
        f"from projects/cli: cp ../../libs/common/common/{original} nemesis_cli/shared/{copy} && "
        f"sed -i 's/^from common\\.\\([a-z_]*\\) import /from .\\1 import /' nemesis_cli/shared/{copy}"
    )


def test_every_shared_module_is_listed():
    assert {p.name for p in SHARED.glob("*.py")} - {"__init__.py"} == set(COPIES)


def test_copies_do_not_import_common():
    for path in SHARED.glob("*.py"):
        assert not re.search(r"^\s*(from|import) common\b", path.read_text(), flags=re.MULTILINE), path


def test_expected_copy_rewrites_only_common_imports():
    original = "from common.settings import env_names\nfrom commonmark import x\n# from common.settings import y\n"
    assert (
        expected_copy(original)
        == "from .settings import env_names\nfrom commonmark import x\n# from common.settings import y\n"
    )


def test_cli_does_not_import_common():
    offenders = [
        str(path.relative_to(CLI_DIR))
        for path in (CLI_DIR / "nemesis_cli").rglob("*.py")
        if re.search(r"^\s*(from|import) common\b", path.read_text(), flags=re.MULTILINE)
    ]
    assert offenders == []
