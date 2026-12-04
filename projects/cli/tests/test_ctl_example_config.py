"""nemesis.toml.example at the repo root is the CLI's EXAMPLE_CONFIG (what `nemesis config init` writes)."""

import tomllib
from pathlib import Path

from nemesis_cli.ctl.config import EXAMPLE_CONFIG, load_config

EXAMPLE = Path(__file__).resolve().parents[3] / "nemesis.toml.example"


def test_the_checked_in_example_is_what_config_init_writes():
    # On a mismatch, regenerate it: cd projects/cli && uv run python -c "from pathlib import Path; from
    # nemesis_cli.ctl.config import EXAMPLE_CONFIG; Path('../../nemesis.toml.example').write_text(EXAMPLE_CONFIG)"
    assert EXAMPLE.read_text() == EXAMPLE_CONFIG


def test_the_example_is_a_valid_config(tmp_path):
    tomllib.loads(EXAMPLE.read_text())
    copy = tmp_path / "nemesis.toml"
    copy.write_text(EXAMPLE.read_text())
    cfg = load_config(copy)
    # It sets every setting, uncommented (tests/test_ctl_registry.py checks the values against env.example)
    assert set(cfg.egress_allow) == {"llm", "alerting", "titus", "jupyter", "symbols", "sso", "connectors", "storage"}
    assert [store["name"] for store in cfg.symbol_stores or []] == ["Microsoft"]
    assert set(cfg.storage) == {"backend", "endpoint", "region", "bucket"}
    assert cfg.secrets == {}  # generated, unless set
