import pytest
from mcp_evals.seed import design_manifest


@pytest.fixture
def manifest():
    return design_manifest()
