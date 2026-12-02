"""common.settings_contract: the drift checker between settings, compose and Helm (synthetic environments)."""

import pytest
from common.settings import DaprSettings, LoggingSettings
from common.settings_contract import FROM_SECRET, compose_default, settings_contract_problems, shared_fields
from pydantic import Field


class Svc(LoggingSettings, DaprSettings):
    max_parallel_workflows: int = Field(5, ge=1)
    enabled: bool = True
    url: str = "http://x/"
    knob: int = 7


GOOD_COMPOSE = {
    "MAX_PARALLEL_WORKFLOWS": "${SVC_MAX_PARALLEL_WORKFLOWS:-5}",
    "ENABLED": "True",
    "URL": "http://x/",
    "DAPR_HTTP_PORT": "3503",  # a deployment's own port
    "HTTPS_PROXY": "http://p:${PASS:?}@proxy",  # container-only
}
GOOD_HELM = {"MAX_PARALLEL_WORKFLOWS": "5", "ENABLED": "true", "URL": "http://x/", "POSTGRES_PASSWORD": FROM_SECRET}


def problems(compose=GOOD_COMPOSE, helm=GOOD_HELM, **kw):
    kw.setdefault("code_only", {"KNOB": "tuning"})
    return settings_contract_problems(Svc, compose, helm, **kw)


def test_agreeing_settings_pass():
    assert problems() == []


@pytest.mark.parametrize(
    ("raw", "default"),
    [
        ("${X:-5}", "5"),
        ("${X-}", ""),
        ("literal", "literal"),
        ("$$literal", "$literal"),
        ("${X:?must be set}", None),
        ("sk-${X:?}", None),
        ("http://a:${P}@b", None),
    ],
)
def test_compose_default(raw, default):
    assert compose_default(raw) == default


def test_a_different_default_is_reported_with_both_values():
    assert problems(helm={**GOOD_HELM, "MAX_PARALLEL_WORKFLOWS": "3"}) == [
        "MAX_PARALLEL_WORKFLOWS: helm's default '3' differs from the code's 5"
    ]
    assert problems(compose={**GOOD_COMPOSE, "ENABLED": "${E:-false}"}) == [
        "ENABLED: compose's default 'false' differs from the code's True"
    ]


def test_an_invalid_value_is_reported():
    (message,) = problems(helm={**GOOD_HELM, "MAX_PARALLEL_WORKFLOWS": "many"})
    assert message.startswith("MAX_PARALLEL_WORKFLOWS: helm's 'many' is not a valid value")


def test_an_unknown_variable_is_reported():
    assert problems(compose={**GOOD_COMPOSE, "MAX_PARALEL_WORKFLOWS": "5"}) == [
        "MAX_PARALEL_WORKFLOWS: compose sets it, but it is not a setting (nor in CONTAINER_ONLY)"
    ]


def test_a_setting_only_one_side_sets_is_reported_unless_exempt():
    helm = {k: v for k, v in GOOD_HELM.items() if k != "URL"}
    assert problems(helm=helm) == ["URL: only compose sets it (add it to the other, or to one_sided with a reason)"]
    assert problems(helm=helm, one_sided={"URL": "compose only"}) == []


def test_an_unset_setting_needs_a_reason():
    assert problems(code_only={}) == ["KNOB: neither compose nor Helm sets it (or add it to code_only with a reason)"]


def test_per_deployment_values_are_not_compared():
    helm = {**GOOD_HELM, "URL": "https://elsewhere/"}
    assert problems(helm=helm) == ["URL: helm's default 'https://elsewhere/' differs from the code's 'http://x/'"]
    assert problems(helm=helm, per_deployment={"URL": "the deployment's URL"}) == []


def test_shared_sections_may_be_left_out_but_their_values_are_compared():
    assert shared_fields(Svc) >= {"log_level", "dapr_http_port"}
    assert "knob" not in shared_fields(Svc)
    assert problems(compose={**GOOD_COMPOSE, "WORKFLOW_RUNTIME_LOG_LEVEL": "${W:-WARNING}"}) == []
    assert problems(compose={**GOOD_COMPOSE, "WORKFLOW_RUNTIME_LOG_LEVEL": "${W:-DEBUG}"}) == [
        "WORKFLOW_RUNTIME_LOG_LEVEL: compose's default 'DEBUG' differs from the code's 'WARNING'"
    ]


def test_compose_alone():
    assert problems(helm=None) == []
