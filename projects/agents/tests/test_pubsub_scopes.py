"""The pub/sub components agents' sidecar loads limit agents to the topics it uses (Dapr topic scopes): what it
subscribes to (main.py) and what it publishes (builtin/hooks.py), in Compose's components. The Helm chart renders the
same scopes (k8s/helm/tests/test_secrets_dapr_render.sh)."""

from pathlib import Path

import agents.main as agents_main
import pytest
import yaml
from common.queues import ALERTING_PUBSUB, ALERTING_TRIAGE_CANCELLED_TOPIC

REPO = Path(__file__).resolve().parents[3]
COMPONENTS = REPO / "infra" / "dapr" / "components" / "pubsub"
PACKAGE = Path(agents_main.__file__).resolve().parent
APP_ID = "agents"

pytestmark = pytest.mark.skipif(not COMPONENTS.is_dir(), reason="not in a Nemesis checkout")


def scoped_topics(component: str, scope: str) -> set[str] | None:
    """The topics agents may use under SCOPE (subscriptionScopes, publishingScopes) of COMPONENT; None: not limited."""
    spec = yaml.safe_load((COMPONENTS / f"{component}.yaml").read_text())
    meta = {m["name"]: str(m["value"]) for m in spec["spec"]["metadata"] if "value" in m}
    for entry in meta.get(scope, "").replace(" ", "").split(";"):
        app, _, topics = entry.partition("=")
        if app == APP_ID:
            return {t for t in topics.split(",") if t}
    return None


def subscriptions() -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for sub in agents_main.dapr_app._get_subscriptions():
        found.setdefault(str(sub["pubsubname"]), set()).add(str(sub["topic"]))
    return found


def publications() -> dict[str, set[str]]:
    """What the service publishes: one event, a cancelled triage run's finding handed back to alerting."""
    publishers = sorted(str(p.relative_to(PACKAGE)) for p in PACKAGE.rglob("*.py") if "publish_event(" in p.read_text())
    assert publishers == ["builtin/hooks.py"], "a new publish_event call: add its topic to the components' scopes"
    hooks = (PACKAGE / "builtin" / "hooks.py").read_text()
    assert "pubsub_name=ALERTING_PUBSUB" in hooks and "topic_name=ALERTING_TRIAGE_CANCELLED_TOPIC" in hooks
    return {ALERTING_PUBSUB: {ALERTING_TRIAGE_CANCELLED_TOPIC}}


LOADED = ("agents", "mcp", "alerting")  # the components compose mounts into agents-dapr


def test_subscriptions_are_through_the_loaded_components():
    assert set(subscriptions()) <= set(LOADED)
    assert set(publications()) <= set(LOADED)


@pytest.mark.parametrize("component", LOADED)
def test_each_component_allows_agents_exactly_what_it_does(component):
    assert scoped_topics(component, "subscriptionScopes") == subscriptions().get(component, set())
    assert scoped_topics(component, "publishingScopes") == publications().get(component, set())


def test_an_app_scope_with_no_topics_allows_none():
    """The parser above reads "agents=" as no topic, as Dapr does (a scope with an empty list denies every topic)."""
    assert scoped_topics("agents", "publishingScopes") == set()
    assert scoped_topics("files", "publishingScopes") is None  # a component that doesn't name agents
