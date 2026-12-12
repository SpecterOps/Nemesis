"""Every pub/sub payload names its project: an expunge tells a project's queued messages apart by it
(common.rabbitmq.message_project) and removes them."""

import json
from uuid import UUID

import pytest
from common import models, queues
from common.models2.base import NemesisModel
from common.rabbitmq import message_project
from pydantic import BaseModel

PROJECT_ID = UUID("a0000000-0000-4000-8000-000000000001")

# Each topic -> the model its messages are. The DPAPI events (nemesis_dpapi.eventing, which depends on common) are
# checked in libs/nemesis_dpapi/tests/test_eventing.py; the Go and C# services' payloads in their own tests.
TOPIC_PAYLOADS: dict[str, type[BaseModel] | None] = {
    queues.FILES_NEW_FILE_TOPIC: models.File,
    queues.FILES_BULK_ENRICHMENT_TASK_TOPIC: models.BulkEnrichmentEvent,
    queues.DOCUMENT_CONVERSION_INPUT_TOPIC: models.FileEnriched,
    queues.DECOMPILE_REQUEST_TOPIC: models.DecompileRequest,
    queues.DECOMPILE_OUTPUT_TOPIC: models.DecompilerEnrichmentResult,
    queues.DOTNET_INPUT_TOPIC: models.DotNetInput,
    queues.DOTNET_OUTPUT_TOPIC: models.DotNetEnrichmentResult,
    queues.TITUS_INPUT_TOPIC: models.TitusInput,
    queues.TITUS_OUTPUT_TOPIC: models.TitusEnrichmentResult,
    queues.ALERTING_FINDING_ALERT_TOPIC: models.FindingAlert,
    queues.ALERTING_TRIAGE_CANCELLED_TOPIC: models.FindingTriageCancelled,
    queues.WORKFLOW_MONITOR_COMPLETED_TOPIC: models.WorkflowCompletion,
    queues.MCP_ACTION_DECIDED_TOPIC: models.McpActionDecided,
    queues.DPAPI_EVENTS_TOPIC: None,  # nemesis_dpapi.eventing.TypedDpapiEvent (see above)
}
# Topics that carry no project data. None publishes to new_alert inside Nemesis; it is a ready-made notification.
# document_conversion_output has no publisher (document_conversion publishes what it makes as new_file).
NOT_PROJECT_DATA = {queues.ALERTING_NEW_ALERT_TOPIC, queues.DOCUMENT_CONVERSION_OUTPUT_TOPIC}


def test_every_topic_is_listed():
    topics = {value for name, value in vars(queues).items() if name.endswith("_TOPIC")}
    assert topics == set(TOPIC_PAYLOADS) | NOT_PROJECT_DATA


@pytest.mark.parametrize(
    "model", sorted({m for m in TOPIC_PAYLOADS.values() if m is not None}, key=lambda m: m.__name__)
)
def test_every_payload_requires_its_project_id(model):
    field = model.model_fields.get("project_id")
    assert field is not None and field.is_required(), f"{model.__name__} must require project_id"
    assert field.annotation is UUID
    assert issubclass(model, NemesisModel)


def test_the_project_is_read_back_from_a_published_payload():
    """What message_project reads is where the payload models put it, whether Dapr wraps it as an object or a string."""
    payload = models.WorkflowCompletion(
        object_id="11111111-1111-1111-1111-111111111111",
        project_id=PROJECT_ID,
        originating_container_id="22222222-2222-2222-2222-222222222222",
        workflow_id="ENRICH.x",
        completed=True,
        timestamp="2026-01-01T00:00:00Z",
    ).model_dump_json()
    assert message_project(json.dumps({"data": json.loads(payload)})) == PROJECT_ID
    assert message_project(json.dumps({"data": payload})) == PROJECT_ID
