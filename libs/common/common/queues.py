# The *_PUBSUB variables correspond with the metadata.name field in the
# Dapr pubsub yaml files in infra/dapr/components/pubsub

ALERTING_PUBSUB = "alerting"
ALERTING_NEW_ALERT_TOPIC = "new_alert"
ALERTING_FINDING_ALERT_TOPIC = "finding_alert"  # A new finding to alert on (alerting builds the message)
# agents -> alerting: a triage run of a finding was cancelled, so alerting sends the alert it held for LLM triage
# (FindingTriageCancelled)
ALERTING_TRIAGE_CANCELLED_TOPIC = "finding_triage_cancelled"

DOCUMENT_CONVERSION_PUBSUB = "document-conversion"
DOCUMENT_CONVERSION_INPUT_TOPIC = "document_conversion_input"
DOCUMENT_CONVERSION_OUTPUT_TOPIC = "document_conversion_output"

DECOMPILER_PUBSUB = "decompiler"
DECOMPILE_REQUEST_TOPIC = "decompile_request"  # web_api -> decompiler_service (DecompileRequest)
DECOMPILE_OUTPUT_TOPIC = "decompile_output"  # decompiler_service -> file_enrichment (DecompilerEnrichmentResult)

DOTNET_PUBSUB = "dotnet"
DOTNET_INPUT_TOPIC = "dotnet_input"
DOTNET_OUTPUT_TOPIC = "dotnet_output"

DPAPI_PUBSUB = "dpapi"
DPAPI_EVENTS_TOPIC = "dpapi_events"

# web_api -> (nothing yet; the agents runtime later): an MCP write reached its end (executed, failed, rejected or
# expired), with its action_id, status and agent_run_id
MCP_PUBSUB = "mcp"
MCP_ACTION_DECIDED_TOPIC = "mcp_action_decided"

FILES_PUBSUB = "files"
FILES_NEW_FILE_TOPIC = "new_file"  # Emitted when a new file is uploaded
FILES_BULK_ENRICHMENT_TASK_TOPIC = "bulk_enrichment_task"

TITUS_PUBSUB = "titus"
TITUS_INPUT_TOPIC = "titus_input"
TITUS_OUTPUT_TOPIC = "titus_output"

WORKFLOW_MONITOR_PUBSUB = "workflow-monitor"
WORKFLOW_MONITOR_COMPLETED_TOPIC = "workflow_completed"
