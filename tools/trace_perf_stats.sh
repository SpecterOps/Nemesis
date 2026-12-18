#!/usr/bin/env bash
# Durations of the enrichment and document-conversion workflow spans, from Tempo (--monitoring), per operation.
#
# Tempo has no route of its own: the queries go through Grafana's Tempo data source, behind the operations sign-in.
# NEMESIS_TOKEN is an API token of a user whose role holds system:Operate (Settings > API tokens).
#
#   NEMESIS_TOKEN=... tools/trace_perf_stats.sh [--url https://localhost:7443] [--since 24h]
set -euo pipefail

NEMESIS_URL="https://localhost:7443"
SINCE="24h"
LIMIT=20000 # traces per query
SPSS=100    # matching spans kept per trace (Tempo's maximum)

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) NEMESIS_URL="${2%/}"; shift 2 ;;
    --since) SINCE="$2"; shift 2 ;;
    -h|--help) sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done
: "${NEMESIS_TOKEN:?Set NEMESIS_TOKEN to an API token of a user with system:Operate}"

case "$SINCE" in
  *h) seconds=$(( ${SINCE%h} * 3600 )) ;;
  *m) seconds=$(( ${SINCE%m} * 60 )) ;;
  *d) seconds=$(( ${SINCE%d} * 86400 )) ;;
  *) echo "--since takes a number of minutes, hours or days: 30m, 24h, 7d" >&2; exit 1 ;;
esac
END=$(date +%s)
START=$(( END - seconds ))
SEARCH_URL="${NEMESIS_URL}/grafana/api/datasources/proxy/uid/tempo/api/search"

# --- service=file-enrichment: the Dapr workflow and its activities
SERVICE_A="file-enrichment"
ops_a=(
  "orchestration||enrichment_pipeline_workflow"
  "activity||get_basic_analysis"
  "activity||run_enrichment_modules"
  "activity||check_file_linkings"
  "activity||handle_file_if_plaintext"
  "activity||publish_enriched_file"
  "activity||publish_findings_alerts"
  "orchestration||archive_import_workflow"
  "orchestration||archive_listing_workflow"
)

# --- service=file_enrichment: spans inside run_enrichment_modules
SERVICE_B="file_enrichment"
ops_b=(
  "run_enrichment_modules"
  "download_file"
  "determine_modules_to_process"
  "enrichment.dotnet"
  "enrichment.dpapi_blob"
  "enrichment.exif_metadata"
  "enrichment.filename"
  "enrichment.group_policy_preferences"
  "enrichment.lnk"
  "enrichment.mcafee_sitelist"
  "enrichment.office_doc"
  "enrichment.pdf"
  "enrichment.pe"
  "enrichment.shadow"
  "enrichment.yara"
)

# --- service=document-conversion: the Dapr workflow and its activities
SERVICE_C="document-conversion"
ops_c=(
  "orchestration||document_conversion_workflow"
  "activity||update_workflow_status_to_running"
  "activity||extract_text"
  "activity||extract_strings"
  "activity||convert_to_pdf"
  "activity||store_transform"
  "activity||publish_file_message"
  "activity||finalize_workflow_success"
  "activity||finalize_workflow_failure"
)

# Avg/min/max (ms) and count of the matching spans' durations (Tempo reports them in nanoseconds)
jq_stats_prog='
  [.traces[]?.spanSets[]?.spans[]?.durationNanos | select(. != null) | tonumber / 1e6] as $d
  | if ($d | length) == 0 then [$op, "null", "null", "null", 0]
    else [$op, (($d | add / length) * 1000 | round / 1000), ($d | min * 1000 | round / 1000),
          ($d | max * 1000 | round / 1000), ($d | length)]
    end
  | @tsv
'

print_header() {
  printf "%45s %12s %12s %12s %10s\n" "Operation" "Avg (ms)" "Min (ms)" "Max (ms)" "Count"
  printf "%s\n" "------------------------------------------------------------------------------------------------"
}

# table <service> <operation>...
table() {
  local service="$1"; shift
  echo ""
  echo "service=${service}, last ${SINCE}"
  print_header
  for op in "$@"; do
    local q resp
    q="{ resource.service.name = \"${service}\" && name = \"${op}\" }"
    resp=$(curl -sk --fail-with-body -G "$SEARCH_URL" -H "Authorization: Bearer ${NEMESIS_TOKEN}" \
      --data-urlencode "q=${q}" --data-urlencode "limit=${LIMIT}" --data-urlencode "spss=${SPSS}" \
      --data-urlencode "start=${START}" --data-urlencode "end=${END}") || {
      echo "Search failed for ${service} ${op}: ${resp:-no response}" >&2
      exit 1
    }
    echo "$resp" | jq -r --arg op "$op" "$jq_stats_prog" |
      awk -F'\t' '{printf "%45s %12s %12s %12s %10s\n", $1, $2, $3, $4, $5}'
  done
}

table "$SERVICE_A" "${ops_a[@]}"
table "$SERVICE_B" "${ops_b[@]}"
table "$SERVICE_C" "${ops_c[@]}"
