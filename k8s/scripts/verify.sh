#!/usr/bin/env bash
set -euo pipefail

NAMESPACE="${NAMESPACE:-nemesis}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

PASS=0
FAIL=0
WARN=0

pass()  { echo -e "  ${GREEN}PASS${NC} $*"; ((PASS++)) || true; }
fail()  { echo -e "  ${RED}FAIL${NC} $*"; ((FAIL++)) || true; }
warn_() { echo -e "  ${YELLOW}WARN${NC} $*"; ((WARN++)) || true; }

check_pods() {
    echo "=== Pod Status ==="
    local not_ready
    not_ready=$(kubectl get pods -n "$NAMESPACE" --no-headers 2>/dev/null | grep -v -E "Running|Completed" || true)

    if [[ -z "$not_ready" ]]; then
        pass "All pods are Running/Completed"
    else
        fail "Some pods are not ready:"
        echo "$not_ready" | while read -r line; do
            echo "       $line"
        done
    fi

    local total
    total=$(kubectl get pods -n "$NAMESPACE" --no-headers 2>/dev/null | wc -l)
    echo "  Total pods: $total"
    echo ""
}

check_dapr_components() {
    echo "=== Dapr Components ==="
    local components
    components=$(kubectl get components.dapr.io -n "$NAMESPACE" --no-headers 2>/dev/null | wc -l)

    if [[ "$components" -ge 9 ]]; then
        pass "Found $components Dapr components (expected >= 9: 1 secretstore + 1 statestore + 7 pubsub)"
    else
        fail "Found only $components Dapr components (expected >= 9)"
    fi

    # Check configurations
    local configs
    configs=$(kubectl get configurations.dapr.io -n "$NAMESPACE" --no-headers 2>/dev/null | wc -l)
    if [[ "$configs" -ge 3 ]]; then
        pass "Found $configs Dapr configurations (expected >= 3: 1 general + 2 service-specific)"
    else
        fail "Found only $configs Dapr configurations (expected >= 3)"
    fi
    echo ""
}

check_keda() {
    echo "=== KEDA ScaledObjects ==="
    local scaled
    scaled=$(kubectl get scaledobject -n "$NAMESPACE" --no-headers 2>/dev/null | wc -l)

    if [[ "$scaled" -ge 2 ]]; then
        pass "Found $scaled ScaledObjects (expected >= 2)"
    else
        warn_ "Found $scaled ScaledObjects (expected >= 2, check autoscaling.enabled)"
    fi
    echo ""
}

check_services() {
    echo "=== Services ==="
    local expected_services=(rabbitmq hasura web-api file-enrichment document-conversion frontend gotenberg)
    # The bundled database, unless the services use RDS (POSTGRES_AUTH=rds-iam on web-api)
    if kubectl get deploy web-api -n "$NAMESPACE" -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="POSTGRES_AUTH")].value}' 2>/dev/null | grep -qx rds-iam; then
        pass "RDS (postgres.mode=rds): no PostgreSQL or PgBouncer expected"
    else
        expected_services+=(postgres)
    fi
    # The bundled object store, unless the services use an external one (STORAGE_BACKEND=s3 on web-api)
    if kubectl get deploy web-api -n "$NAMESPACE" -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="STORAGE_BACKEND")].value}' 2>/dev/null | grep -qx s3; then
        pass "External object store (storage.backend=s3): no SeaweedFS expected"
    else
        expected_services+=(seaweedfs)
    fi

    for svc in "${expected_services[@]}"; do
        if kubectl get svc "$svc" -n "$NAMESPACE" &>/dev/null; then
            pass "Service $svc exists"
        else
            fail "Service $svc not found"
        fi
    done
    # No Service: only its sidecar calls it (KEDA may have scaled it to zero replicas)
    if kubectl get deployment archive-worker -n "$NAMESPACE" &>/dev/null; then
        pass "Deployment archive-worker exists"
    else
        fail "Deployment archive-worker not found"
    fi
    echo ""
}

check_health_endpoints() {
    echo "=== Health Endpoints ==="

    # Port-forward and check web-api health (background)
    local pf_pid=""
    kubectl port-forward svc/web-api 18000:8000 -n "$NAMESPACE" &>/dev/null &
    pf_pid=$!
    sleep 3

    if curl -s --max-time 5 "http://localhost:18000/api/healthz" &>/dev/null; then
        pass "web-api /api/healthz responds"
    else
        warn_ "web-api /api/healthz not reachable (may need more startup time)"
    fi

    kill "$pf_pid" 2>/dev/null || true
    wait "$pf_pid" 2>/dev/null || true
    echo ""
}

check_cleanup() {
    echo "=== Housekeeping Cleanup ==="

    # housekeeping has no Service (callers reach it through Dapr): forward to its Deployment
    local pf_pid="" status
    kubectl port-forward deploy/housekeeping 18001:8000 -n "$NAMESPACE" &>/dev/null &
    pf_pid=$!
    sleep 3

    if status=$(curl -s --fail-with-body --max-time 5 "http://localhost:18001/cleanup-status"); then
        # Fresh until its last success (or, before any, housekeeping's first start) is older than stale_after_seconds
        if python3 -c 'import json,sys; sys.exit(1 if json.load(sys.stdin)["stale"] else 0)' <<<"$status"; then
            pass "cleanup is running on schedule"
        else
            fail "cleanup has stalled (housekeeping's /cleanup-status): $status"
        fi
    elif [[ -n "$status" ]]; then
        fail "housekeeping can't read its cleanup status: $status"
    else
        warn_ "housekeeping /cleanup-status not reachable (may need more startup time)"
    fi

    kill "$pf_pid" 2>/dev/null || true
    wait "$pf_pid" 2>/dev/null || true
    echo ""
}

check_mounted_containers() {
    echo "=== Mounted Containers (EFS) ==="
    local pvc_status
    pvc_status=$(kubectl get pvc mounted-containers -n "$NAMESPACE" --no-headers -o custom-columns=STATUS:.status.phase 2>/dev/null || echo "")

    if [[ -z "$pvc_status" ]]; then
        warn_ "mounted-containers PVC not found (mountedContainers.enabled is likely false, OK for k3d/k3s)"
    elif [[ "$pvc_status" == "Bound" ]]; then
        pass "mounted-containers PVC is Bound"

        # Check StorageClass
        local sc_provisioner
        sc_provisioner=$(kubectl get storageclass efs-sc -o jsonpath='{.provisioner}' 2>/dev/null || echo "")
        if [[ "$sc_provisioner" == "efs.csi.aws.com" ]]; then
            pass "efs-sc StorageClass exists (provisioner: efs.csi.aws.com)"
        else
            fail "efs-sc StorageClass missing or wrong provisioner: ${sc_provisioner:-not found}"
        fi

        # folder-watcher owns the folder: one replica, with the folder mounted
        local mount ready
        mount=$(kubectl get deployment folder-watcher -n "$NAMESPACE" -o jsonpath='{.spec.template.spec.containers[?(@.name=="folder-watcher")].volumeMounts[?(@.name=="mounted-containers")].mountPath}' 2>/dev/null || echo "")
        if [[ "$mount" == "/mounted-containers" ]]; then
            pass "folder-watcher has /mounted-containers volumeMount"
        else
            fail "folder-watcher missing /mounted-containers volumeMount"
        fi
        ready=$(kubectl get deployment folder-watcher -n "$NAMESPACE" -o jsonpath='{.status.readyReplicas}' 2>/dev/null || echo "")
        if [[ "$ready" == "1" ]]; then
            pass "folder-watcher has its one replica ready"
        else
            fail "folder-watcher ready replicas: ${ready:-0} (expected 1)"
        fi
    else
        fail "mounted-containers PVC status: ${pvc_status} (expected Bound)"
    fi
    echo ""
}

check_ingress() {
    echo "=== Ingress ==="
    if kubectl get ingressroute -n "$NAMESPACE" &>/dev/null; then
        local routes
        routes=$(kubectl get ingressroute -n "$NAMESPACE" --no-headers 2>/dev/null | wc -l)
        pass "Found $routes IngressRoute(s)"
    else
        warn_ "No IngressRoute CRD available (Traefik CRDs may not be installed)"
    fi
    echo ""
}

main() {
    echo "============================================"
    echo "  Nemesis Deployment Verification"
    echo "  Namespace: $NAMESPACE"
    echo "============================================"
    echo ""

    check_pods
    check_services
    check_dapr_components
    check_keda
    check_mounted_containers
    check_ingress
    check_health_endpoints
    check_cleanup

    echo "============================================"
    echo -e "  Results: ${GREEN}$PASS passed${NC}, ${RED}$FAIL failed${NC}, ${YELLOW}$WARN warnings${NC}"
    echo "============================================"

    if [[ $FAIL -gt 0 ]]; then
        exit 1
    fi
}

main "$@"
