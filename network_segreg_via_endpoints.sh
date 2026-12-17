#!/usr/bin/env bash
#
# network_segreg_via_endpoints.sh
#
# Sampled in-cluster connectivity from one long-lived probe pod (default namespace pt-netprobe).
# Replaces v1.x full-mesh EndpointSlice sweeps: collects policy inventory, picks 1–2 Services
# per destination namespace by generic priority, then probes with nc (TCP) and curl (HTTP ports).
#
# Methodology use:
#   Supports pod-network connectivity evidence (e.g. unrestricted internal paths) alongside
#   NetworkPolicy / Calico / Cilium configuration review. Not a policy simulator.
#
# Probe workload (--setup-probe optional):
#   Namespace + single-replica Deployment (nicolaka/netshoot by default). The pod must provide
#   nc, curl, wget, and timeout (wget is checked at startup for reuse in manual/outbound tests;
#   automated probes in this script use nc for TCP and curl for HTTP only).
#   Without --setup-probe the namespace and a Ready pod with those tools must already exist
#   (legacy kubectl run pods named netprobe are detected; recreate with --setup-probe --recreate-probe).
#
# Policy collection (always):
#   networking.k8s.io NetworkPolicy (cluster-wide counts)
#   Calico: networkpolicies.crd.projectcalico.org, globalnetworkpolicies.crd.projectcalico.org
#   Cilium: ciliumnetworkpolicies.cilium.io, ciliumclusterwidenetworkpolicies.cilium.io
#   Optional: --policy-export-dir writes JSON snapshots (no secret material).
#   --skip-connectivity: policy + sample plan only; does not exec into any pod (no probe required).
#
# Target selection (per destination namespace):
#   1) Build rows from EndpointSlices (fallback: Endpoints) — each ready backend IP:port per Service.
#   2) Drop probe namespace, namespaces matching --exclude-namespaces, and unless set restrict to
#      --dest-namespaces.
#   3) Score each row (higher = probed first). Per namespace: one row per Service (best port), then
#      keep top --samples-per-namespace Services.
#
# Priority scoring (generic; no customer-specific names):
#   Namespace bonus (+200): workload / application namespaces by exclusion — namespaces that do
#     NOT match built-in platform/operator patterns (kube-, gke-, gmp-, openshift-, istio-, etc.).
#   Service bonus (+100): Service name suggests user-facing app (nginx, ingress, ui, frontend, api,
#     gateway, web).
#   Service penalty (−120): metrics/observability names (prometheus, metrics, alertmanager).
#   Service penalty (−200): kubernetes, kube-dns.
#   Port bonus (+80): port name http/https/web; (+60) port 80/443/8080/8443; (+10) other.
#
# Probes (this script; wget is not invoked here):
#   nc -z to endpoint IP:port (TCP_REACHABLE vs BLOCKED_OR_UNREACHABLE).
#   If TCP ok and port is a common HTTP port, curl (REACHABLE_HTTP / DENIED / errors).
#
# Requirements: kubectl or oc, jq, permission to list Services/Endpoints/EndpointSlices and
#   pods/exec on the probe pod; --setup-probe additionally needs create namespace/deployment.
#
# Quick start:
#   ./network_segreg_via_endpoints.sh --dest-namespaces app-a,app-b --policy-export-dir ./policies
#   ./network_segreg_via_endpoints.sh --setup-probe --recreate-probe --output jsonl \\
#       --dest-namespaces team-frontend,team-api 2>&1 | tee network-samples.jsonl
#
# Version: 2.0.12
#
set -euo pipefail

PROBE_NAMESPACE="${PROBE_NAMESPACE:-pt-netprobe}"
PROBE_DEPLOYMENT="${PROBE_DEPLOYMENT:-netprobe}"
PROBE_IMAGE="${PROBE_IMAGE:-nicolaka/netshoot:latest}"
PROBE_LABEL_SELECTOR="app=${PROBE_DEPLOYMENT}"

# Platform / operator namespaces excluded from destination sampling (ERE, full namespace match).
DEFAULT_EXCLUDE_NS_RE='^(kube-system|kube-public|kube-node-lease|gmp-system|gatekeeper-system|cert-manager|istio-system|amazon-cloudwatch|aws-observability|kube-|gke-|gmp-|config-management-|amazon-|aws-|azure-|openshift-|calico-|cilium-|istio-|knative-|tekton-|flux-|argocd|argo-|external-dns|metrics-server|logging|monitoring|observability)'

TIMEOUT=3
CONNECT_TIMEOUT=3
OUTPUT_MODE="human"
DEST_NAMESPACE_FILTER_RAW=""
EXCLUDE_NAMESPACE_REGEX="$DEFAULT_EXCLUDE_NS_RE"
SAMPLES_PER_NAMESPACE=2
SETUP_PROBE=0
RECREATE_PROBE=0
POLICY_EXPORT_DIR=""
SKIP_CONNECTIVITY=0
CLEANUP_PROBE=0
KEEP_PROBE=0

usage() {
    cat <<EOF
Usage:
  network_segreg_via_endpoints.sh [options]

Connectivity samples from one probe pod in ${PROBE_NAMESPACE}.
Collects native NetworkPolicy plus Calico/Cilium inventories (optional YAML export).

Options:
  --dest-namespaces ns1,ns2   Only sample targets in these namespaces
  --exclude-namespaces RE     Skip destination NS matching ERE (default: kube-system,...)
  --samples-per-namespace N   Max services per destination namespace (default: 2)
  --setup-probe               Create namespace + Deployment if missing
  --recreate-probe            With setup: replace existing probe (netshoot tools)
  --probe-namespace NAME        Default: ${PROBE_NAMESPACE}
  --policy-export-dir PATH    Write policy JSON snapshots
  --skip-connectivity           Policy + sample plan only
  --keep-probe                  With --setup-probe: do not delete probe namespace after probes
  --output human|jsonl
  --timeout N
  --connect-timeout N
  -h, --help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dest-namespaces) DEST_NAMESPACE_FILTER_RAW="${2:-}"; shift 2 ;;
        --exclude-namespaces) EXCLUDE_NAMESPACE_REGEX="${2:-}"; shift 2 ;;
        --samples-per-namespace) SAMPLES_PER_NAMESPACE="${2:-}"; shift 2 ;;
        --setup-probe) SETUP_PROBE=1; shift ;;
        --recreate-probe) RECREATE_PROBE=1; SETUP_PROBE=1; shift ;;
        --probe-namespace) PROBE_NAMESPACE="${2:-}"; shift 2 ;;
        --policy-export-dir) POLICY_EXPORT_DIR="${2:-}"; shift 2 ;;
        --skip-connectivity) SKIP_CONNECTIVITY=1; shift ;;
        --keep-probe) KEEP_PROBE=1; shift ;;
        --output) OUTPUT_MODE="${2:-}"; shift 2 ;;
        --timeout) TIMEOUT="${2:-}"; shift 2 ;;
        --connect-timeout) CONNECT_TIMEOUT="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Error: Unknown option '$1'"; usage; exit 2 ;;
    esac
done

[[ "$OUTPUT_MODE" =~ ^(human|jsonl)$ ]] || { echo "Error: --output must be human or jsonl"; exit 2; }
[[ "$SAMPLES_PER_NAMESPACE" =~ ^[0-9]+$ && "$SAMPLES_PER_NAMESPACE" -ge 1 ]] || {
    echo "Error: --samples-per-namespace must be a positive integer"; exit 2; }

if [[ $SETUP_PROBE -eq 1 && $KEEP_PROBE -eq 0 ]]; then
    CLEANUP_PROBE=1
fi

if command -v oc >/dev/null 2>&1; then KUBE_CLI="oc"
elif command -v kubectl >/dev/null 2>&1; then KUBE_CLI="kubectl"
else echo "ERROR: oc/kubectl not in PATH."; exit 1; fi
command -v jq >/dev/null 2>&1 || { echo "ERROR: jq required."; exit 1; }

DEST_NAMESPACE_FILTER_REGEX=""
[[ -n "$DEST_NAMESPACE_FILTER_RAW" ]] && DEST_NAMESPACE_FILTER_REGEX="$(printf '%s' "$DEST_NAMESPACE_FILTER_RAW" | tr ',' '|')"

log_human() { if [[ "$OUTPUT_MODE" == "human" ]]; then echo "$@"; fi; return 0; }
emit_jsonl() {
    [[ "$OUTPUT_MODE" == "jsonl" ]] || return 0
    jq -cn "$@" || {
        echo "ERROR: jsonl emit failed (jq)." >&2
        exit 1
    }
}
phase_log() { echo "[network_segreg] $*" >&2; }

# Create namespace the same way operators do manually (create, optional PSA labels).
# Do NOT kubectl apply Namespace when the NS already exists: many PT roles can create
# namespaces but cannot patch/apply Namespace objects, which blocked Deployment apply.
ensure_probe_namespace() {
    if "$KUBE_CLI" get namespace "${PROBE_NAMESPACE}" >/dev/null 2>&1; then
        phase_log "namespace ${PROBE_NAMESPACE} already exists"
        return 0
    fi
    log_human "Creating namespace ${PROBE_NAMESPACE}..."
    if ! "$KUBE_CLI" create namespace "${PROBE_NAMESPACE}" >&2; then
        echo "ERROR: kubectl create namespace ${PROBE_NAMESPACE} failed (check RBAC: create namespaces)." >&2
        exit 1
    fi
    phase_log "namespace ${PROBE_NAMESPACE} created"
}

label_probe_namespace_psa() {
  set +e
  "$KUBE_CLI" label namespace "${PROBE_NAMESPACE}" \
    pod-security.kubernetes.io/enforce=baseline \
    pod-security.kubernetes.io/audit=baseline \
    pod-security.kubernetes.io/warn=baseline \
    --overwrite >/dev/null 2>&1
  local rc=$?
  set -e
  if [[ $rc -ne 0 ]]; then
    phase_log "warning: could not set PSA baseline labels on ${PROBE_NAMESPACE} (need patch namespaces?); continuing"
  fi
}

apply_probe_deployment() {
    log_human "Applying Deployment ${PROBE_DEPLOYMENT} in ${PROBE_NAMESPACE} (${PROBE_IMAGE})..."
    if ! "$KUBE_CLI" apply -f - >&2 <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ${PROBE_DEPLOYMENT}
  namespace: ${PROBE_NAMESPACE}
  labels:
    app: ${PROBE_DEPLOYMENT}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: ${PROBE_DEPLOYMENT}
  template:
    metadata:
      labels:
        app: ${PROBE_DEPLOYMENT}
    spec:
      automountServiceAccountToken: false
      containers:
        - name: netshoot
          image: ${PROBE_IMAGE}
          imagePullPolicy: IfNotPresent
          command: ["sleep", "infinity"]
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
EOF
    then
        echo "ERROR: kubectl apply Deployment ${PROBE_NAMESPACE}/${PROBE_DEPLOYMENT} failed." >&2
        echo "Hint: kubectl auth can-i create deployments --namespace=${PROBE_NAMESPACE}" >&2
        "$KUBE_CLI" get events -n "${PROBE_NAMESPACE}" --sort-by=.lastTimestamp 2>/dev/null | tail -12 >&2 || true
        exit 1
    fi
    phase_log "deployment apply finished for ${PROBE_NAMESPACE}/${PROBE_DEPLOYMENT}"
}

cleanup_probe_namespace() {
    [[ $CLEANUP_PROBE -eq 1 ]] || return 0
    if ! "$KUBE_CLI" get namespace "${PROBE_NAMESPACE}" >/dev/null 2>&1; then
        phase_log "cleanup: namespace ${PROBE_NAMESPACE} already absent"
        return 0
    fi
    phase_log "cleanup: deleting namespace ${PROBE_NAMESPACE} (Deployment and pods)"
    "$KUBE_CLI" delete namespace "${PROBE_NAMESPACE}" --ignore-not-found --wait=false >&2 || {
        echo "ERROR: failed to delete namespace ${PROBE_NAMESPACE} (check RBAC: delete namespaces)." >&2
        return 1
    }
}

delete_probe_workload() {
    # Do not --wait: a pod stuck in Terminating would block the run forever.
    "$KUBE_CLI" delete deployment "${PROBE_DEPLOYMENT}" -n "${PROBE_NAMESPACE}" --ignore-not-found --wait=false >&2 || true
    "$KUBE_CLI" delete pod netprobe -n "${PROBE_NAMESPACE}" --ignore-not-found --wait=false >&2 || true
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        "$KUBE_CLI" get deployment "${PROBE_DEPLOYMENT}" -n "${PROBE_NAMESPACE}" >/dev/null 2>&1 || return 0
        sleep 2
    done
    phase_log "warning: deployment ${PROBE_DEPLOYMENT} still present after delete; apply will retry"
}

wait_probe_ready() {
    local deadline=$((SECONDS + 180))
    while [[ $SECONDS -lt $deadline ]]; do
        local n summary pods_json
        pods_json=$("$KUBE_CLI" get pods -n "${PROBE_NAMESPACE}" -l "${PROBE_LABEL_SELECTOR}" -o json 2>/dev/null || echo '{"items":[]}')
        n=$(printf '%s' "$pods_json" | jq -r '
          [.items[]? | select(.status.phase=="Running")
           | select([.status.conditions[]? | select(.type=="Ready" and .status=="True")] | length > 0)] | length' 2>/dev/null || echo 0)
        [[ "${n:-0}" -ge 1 ]] && return 0
        summary=$("$KUBE_CLI" get pods -n "${PROBE_NAMESPACE}" -l "${PROBE_LABEL_SELECTOR}" --no-headers 2>/dev/null | head -3 || true)
        phase_log "waiting for Ready probe pod (${SECONDS}s): ${summary:-no pods yet}"
        sleep 5
    done
    phase_log "probe not Ready; events:"
    "$KUBE_CLI" get events -n "${PROBE_NAMESPACE}" --sort-by=.lastTimestamp 2>/dev/null | tail -8 >&2 || true
    return 1
}

probe_pod_has_tools() {
    "$KUBE_CLI" exec -n "$1" "$2" -- sh -c \
      'command -v nc >/dev/null && command -v curl >/dev/null && command -v wget >/dev/null && command -v timeout >/dev/null' \
      >/dev/null 2>&1
}

resolve_probe_pod() {
    local pod
    pod=$("$KUBE_CLI" get pods -n "${PROBE_NAMESPACE}" -l "${PROBE_LABEL_SELECTOR}" -o json 2>/dev/null | jq -r '
      [.items[] | select(.status.phase=="Running")
       | select([.status.conditions[]? | select(.type=="Ready" and .status=="True")] | length > 0)
       | .metadata.name] | first // empty')
    if [[ -z "$pod" ]] && "$KUBE_CLI" get pod netprobe -n "${PROBE_NAMESPACE}" >/dev/null 2>&1; then
        local phase
        phase=$("$KUBE_CLI" get pod netprobe -n "${PROBE_NAMESPACE}" -o jsonpath='{.status.phase}' 2>/dev/null || true)
        [[ "$phase" == "Running" ]] && pod=netprobe
    fi
    printf '%s' "$pod"
}

ensure_probe() {
    phase_log "ensure_probe setup=${SETUP_PROBE} recreate=${RECREATE_PROBE} ns=${PROBE_NAMESPACE}"
    local ns_exists=0
    "$KUBE_CLI" get namespace "${PROBE_NAMESPACE}" >/dev/null 2>&1 && ns_exists=1

    if [[ $SETUP_PROBE -eq 0 ]]; then
        [[ $ns_exists -eq 1 ]] || {
            echo "ERROR: ${PROBE_NAMESPACE} missing. Create manually or use --setup-probe."
            exit 1
        }
    elif [[ "${PROBE_BOOTSTRAPPED:-0}" -eq 1 ]]; then
        phase_log "probe workload already bootstrapped; waiting for Ready"
    else
        ensure_probe_namespace
        label_probe_namespace_psa
        if [[ $RECREATE_PROBE -eq 1 ]]; then
            delete_probe_workload
            apply_probe_deployment
        elif ! "$KUBE_CLI" get deployment "${PROBE_DEPLOYMENT}" -n "${PROBE_NAMESPACE}" >/dev/null 2>&1; then
            apply_probe_deployment
        else
            phase_log "deployment ${PROBE_NAMESPACE}/${PROBE_DEPLOYMENT} already present (use --recreate-probe to replace)"
        fi
    fi

    wait_probe_ready || { echo "ERROR: no Ready probe in ${PROBE_NAMESPACE}."; exit 1; }
    PROBE_POD=$(resolve_probe_pod)
    [[ -n "$PROBE_POD" ]] || { echo "ERROR: cannot resolve probe pod name."; exit 1; }

    if ! probe_pod_has_tools "${PROBE_NAMESPACE}" "${PROBE_POD}"; then
        phase_log "tool check failed; kubectl exec output:"
        "$KUBE_CLI" exec -n "${PROBE_NAMESPACE}" "${PROBE_POD}" -- sh -c \
          'command -v nc; command -v curl; command -v wget; command -v timeout' >&2 || true
        echo "ERROR: ${PROBE_NAMESPACE}/${PROBE_POD} needs nc, curl, wget, timeout (or exec is denied). Pod was left in place." >&2
        exit 1
    fi
    log_human "Probe pod: ${PROBE_NAMESPACE}/${PROBE_POD}"
}

json_list_length() {
    printf '%s' "${1:-}" | jq -r 'if type=="object" and (.items|type)=="array" then (.items|length) else 0 end' 2>/dev/null || echo 0
}

collect_policies() {
    phase_log "collect_policies (export dir=${POLICY_EXPORT_DIR:-none})"
    set +e
    NATIVE_NETPOL_JSON=$("$KUBE_CLI" get networkpolicy -A -o json 2>/dev/null); NATIVE_NETPOL_RC=$?
    CALICO_NS_JSON=$("$KUBE_CLI" get networkpolicies.crd.projectcalico.org -A -o json 2>/dev/null); CALICO_NS_RC=$?
    CALICO_GLOBAL_JSON=$("$KUBE_CLI" get globalnetworkpolicies.crd.projectcalico.org -o json 2>/dev/null); CALICO_GLOBAL_RC=$?
    CILIUM_NS_JSON=$("$KUBE_CLI" get ciliumnetworkpolicies.cilium.io -A -o json 2>/dev/null); CILIUM_NS_RC=$?
    CILIUM_CLUSTER_JSON=$("$KUBE_CLI" get ciliumclusterwidenetworkpolicies.cilium.io -o json 2>/dev/null); CILIUM_CLUSTER_RC=$?
    CRD_JSON=$("$KUBE_CLI" get crd -o json 2>/dev/null); CRD_RC=$?
    set -e

    [[ $NATIVE_NETPOL_RC -ne 0 ]] && NATIVE_NETPOL_JSON='{"items":[]}'
    [[ $CALICO_NS_RC -ne 0 ]] && CALICO_NS_JSON='{"items":[]}'
    [[ $CALICO_GLOBAL_RC -ne 0 ]] && CALICO_GLOBAL_JSON='{"items":[]}'
    [[ $CILIUM_NS_RC -ne 0 ]] && CILIUM_NS_JSON='{"items":[]}'
    [[ $CILIUM_CLUSTER_RC -ne 0 ]] && CILIUM_CLUSTER_JSON='{"items":[]}'
    [[ $CRD_RC -ne 0 ]] && CRD_JSON='{"items":[]}'

    if [[ -n "$POLICY_EXPORT_DIR" ]]; then
        mkdir -p "$POLICY_EXPORT_DIR" || {
            echo "ERROR: cannot create policy export directory: ${POLICY_EXPORT_DIR}" >&2
            exit 1
        }
        printf '%s\n' "$NATIVE_NETPOL_JSON" >"${POLICY_EXPORT_DIR}/networkpolicy-all.json"
        printf '%s\n' "$CALICO_NS_JSON" >"${POLICY_EXPORT_DIR}/calico-networkpolicies-all.json"
        printf '%s\n' "$CALICO_GLOBAL_JSON" >"${POLICY_EXPORT_DIR}/calico-globalnetworkpolicies.json"
        printf '%s\n' "$CILIUM_NS_JSON" >"${POLICY_EXPORT_DIR}/cilium-networkpolicies-all.json"
        printf '%s\n' "$CILIUM_CLUSTER_JSON" >"${POLICY_EXPORT_DIR}/cilium-clusterwide-networkpolicies.json"
        phase_log "policy JSON written under ${POLICY_EXPORT_DIR}/"
        log_human "Policies exported under ${POLICY_EXPORT_DIR}/"
    fi

    NATIVE_NETPOL_TOTAL=$(json_list_length "$NATIVE_NETPOL_JSON")
    CALICO_NS_TOTAL=$(json_list_length "$CALICO_NS_JSON")
    CALICO_GLOBAL_TOTAL=$(json_list_length "$CALICO_GLOBAL_JSON")
    CILIUM_NS_TOTAL=$(json_list_length "$CILIUM_NS_JSON")
    CILIUM_CLUSTER_TOTAL=$(json_list_length "$CILIUM_CLUSTER_JSON")

    if [[ $CRD_RC -eq 0 ]]; then
        UNKNOWN_POLICY_CRD_GROUPS=$(printf '%s' "$CRD_JSON" | jq -r '
          [.items[]? | {n:(.metadata.name//""), g:(.spec.group//"")}
           | select((.n|test("networkpolic|policy|egress|ingress";"i")) or (.g|test("policy|network";"i")))
           | .g | select(. != "networking.k8s.io" and . != "policy.networking.k8s.io" and . != "projectcalico.org" and . != "cilium.io")
           | select(endswith(".projectcalico.org")|not) | select(endswith(".cilium.io")|not)]
          | unique | if length==0 then "-" else join(",") end' 2>/dev/null || echo "-")
    else
        UNKNOWN_POLICY_CRD_GROUPS="-"
    fi

    if [[ "$OUTPUT_MODE" == jsonl ]]; then
        emit_jsonl --arg type policy_inventory \
          --argjson native_total "$NATIVE_NETPOL_TOTAL" --argjson calico_ns "$CALICO_NS_TOTAL" \
          --argjson calico_global "$CALICO_GLOBAL_TOTAL" --argjson cilium_ns "$CILIUM_NS_TOTAL" \
          --argjson cilium_cluster "$CILIUM_CLUSTER_TOTAL" --arg unknown "$UNKNOWN_POLICY_CRD_GROUPS" \
          --arg export_dir "${POLICY_EXPORT_DIR:--}" \
          '{type:$type,native_networkpolicy_total:$native_total,calico_namespaced_total:$calico_ns,calico_global_total:$calico_global,cilium_namespaced_total:$cilium_ns,cilium_cluster_total:$cilium_cluster,unknown_policy_crd_groups:$unknown, policy_export_dir:$export_dir}'
    else
        log_human "Policies: native=${NATIVE_NETPOL_TOTAL} calico_ns=${CALICO_NS_TOTAL} calico_global=${CALICO_GLOBAL_TOTAL} cilium_ns=${CILIUM_NS_TOTAL} cilium_cluster=${CILIUM_CLUSTER_TOTAL}"
    fi
}

classify_curl_rc() {
    case "$1" in
        0) echo REACHABLE_HTTP ;;
        6|7|28|124) echo BLOCKED_OR_UNREACHABLE ;;
        51|58|60) echo DENIED_WITHOUT_CREDS ;;
        *) echo TEST_ERROR ;;
    esac
}

json_number() {
    local v="${1:-}"
    v="${v#"${v%%[![:space:]]*}"}"
    v="${v%"${v##*[![:space:]]}"}"
    if [[ "$v" =~ ^-?[0-9]+([.][0-9]+)?$ ]]; then
        printf '%s' "$v"
    else
        printf '0'
    fi
}

# Decision TSV to stdout:
#   SUMMARY  kept  dropped_in_dest  outside_dest
#   KEEP|DROP  ns  svc  ip  port  pname  score  dns  svc_type  reason
# Every candidate in the destination namespaces is one line. Objects outside
# those namespaces are counted on SUMMARY only.
select_samples() {
    local ep_json="$1" svc_json="$2" endpoint_api="$3"
    jq -rs --argjson max "$SAMPLES_PER_NAMESPACE" --arg dest "$DEST_NAMESPACE_FILTER_REGEX" \
      --arg exclude "$EXCLUDE_NAMESPACE_REGEX" --arg api "$endpoint_api" --arg probe_ns "$PROBE_NAMESPACE" '
      def is_platform_ns($ns):
        ($ns|test("^(kube-system|kube-public|kube-node-lease|gmp-system|gatekeeper-system|cert-manager|istio-system|amazon-cloudwatch|aws-observability)$"))
        or ($ns|test("^(kube-|gke-|gmp-|config-management-|amazon-|aws-|azure-|openshift-|calico-|cilium-|istio-|knative-|tekton-|flux-|argocd|argo-|external-dns|metrics-server|logging|monitoring|observability)"));
      def ns_bonus($ns):
        if is_platform_ns($ns) then 0 else 200 end;
      def ps($n;$p):
        if ($n|test("^(http|https|web)$";"i")) then 80
        elif ($p|tonumber? // -1) as $pn | ($pn==80 or $pn==443 or $pn==8080 or $pn==8443) then 60 else 10 end;
      def ss($s;$ns):
        ($s|ascii_downcase) as $l
        | ns_bonus($ns)
        + (if ($l|test("nginx|ingress|ui|frontend|api|gateway|web")) then 100 else 0 end)
        - (if ($l|test("prometheus|metrics|alertmanager")) then 120 else 0 end)
        - (if ($l|test("^(kubernetes|kube-dns)$")) then 200 else 0 end);
      def in_dest($ns): ($dest=="") or ($ns|test("^("+$dest+")$"));
      # "-" for empty: bash read treats tab as whitespace and drops empty fields.
      def clean($s):
        ($s|tostring|gsub("[\t\r\n]"; " ")) as $t
        | if ($t=="" or $t=="null") then "-" else $t end;
      def slice_rows:
        . as $slice
        | ($slice.metadata.namespace // "") as $ns
        | ($slice.metadata.labels["kubernetes.io/service-name"] // $slice.metadata.name // "") as $svc
        | if (($slice.ports // [])|length)==0 then
            {ns:$ns,svc:$svc,ip:"",port:"",pname:"",reason:"no-ports"}
          else
            ($slice.ports // [])[] as $pd
            | if (($slice.endpoints // [])|length)==0 then
                {ns:$ns,svc:$svc,ip:"",port:($pd.port|tostring),pname:($pd.name//""),reason:"no-endpoints"}
              else
                ($slice.endpoints // [])[] as $e
                | (if ($e.conditions.ready==false or $e.conditions.ready=="False") then "not-ready"
                   elif (($e.addresses // [])|length)==0 then "no-address"
                   else "eligible" end) as $why
                | if (($e.addresses // [])|length)==0 then
                    {ns:$ns,svc:$svc,ip:"",port:($pd.port|tostring),pname:($pd.name//""),reason:$why}
                  else
                    ($e.addresses // [])[] as $ip
                    | {ns:$ns,svc:$svc,ip:($ip|tostring),port:($pd.port|tostring),pname:($pd.name//""),reason:$why}
                  end
              end
          end;
      def endpoint_rows:
        . as $obj
        | ($obj.metadata.namespace // "") as $ns
        | ($obj.metadata.name // "") as $svc
        | if (($obj.subsets // [])|length)==0 then
            {ns:$ns,svc:$svc,ip:"",port:"",pname:"",reason:"no-subsets"}
          else
            ($obj.subsets // [])[] as $sub
            | if (($sub.ports // [])|length)==0 then
                {ns:$ns,svc:$svc,ip:"",port:"",pname:"",reason:"no-ports"}
              elif (($sub.addresses // [])|length)==0 then
                ($sub.ports // [])[] as $pd
                | {ns:$ns,svc:$svc,ip:"",port:($pd.port|tostring),pname:($pd.name//""),reason:"no-address"}
              else
                ($sub.addresses // [])[] as $a
                | ($sub.ports // [])[] as $pd
                | {ns:$ns,svc:$svc,ip:($a.ip//""|tostring),port:($pd.port|tostring),pname:($pd.name//""),reason:"eligible"}
              end
          end;
      .[0] as $ep | .[1] as $sv
      | (reduce ($sv.items//[])[] as $x ({}; .[$x.metadata.namespace+"|"+$x.metadata.name]=$x)) as $map
      | (if $api=="endpointslices" then [$ep.items[]? | slice_rows]
       else [$ep.items[]? | endpoint_rows] end) as $raw
      | [$raw[] | .score = "" | .dns = "" | .svc_type = ""
          | if (in_dest(.ns)|not) then .reason="not-in-dest-namespaces"
            elif .ns==$probe_ns then .reason="probe-namespace"
            elif ($exclude!="") and (.ns|test($exclude)) then .reason="excluded-namespace"
            elif .reason=="eligible" then
              .score = (ss(.svc;.ns)+ps(.pname;.port)|tostring)
              | .dns = (.svc+"."+.ns+".svc.cluster.local")
              | .svc_type = ($map[.ns+"|"+.svc].spec.type // "ClusterIP")
            else . end]
      | (map(select(.reason=="not-in-dest-namespaces"))|length) as $outside
      | map(select(.reason!="not-in-dest-namespaces")) as $in
      | [$in[] | select(.reason=="eligible")] as $pool
      | (reduce ($pool|group_by(.ns)[]) as $nsrows ([];
          ($nsrows | group_by(.svc) | map(sort_by([-(.score|tonumber? // -9999), .port]) | .[0])
            | sort_by([-(.score|tonumber? // -9999), .svc]) | .[:($max|tonumber)]) as $chosen
          | ($chosen | map(.ns+"|"+.svc+"|"+.ip+"|"+.port)) as $keys
          | ($chosen | map(.svc)) as $svcs
          | . + [$nsrows[] as $row
              | if (($keys|index($row.ns+"|"+$row.svc+"|"+$row.ip+"|"+$row.port)) != null) then
                  $row | .decision="KEEP" | .reason=("top-"+($max|tostring)+"-in-namespace")
                elif (($svcs|index($row.svc)) != null) then
                  $row | .decision="DROP" | .reason="lower-priority-port-of-same-service"
                else $row | .decision="DROP" | .reason=("beyond-sample-cap-"+($max|tostring)) end])) as $ranked
      | ([$in[] | select(.reason!="eligible") | .decision="DROP"]) as $structural
      | ($ranked + $structural) as $logged
      | (["SUMMARY", ($logged|map(select(.decision=="KEEP"))|length|tostring),
          ($logged|map(select(.decision=="DROP"))|length|tostring), ($outside|tostring),
          "", "", "", "", "", ""] | @tsv),
        ($logged[] | [.decision, (clean(.ns)), (clean(.svc)), (clean(.ip)), (clean(.port)),
          (clean(.pname)), (clean(.score)), (clean(.dns)), (clean(.svc_type)), (clean(.reason))] | @tsv)
    ' <<< "$(printf '%s\n%s' "$ep_json" "$svc_json")"
}

declare -A STATUS_COUNTS
PROBE_POD=""
ENDPOINT_API="endpointslices"

echo "network_segreg_via_endpoints.sh v2.0.12 — CLI=$KUBE_CLI skip_connectivity=$SKIP_CONNECTIVITY setup_probe=$SETUP_PROBE" >&2
log_human "CLI: $KUBE_CLI (network_segreg_via_endpoints.sh v2.0.12)"

PROBE_POD="n/a"
phase_log "collecting policies and building sample plan (probe is created only after a non-empty plan)"
collect_policies

set +e
EP_JSON=$("$KUBE_CLI" get endpointslices.discovery.k8s.io -A -o json 2>/dev/null)
EP_SLICES_RC=$?
set -e
if [[ $EP_SLICES_RC -ne 0 ]] || ! printf '%s' "${EP_JSON:-}" | jq -e '.items|length>0' >/dev/null 2>&1; then
    ENDPOINT_API="endpoints"
    set +e
    EP_JSON=$("$KUBE_CLI" get endpoints -A -o json 2>/dev/null)
    EP_RC=$?
    set -e
    if [[ $EP_RC -ne 0 ]] || [[ -z "${EP_JSON:-}" ]]; then
        echo "ERROR: cannot list EndpointSlices or Endpoints cluster-wide (kubectl get failed)." >&2
        exit 1
    fi
fi
set +e
SVC_JSON=$("$KUBE_CLI" get svc -A -o json 2>/dev/null)
SVC_RC=$?
set -e
if [[ $SVC_RC -ne 0 ]] || [[ -z "${SVC_JSON:-}" ]]; then
    echo "ERROR: cannot list Services cluster-wide (kubectl get svc -A failed)." >&2
    exit 1
fi

SAMPLES_FILE=$(mktemp)
DECISIONS_FILE=$(mktemp)
trap 'rm -f "$SAMPLES_FILE" "$DECISIONS_FILE"' EXIT

# Read decision TSV. Log every line to stderr. Keep rows go to SAMPLES_FILE.
record_selection() {
    : >"$SAMPLES_FILE"
    local decision ns svc ip port pname score dns svc_type reason score_num
    while IFS=$'\t' read -r decision ns svc ip port pname score dns svc_type reason; do
        [[ -z "${decision:-}" ]] && continue
        if [[ "$decision" == SUMMARY ]]; then
            phase_log "select summary keep=${ns:-0} drop_in_scope=${svc:-0} outside_dest=${ip:-0} api=${ENDPOINT_API}"
            continue
        fi
        phase_log "select ${decision} ${ns}/${svc} ${ip:- -}:${port:- -} score=${score:-n/a} ${reason}"
        [[ "$decision" == KEEP ]] || continue
        score_num=$(json_number "$score")
        if [[ "$score" != "$score_num" ]]; then
            phase_log "select WARN score '${score}' is not a JSON number; recording ${score_num}"
        fi
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
          "$ns" "$svc" "$ip" "$port" "$pname" "$score_num" "$dns" "$svc_type" >>"$SAMPLES_FILE"
    done <"$DECISIONS_FILE"
    sample_count=$(wc -l <"$SAMPLES_FILE" | tr -d ' ')
}

run_selection() {
    set +e
    select_samples "$EP_JSON" "$SVC_JSON" "$ENDPOINT_API" >"$DECISIONS_FILE"
    JQ_RC=$?
    set -e
    if [[ $JQ_RC -ne 0 ]]; then
        echo "ERROR: sample selection failed (jq exit $JQ_RC). Check --dest-namespaces / --exclude-namespaces." >&2
        exit 1
    fi
    record_selection
}

run_selection

if [[ "${sample_count:-0}" -eq 0 && "$ENDPOINT_API" == "endpointslices" ]]; then
    phase_log "0 KEEP targets from EndpointSlices; retrying legacy Endpoints"
    set +e
    EP_JSON=$("$KUBE_CLI" get endpoints -A -o json 2>/dev/null)
    EP_RC=$?
    set -e
    if [[ $EP_RC -eq 0 && -n "${EP_JSON:-}" ]]; then
        ENDPOINT_API="endpoints"
        run_selection
    fi
fi

phase_log "sample targets: ${sample_count:-0} (api=${ENDPOINT_API}, dest=${DEST_NAMESPACE_FILTER_RAW:-any})"
if [[ "${sample_count:-0}" -eq 0 ]]; then
    echo "ERROR: no targets after filters (dest=${DEST_NAMESPACE_FILTER_RAW:-all non-excluded}). Nothing was probed." >&2
    phase_log "endpoint objects per destination namespace:"
    printf '%s' "${EP_JSON:-}" | jq -r --arg dest "${DEST_NAMESPACE_FILTER_REGEX}" '
      [.items[]?.metadata.namespace | select(. != null) | select(($dest=="") or test("^("+$dest+")$"))]
      | group_by(.) | map("\(.[0]) \(length)") | .[]' >&2 2>/dev/null || true
    exit 1
fi

if [[ "$OUTPUT_MODE" == jsonl ]]; then
    emit_jsonl --arg type meta --arg stage sample_plan --arg pns "$PROBE_NAMESPACE" --arg ppod "$PROBE_POD" \
      --argjson n "$sample_count" '{type:$type,stage:$stage,probe_namespace:$pns,probe_pod:$ppod,sample_targets:$n}'
    while IFS=$'\t' read -r ns svc ip port pname score dns svc_type; do
        [[ -z "$ns" ]] && continue
        emit_jsonl --arg type sample_target --argjson score "$(json_number "$score")" \
          --arg ns "$ns" --arg svc "$svc" --arg ip "$ip" --arg port "$port" --arg pname "$pname" --arg dns "$dns" --arg st "$svc_type" \
          '{type:$type,dest_namespace:$ns,service:$svc,dest_ip:$ip,dest_port:$port,port_name:$pname,priority_score:$score,dns:$dns,svc_type:$st}'
    done <"$SAMPLES_FILE"
else
    log_human ""
    log_human "Sample plan ($sample_count targets, max $SAMPLES_PER_NAMESPACE per namespace):"
    printf "%-16s %-24s %-15s %-5s %-5s %s\n" NS SERVICE IP PORT SCORE DNS
    while IFS=$'\t' read -r ns svc ip port pname score dns svc_type; do
        [[ -z "$ns" ]] && continue
        printf "%-16s %-24s %-15s %-5s %-5s %s\n" "$ns" "$svc" "$ip" "$port" "$score" "$dns"
    done <"$SAMPLES_FILE"
fi

if [[ $SKIP_CONNECTIVITY -eq 1 ]]; then
    phase_log "done (--skip-connectivity; no pod exec)"
    exit 0
fi

if [[ $SETUP_PROBE -eq 1 ]]; then
    phase_log "creating or verifying probe workload before connectivity tests"
fi
ensure_probe
phase_log "starting probes from ${PROBE_NAMESPACE}/${PROBE_POD}"

log_human ""
log_human "Probes (nc -z; curl on common HTTP ports if TCP ok):"
total=0
while IFS=$'\t' read -r dest_ns svc dest_ip dest_port pname score dns svc_type; do
    [[ -z "$dest_ns" ]] && continue
    set +e
    "$KUBE_CLI" exec -n "$PROBE_NAMESPACE" "$PROBE_POD" -- \
        sh -c "timeout $TIMEOUT nc -z -w $CONNECT_TIMEOUT '${dest_ip}' '${dest_port}'" >/dev/null 2>&1
    nc_rc=$?
    set -e
    if [[ $nc_rc -eq 0 ]]; then st=TCP_REACHABLE; det="nc -z ok"
    else st=BLOCKED_OR_UNREACHABLE; det="nc -z rc=$nc_rc"; fi
    STATUS_COUNTS[$st]=$((${STATUS_COUNTS[$st]:-0}+1)); total=$((total+1))
    if [[ "$OUTPUT_MODE" == jsonl ]]; then
        emit_jsonl --arg type probe_result --arg method nc --arg st "$st" --arg det "$det" \
          --arg sn "$PROBE_NAMESPACE" --arg sp "$PROBE_POD" --arg dn "$dest_ns" --arg svc "$svc" \
          --arg ip "$dest_ip" --arg port "$dest_port" --arg dns "$dns" --argjson score "$(json_number "$score")" \
          --argjson risk "$([[ "$st" == TCP_REACHABLE ]] && echo true || echo false)" \
          '{type:$type,method:$method,status:$st,details:$det,source_namespace:$sn,source_pod:$sp,dest_namespace:$dn,service:$svc,dest_ip:$ip,dest_port:$port,dns:$dns,priority_score:$score,risk:$risk}'
    else
        printf "nc   %-16s %-22s %-15s %-5s | %s\n" "$dest_ns" "$svc" "$dest_ip" "$dest_port" "$st"
    fi
    case "$dest_port" in 80|443|8080|8443|8000|3000) do_http=1 ;; *) do_http=0 ;; esac
    if [[ $do_http -eq 1 && $nc_rc -eq 0 ]]; then
        proto=http; [[ "$dest_port" == 443 || "$dest_port" == 8443 ]] && proto=https
        set +e
        "$KUBE_CLI" exec -n "$PROBE_NAMESPACE" "$PROBE_POD" -- \
            sh -c "timeout $TIMEOUT curl -s -o /dev/null --connect-timeout $CONNECT_TIMEOUT -m $TIMEOUT ${proto}://${dest_ip}:${dest_port}" >/dev/null 2>&1
        cr=$?
        set -e
        hst=$(classify_curl_rc "$cr")
        STATUS_COUNTS[$hst]=$((${STATUS_COUNTS[$hst]:-0}+1)); total=$((total+1))
        if [[ "$OUTPUT_MODE" == jsonl ]]; then
            emit_jsonl --arg type probe_result --arg method curl --arg st "$hst" --arg det "curl $proto rc=$cr" \
              --arg sn "$PROBE_NAMESPACE" --arg sp "$PROBE_POD" --arg dn "$dest_ns" --arg svc "$svc" \
              --arg ip "$dest_ip" --arg port "$dest_port" --arg dns "$dns" --argjson score "$(json_number "$score")" \
              --argjson risk "$([[ "$hst" == REACHABLE_HTTP ]] && echo true || echo false)" \
              '{type:$type,method:$method,status:$st,details:$det,source_namespace:$sn,source_pod:$sp,dest_namespace:$dn,service:$svc,dest_ip:$ip,dest_port:$port,dns:$dns,priority_score:$score,risk:$risk}'
        else
            printf "curl %-16s %-22s %-15s %-5s | %s\n" "$dest_ns" "$svc" "$dest_ip" "$dest_port" "$hst"
        fi
    fi
done <"$SAMPLES_FILE"

if [[ "$OUTPUT_MODE" == human ]]; then
    log_human ""
    log_human "Summary: $total probes from ${PROBE_NAMESPACE}/${PROBE_POD}"
    for k in "${!STATUS_COUNTS[@]}"; do log_human "  $k: ${STATUS_COUNTS[$k]}"; done
else
    emit_jsonl --arg type summary --argjson total "$total" --arg pns "$PROBE_NAMESPACE" --arg ppod "$PROBE_POD" \
      '{type:$type,total_probes:$total,probe_namespace:$pns,probe_pod:$ppod}'
fi

cleanup_probe_namespace || exit 1
phase_log "done"