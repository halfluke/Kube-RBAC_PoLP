#!/usr/bin/env bash
#
# K8s-ServiceExposureReview.sh
#
# Read-only collector for Kubernetes workload exposure via Service, Ingress, and
# (optionally) Gateway API — what is configured to be reachable outside the
# pod network. Does NOT run application CVE or DAST scanning.
#
# Methodology mapping:
#   K8S-039 — Exposed Services / Ingress: inventory LoadBalancer, NodePort,
#             Ingress hosts and LB addresses; flag risky infra names (metrics,
#             dashboards, queues). Optional curl reachability from this host.
#   K8S-038 — Step 1 exposure inventory only (svc/ingress); app vuln testing is
#             out of band (web/API testers). Not the RCE chain in step 2.
#   K8S-040 — Partial support ONLY: methodology tests auth at LB vs app/pod by
#             comparing external edge to in-cluster Service DNS. With
#             --from-pod NS/POD this script curls cluster DNS from inside a pod
#             (no CVE/image scan). Full 040 still needs manual comparison and
#             protected paths. Workbook "Pod CVE" comment is separate from this.
#   Control-plane API anonymous auth (K8S-053 / 041): use K8s-ApiAnonymousAuthReview.sh
#             (kubectl-cluster-server.txt here is metadata only).
#
# Cross-cloud:
#   | Output                               | Vanilla | GKE | EKS | AKS |
#   |--------------------------------------|---------|-----|-----|-----|
#   | Service / Ingress / Gateway export     |   Yes   | Yes | Yes | Yes |
#   | likely-public classification         |   Yes   | Yes | Yes | Yes |
#   | infra-name hints                     |   Yes   | Yes | Yes | Yes |
#   | curl Ingress / LB probes (optional)  |   Yes   | Yes | Yes | Yes |
#   | in-cluster svc DNS probes (optional) |   Yes   | Yes | Yes | Yes |
#   | Cloud LB / public IP correlation     |   N/A   | gcp | aws | az  |
#
# Cloud correlation (optional — kubectl inventory always runs):
#   GKE:  --gcp-project PROJECT_ID  (or GCP_PROJECT)
#         → gcp-forwarding-rules.txt, gcp-external-addresses.txt
#   EKS:  --aws-region REGION  (or AWS_REGION); optional --aws-eks-cluster NAME
#         → aws-elbv2-load-balancers.tsv, aws-elbv2-internet-facing.tsv
#         → aws-elbv2-cluster-tagged.json if cluster name set (ELB controller tags)
#   AKS:  --azure-resource-group RG  (or AZURE_RESOURCE_GROUP); optional
#         --azure-subscription ID, --azure-aks-cluster NAME (metadata only)
#         → azure-public-ips.json, azure-load-balancers.json
#   --skip-cloud disables all gcloud/aws/az calls regardless of flags.
#
# Requirements:
#   - kubectl (list/get svc, ingress, gateway, httproute)
#   - jq (required)
#   - curl (optional probes)
#   - gcloud / aws / az only when matching optional flags are set
#
# Quick start:
#   ./K8s-ServiceExposureReview.sh -o ~/k8s-evidence/k8s-039
#   ./K8s-ServiceExposureReview.sh -o ./out -p app- --curl-ingress-hosts
#   ./K8s-ServiceExposureReview.sh -o ./out --gcp-project PROJECT_ID
#   ./K8s-ServiceExposureReview.sh -o ./out --aws-region eu-west-1 --aws-eks-cluster CLUSTER
#   ./K8s-ServiceExposureReview.sh -o ./out --azure-resource-group RG --azure-aks-cluster CLUSTER
#   ./K8s-ServiceExposureReview.sh -o ./out --setup-probe --curl-ingress-hosts --gcp-project PROJECT
#   ./K8s-ServiceExposureReview.sh -o ./out --from-pod pt-netprobe/<pod> --in-cluster-max 15
#
# Probe pod (K8S-040 in-cluster curls) — same pattern as network_segreg_via_endpoints.sh:
#   --setup-probe     Create pt-netprobe + netshoot Deployment if missing; run in-cluster probes;
#                     delete namespace at end unless --keep-probe
#   --recreate-probe  With --setup-probe: replace existing probe Deployment
#   --keep-probe      Do not delete pt-netprobe after a successful run
#   --probe-namespace NAME   (default: pt-netprobe)
#   Or pass --from-pod NS/POD to use an existing pod (no auto cleanup).
#
# Connectivity probe scope (what is tested vs inventoried):
#   Inventory (complete in scope): all Services and Ingress in selected namespaces
#     → services-all.tsv, ingress-all.tsv (every row; candidates are a subset).
#   External from THIS host (--curl-ingress-hosts): HTTPS HEAD to every Ingress rule
#     host in cluster JSON (not capped). Proves reachability from the runner only
#     (e.g. bastion), not automatically from arbitrary Internet without a separate check.
#   External (--curl-loadbalancers): HEAD to each in-scope Service type=LoadBalancer
#     with a status ingress IP (none if no LB Services).
#   In-cluster (--setup-probe / --from-pod): curl http://<svc>.<ns>.svc.cluster.local:<port>/
#     only for services-external-candidates.tsv (LoadBalancer, NodePort, externalIPs,
#     or LB status). Default --in-cluster-max 25 — a sample in TSV row order, not all
#     candidates and not plain ClusterIP-only Services. Raise --in-cluster-max for more.
#     Root path only; not path-aligned auth vs edge — manual triage for K8S-040.
#
# Output layout (<output>/<UTC-stamp>/):
#   meta.txt, signoff.txt, run.log, errors.log
#   services-all.tsv, services-external-candidates.tsv, services-likely-public.tsv
#   ingress-all.tsv, ingress-likely-public.tsv
#   gateway-api.txt (if CRDs present)
#   infra-exposure-hints.tsv
#   curl-ingress-hosts.txt (if --curl-ingress-hosts)
#   curl-loadbalancer.txt (if --curl-loadbalancers)
#   in-cluster-service-probes.tsv (if --from-pod or --setup-probe)
#   gcp-forwarding-rules.txt, gcp-external-addresses.txt (GKE flags)
#   aws-elbv2-*.tsv / .json (EKS flags)
#   azure-public-ips.json, azure-load-balancers.json (AKS flags)
#   kubectl-cluster-server.txt
#   Tarball: <output>/k8s-service-exposure-review-<stamp>.tgz (unless --no-tar)
#
# Exit codes:
#   0 — completed (see signoff.txt)
#   1 — kubectl/jq missing or fatal error
#
# Halfluke: Kube-RBAC_PoLP alongside network_segreg_via_endpoints.sh and K8s-ApiAnonymousAuthReview.sh
#
set -u

VERSION="1.3.4"

PROBE_NAMESPACE="${PROBE_NAMESPACE:-pt-netprobe}"
PROBE_DEPLOYMENT="${PROBE_DEPLOYMENT:-netprobe}"
PROBE_IMAGE="${PROBE_IMAGE:-nicolaka/netshoot:latest}"
PROBE_LABEL_SELECTOR="app=${PROBE_DEPLOYMENT}"

OUTPUT_BASE="${OUTPUT_BASE:-./k8s-service-exposure-review}"
CREATE_TAR="${CREATE_TAR:-1}"
KUBECTL="${KUBECTL:-kubectl}"

NAMESPACE_PREFIXES=()
NAMESPACE_LIST=()
NAMESPACE_FILE=""
SCOPE_ALL_CLUSTER=1
EXCLUDE_PREFIXES=()
EXCLUDE_NAMESPACES=()

CURL_INGRESS_HOSTS=0
CURL_LOADBALANCERS=0
SKIP_GATEWAY_API=0
SKIP_CLOUD=0
GCP_PROJECT_OPT=""
AWS_REGION_OPT=""
AWS_EKS_CLUSTER_OPT=""
AZURE_RESOURCE_GROUP_OPT=""
AZURE_AKS_CLUSTER_OPT=""
AZURE_SUBSCRIPTION_OPT=""
FROM_POD=""
IN_CLUSTER_MAX=25
SETUP_PROBE=0
RECREATE_PROBE=0
KEEP_PROBE=0
CLEANUP_PROBE=0
PROBE_POD=""

CNT_ERR=0
CNT_WARN=0

usage() {
  cat <<'EOF'
Usage: K8s-ServiceExposureReview.sh [options]

Read-only exposure inventory: Services, Ingress, Gateway API (K8S-039 / 038 step 1).

Options:
  -o, --output DIR              Output base directory
  --no-tar                      Skip .tgz archive
  -n, --namespaces LIST         Comma-separated namespaces (default: entire cluster)
  -f, --namespace-file FILE     One namespace per line
  -p, --prefix PREFIX           Only namespaces with PREFIX (repeatable; disables whole-cluster)
  --exclude-prefix PREFIX       Skip namespace prefix (repeatable)
  --exclude-ns NAME             Skip namespace (repeatable)

  --curl-ingress-hosts          curl -skI https://<each Ingress rule host> from this host
  --curl-loadbalancers          curl -skI http(s)://<LoadBalancer IP> (best-effort)
  --from-pod NS/POD[:ctr]       From that pod: curl cluster DNS to external-candidate Services
  --in-cluster-max N            Cap in-cluster probes (default: 25)
  --setup-probe                 Create probe namespace+Deployment; in-cluster probes; cleanup after
  --recreate-probe              With --setup-probe: replace existing probe Deployment
  --keep-probe                  With --setup-probe: leave pt-netprobe namespace in place
  --probe-namespace NAME        Probe namespace (default: pt-netprobe)

  --gcp-project PROJECT_ID      GKE: forwarding-rules + external addresses
  --aws-region REGION           EKS: ELBv2 list in region (internet-facing table)
  --aws-eks-cluster NAME        EKS: optional ELBs tagged elbv2.k8s.aws/cluster=NAME
  --azure-resource-group RG     AKS: public IPs + load balancers in resource group
  --azure-aks-cluster NAME      AKS: recorded in meta only (correlation aid)
  --azure-subscription ID       AKS: optional az subscription (default: az account show)
  --skip-cloud                  Skip all gcloud/aws/az correlation
  --skip-gateway                Do not query Gateway API resources

  -h, --help

Environment:
  GCP_PROJECT, AWS_REGION, AWS_EKS_CLUSTER
  AZURE_RESOURCE_GROUP, AZURE_AKS_CLUSTER, AZURE_SUBSCRIPTION

Examples:
  ./K8s-ServiceExposureReview.sh -o ~/k8s-evidence/k8s-039
  ./K8s-ServiceExposureReview.sh -o ./out -p app- --curl-ingress-hosts --gcp-project my-proj
  ./K8s-ServiceExposureReview.sh -o ./out --aws-region eu-west-1 --aws-eks-cluster prod
  ./K8s-ServiceExposureReview.sh -o ./out --azure-resource-group rg-aks --azure-aks-cluster prod
  ./K8s-ServiceExposureReview.sh -o ./out -p app- --setup-probe --curl-ingress-hosts --gcp-project my-proj
  ./K8s-ServiceExposureReview.sh -o ./out --from-pod pt-netprobe/my-pod -n myapp

Note:
  K8S-040: use --setup-probe (or --from-pod) and compare with --curl-ingress-hosts manually.
  API anonymous auth (K8S-053): K8s-ApiAnonymousAuthReview.sh.
  Cloud correlation optional: GKE --gcp-project; EKS --aws-region (+ optional --aws-eks-cluster);
  AKS --azure-resource-group (+ optional --azure-aks-cluster). --skip-cloud skips all cloud CLI calls.
EOF
}

log() {
  local level="$1"
  shift
  local msg="[$(date -u +%H:%M:%S)] [$level] $*"
  echo "$msg"
  [[ -n "${RUN_LOG:-}" ]] && echo "$msg" >>"$RUN_LOG"
  case "$level" in
    ERR)  CNT_ERR=$((CNT_ERR + 1)) ;;
    WARN) CNT_WARN=$((CNT_WARN + 1)) ;;
  esac
}
log_err()  { log "ERR"  "$@"; [[ -n "${ERR_LOG:-}" ]] && echo "$*" >>"$ERR_LOG"; }
log_warn() { log "WARN" "$@"; }
log_ok()   { log "OK"   "$@"; }
log_info() { log "INFO" "$@"; }

banner_test() {
  echo ""
  echo "================================================================================"
  echo "TEST: $*"
  echo "================================================================================"
}

need_arg() {
  [[ $# -ge 2 && -n "${2:-}" ]] || { log_err "Option $1 requires a value"; usage; exit 1; }
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -o|--output) need_arg "$@"; OUTPUT_BASE="$2"; shift 2 ;;
      --no-tar) CREATE_TAR=0; shift ;;
      -n|--namespaces)
        need_arg "$@"
        SCOPE_ALL_CLUSTER=0
        IFS=',' read -r -a _ns <<<"$2"
        NAMESPACE_LIST+=("${_ns[@]}")
        shift 2
        ;;
      -f|--namespace-file) need_arg "$@"; NAMESPACE_FILE="$2"; SCOPE_ALL_CLUSTER=0; shift 2 ;;
      -p|--prefix) need_arg "$@"; SCOPE_ALL_CLUSTER=0; NAMESPACE_PREFIXES+=("$2"); shift 2 ;;
      --exclude-prefix) need_arg "$@"; EXCLUDE_PREFIXES+=("$2"); shift 2 ;;
      --exclude-ns) need_arg "$@"; EXCLUDE_NAMESPACES+=("$2"); shift 2 ;;
      --curl-ingress-hosts) CURL_INGRESS_HOSTS=1; shift ;;
      --curl-loadbalancers) CURL_LOADBALANCERS=1; shift ;;
      --from-pod) need_arg "$@"; FROM_POD="$2"; shift 2 ;;
      --in-cluster-max) need_arg "$@"; IN_CLUSTER_MAX="$2"; shift 2 ;;
      --setup-probe) SETUP_PROBE=1; shift ;;
      --recreate-probe) RECREATE_PROBE=1; SETUP_PROBE=1; shift ;;
      --keep-probe) KEEP_PROBE=1; shift ;;
      --probe-namespace) need_arg "$@"; PROBE_NAMESPACE="$2"; shift 2 ;;
      --gcp-project) need_arg "$@"; GCP_PROJECT_OPT="$2"; shift 2 ;;
      --aws-region) need_arg "$@"; AWS_REGION_OPT="$2"; shift 2 ;;
      --aws-eks-cluster) need_arg "$@"; AWS_EKS_CLUSTER_OPT="$2"; shift 2 ;;
      --azure-resource-group) need_arg "$@"; AZURE_RESOURCE_GROUP_OPT="$2"; shift 2 ;;
      --azure-aks-cluster) need_arg "$@"; AZURE_AKS_CLUSTER_OPT="$2"; shift 2 ;;
      --azure-subscription) need_arg "$@"; AZURE_SUBSCRIPTION_OPT="$2"; shift 2 ;;
      --skip-cloud) SKIP_CLOUD=1; shift ;;
      --skip-gateway) SKIP_GATEWAY_API=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) log_err "Unknown option: $1"; usage; exit 1 ;;
    esac
  done
  if [[ "$SETUP_PROBE" == "1" && "$KEEP_PROBE" == "0" ]]; then
    CLEANUP_PROBE=1
  fi
}

resolve_cloud_ids() {
  GCP_PROJECT="${GCP_PROJECT_OPT:-${GCP_PROJECT:-}}"
  AWS_REGION="${AWS_REGION_OPT:-${AWS_REGION:-}}"
  AWS_EKS_CLUSTER="${AWS_EKS_CLUSTER_OPT:-${AWS_EKS_CLUSTER:-}}"
  AZURE_RESOURCE_GROUP="${AZURE_RESOURCE_GROUP_OPT:-${AZURE_RESOURCE_GROUP:-}}"
  AZURE_AKS_CLUSTER="${AZURE_AKS_CLUSTER_OPT:-${AZURE_AKS_CLUSTER:-}}"
  AZURE_SUBSCRIPTION="${AZURE_SUBSCRIPTION_OPT:-${AZURE_SUBSCRIPTION:-}}"
}

warn_cloud_flag_hints() {
  [[ "$SKIP_CLOUD" == "1" ]] && return
  [[ -n "$AWS_EKS_CLUSTER" && -z "$AWS_REGION" ]] && \
    log_warn "--aws-eks-cluster set without --aws-region — ELB listing and tag filter skipped."
  [[ -n "$AZURE_AKS_CLUSTER" && -z "$AZURE_RESOURCE_GROUP" ]] && \
    log_warn "--azure-aks-cluster without --azure-resource-group — AKS Azure LB export skipped."
}

should_exclude_ns() {
  local ns="$1" x p
  for x in "${EXCLUDE_NAMESPACES[@]}"; do
    [[ "$ns" == "$x" ]] && return 0
  done
  for p in "${EXCLUDE_PREFIXES[@]}"; do
    [[ -n "$p" && "$ns" == "$p"* ]] && return 0
  done
  return 1
}

namespace_in_scope() {
  local ns="$1"
  should_exclude_ns "$ns" && return 1
  if [[ "$SCOPE_ALL_CLUSTER" == "1" ]]; then
    return 0
  fi
  local n p
  for n in "${NAMESPACE_LIST[@]}"; do
    [[ "$ns" == "$n" ]] && return 0
  done
  for p in "${NAMESPACE_PREFIXES[@]}"; do
    [[ -n "$p" && "$ns" == "$p"* ]] && return 0
  done
  return 1
}

discover_scope_namespaces() {
  SCOPE_NAMESPACES=()
  if [[ -n "$NAMESPACE_FILE" ]]; then
    [[ -r "$NAMESPACE_FILE" ]] || { log_err "Cannot read $NAMESPACE_FILE"; exit 1; }
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%%#*}"
      line="$(echo "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
      [[ -z "$line" ]] && continue
      namespace_in_scope "$line" && SCOPE_NAMESPACES+=("$line")
    done <"$NAMESPACE_FILE"
    return
  fi
  if [[ "$SCOPE_ALL_CLUSTER" == "1" ]]; then
    while IFS= read -r ns; do
      [[ -z "$ns" ]] && continue
      namespace_in_scope "$ns" && SCOPE_NAMESPACES+=("$ns")
    done < <("$KUBECTL" get ns -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null)
    return
  fi
  if [[ ${#NAMESPACE_LIST[@]} -gt 0 ]]; then
    local ns
    for ns in "${NAMESPACE_LIST[@]}"; do
      namespace_in_scope "$ns" && SCOPE_NAMESPACES+=("$ns")
    done
    return
  fi
  local ns
  while IFS= read -r ns; do
    [[ -z "$ns" ]] && continue
    namespace_in_scope "$ns" && SCOPE_NAMESPACES+=("$ns")
  done < <("$KUBECTL" get ns -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null)
}

need_tools() {
  command -v "$KUBECTL" >/dev/null 2>&1 || { log_err "kubectl not found"; exit 1; }
  command -v jq >/dev/null 2>&1 || { log_err "jq required"; exit 1; }
}

# RFC1918 / loopback heuristic for "likely on public Internet"
is_likely_public_ip() {
  local ip="$1"
  [[ -z "$ip" || "$ip" == "-" ]] && return 1
  [[ "$ip" =~ ^10\. ]] && return 1
  [[ "$ip" =~ ^192\.168\. ]] && return 1
  [[ "$ip" =~ ^172\.(1[6-9]|2[0-9]|3[0-1])\. ]] && return 1
  [[ "$ip" =~ ^127\. ]] && return 1
  return 0
}

collect_cluster_server() {
  banner_test "Kubernetes API server URL (metadata only — not exposure testing)"
  "$KUBECTL" config view --minify -o jsonpath='{.clusters[0].cluster.server}{"\n"}' \
    >"$OUT_DIR/kubectl-cluster-server.txt" 2>>"$ERR_LOG" || true
  log_info "API server URL recorded (anonymous API auth: K8s-ApiAnonymousAuthReview.sh)"
  log_ok "kubectl-cluster-server.txt"
}

collect_services() {
  banner_test "Export all Services in scope"
  log_info "Performing: kubectl get svc -A -o json"
  "$KUBECTL" get svc -A -o json >"$OUT_DIR/services-all.json" 2>>"$ERR_LOG" || {
    log_err "kubectl get svc failed"
    return 1
  }

  local ns_json
  ns_json="$(printf '%s\n' "${SCOPE_NAMESPACES[@]}" | jq -R . | jq -s .)"

  {
    printf '%s\n' 'namespace' 'name' 'type' 'cluster_ip' 'external_ips' 'lb_ingress' 'ports' 'cluster_dns' 'internal_lb_annotation' 'infra_hint' |
      paste -s -d $'\t' -
    jq -r --argjson nslist "$ns_json" '
      .items[] | select(.metadata.namespace as $n | $nslist | index($n)) |
      (.spec.type // "ClusterIP") as $t |
      (.spec.clusterIP // "-") as $cip |
      ((.spec.externalIPs // []) | join(",")) as $eip |
      ((.status.loadBalancer.ingress // []) |
        map(.ip // .hostname // "") | join(",")) as $lb |
      ((.spec.ports // []) | map("\(.port):\(.protocol)") | join(";")) as $ports |
      "\(.metadata.namespace)\t\(.metadata.name)\t\($t)\t\($cip)\t\($eip)\t\($lb)\t\($ports)\t\(.metadata.name).\(.metadata.namespace).svc.cluster.local\t\(.metadata.annotations["networking.gke.io/load-balancer-type"] // "-")\t-"
    ' "$OUT_DIR/services-all.json"
  } >"$OUT_DIR/services-all.tsv"

  {
    printf '%s\n' 'namespace' 'name' 'type' 'cluster_ip' 'external_ips' 'lb_ingress' 'ports' 'cluster_dns' 'internal_lb_annotation' 'infra_hint' |
      paste -s -d $'\t' -
    jq -r --argjson nslist "$ns_json" '
      .items[] | select(.metadata.namespace as $n | $nslist | index($n)) |
      select(
        (.spec.type == "LoadBalancer") or (.spec.type == "NodePort") or
        ((.spec.externalIPs // []) | length > 0) or
        ((.status.loadBalancer.ingress // []) | length > 0)
      ) |
      (.spec.type // "ClusterIP") as $t |
      ((.spec.externalIPs // []) | join(",")) as $eip |
      ((.status.loadBalancer.ingress // []) |
        map(.ip // .hostname // "") | join(",")) as $lb |
      ((.spec.ports // []) | map("\(.port)") | join(";")) as $ports |
      "\(.metadata.namespace)\t\(.metadata.name)\t\($t)\t\(.spec.clusterIP // "-")\t\($eip)\t\($lb)\t\($ports)\t\(.metadata.name).\(.metadata.namespace).svc.cluster.local\t\(.metadata.annotations["networking.gke.io/load-balancer-type"] // "-")\t-"
    ' "$OUT_DIR/services-all.json"
  } >"$OUT_DIR/services-external-candidates.tsv"

  log_ok "services-all.tsv and services-external-candidates.tsv"
}

annotate_infra_hints() {
  banner_test "Flag infra-style Service names (K8S-039 hints)"
  local pattern='dashboard|metrics|prometheus|grafana|alertmanager|kube-state|theia|kubernetes-dashboard|kafka|rabbitmq|redis|mongo|elastic|kibana|zipkin|jaeger|debug|admin|mgmt|management'
  {
    echo -e "source\tnamespace\tname\tdetail"
    awk -F'\t' -v pat="$pattern" 'NR>1 {
      n=tolower($2); if (n ~ pat) print "service\t"$1"\t"$2"\tname matches infra pattern"
    }' "$OUT_DIR/services-external-candidates.tsv"
    if [[ -f "$OUT_DIR/ingress-all.tsv" ]]; then
      awk -F'\t' -v pat="$pattern" 'NR>1 {
        h=tolower($4); ing=tolower($2);
        if (h ~ pat || ing ~ pat) print "ingress\t"$1"\t"$2"\thost or name matches infra pattern"
      }' "$OUT_DIR/ingress-all.tsv"
    fi
  } >"$OUT_DIR/infra-exposure-hints.tsv"
  local n
  n="$(($(wc -l <"$OUT_DIR/infra-exposure-hints.tsv") - 1))"
  log_ok "infra-exposure-hints.tsv ($n hint rows)"
}

classify_likely_public() {
  banner_test "Classify likely Internet-facing configuration"
  {
    echo -e "namespace\tname\ttype\taddress\treason"
    awk -F'\t' 'NR>1 {
      lb=$6; typ=$3; intern=$9;
      if (intern == "Internal") { print $1"\t"$2"\t"$3"\t"lb"\tGKE internal LoadBalancer annotation"; next }
      if (typ == "LoadBalancer" && lb != "" && lb != "-") { print $1"\t"$2"\t"$3"\t"lb"\tLoadBalancer ingress assigned"; next }
      if (typ == "NodePort") { print $1"\t"$2"\t"$3"\t-\tNodePort (VPC/node reachable; Internet only if node has public IP + FW)"; next }
    }' "$OUT_DIR/services-external-candidates.tsv"
  } >"$OUT_DIR/services-likely-public.tsv"

  if [[ -f "$OUT_DIR/ingress-all.tsv" ]]; then
    {
      echo -e "namespace\tname\thosts\tlb_address\treason"
      awk -F'\t' 'NR>1 {
        print $1"\t"$2"\t"$4"\t"$6"\tIngress front-end (verify DNS and GCP/AWS LB is EXTERNAL)"
      }' "$OUT_DIR/ingress-all.tsv"
    } >"$OUT_DIR/ingress-likely-public.tsv"
    log_ok "ingress-likely-public.tsv"
  fi
  log_ok "services-likely-public.tsv"
}

collect_ingresses() {
  banner_test "Export Ingress resources in scope"
  log_info "Performing: kubectl get ingress -A -o json"
  "$KUBECTL" get ingress -A -o json >"$OUT_DIR/ingress-all.json" 2>>"$ERR_LOG" || {
    log_warn "kubectl get ingress failed (empty cluster?)"
    echo -e "namespace\tname\tingress_class\thosts\ttls_hosts\tlb_address\tbackend_services" >"$OUT_DIR/ingress-all.tsv"
    return
  }
  local ns_json
  ns_json="$(printf '%s\n' "${SCOPE_NAMESPACES[@]}" | jq -R . | jq -s .)"

  {
    printf '%s\n' 'namespace' 'name' 'ingress_class' 'hosts' 'tls_hosts' 'lb_address' 'backend_services' |
      paste -s -d $'\t' -
    jq -r --argjson nslist "$ns_json" '
      .items[] | select(.metadata.namespace as $n | $nslist | index($n)) |
      ([.spec.rules[]?.host? | select(length > 0)] | unique | join(",")) as $hosts |
      ([.spec.tls[]?.hosts[]?] | unique | join(",")) as $tls |
      ((.status.loadBalancer.ingress // []) | map(.ip // .hostname // "") | join(",")) as $lb |
      ([.spec.rules[]?.http.paths[]?.backend.service.name?] | unique | join(",")) as $backs |
      "\(.metadata.namespace)\t\(.metadata.name)\t\(.spec.ingressClassName // .metadata.annotations["kubernetes.io/ingress.class"] // "-")\t\($hosts)\t\($tls)\t\($lb)\t\($backs)"
    ' "$OUT_DIR/ingress-all.json"
  } >"$OUT_DIR/ingress-all.tsv" 2>>"$ERR_LOG" || {
    log_warn "ingress jq flatten failed — writing simplified table"
    "$KUBECTL" get ingress -A -o wide >"$OUT_DIR/ingress-all-wide.txt" 2>>"$ERR_LOG" || true
  }
  log_ok "ingress-all.tsv"
}

collect_gateway_api() {
  [[ "$SKIP_GATEWAY_API" == "1" ]] && {
    log_info "Skipping Gateway API (--skip-gateway)"
    return
  }
  banner_test "Gateway API (optional CRDs)"
  if "$KUBECTL" get crd gateways.gateway.networking.k8s.io >/dev/null 2>&1; then
    log_info "Performing: kubectl get gateway,httproute -A"
    {
      echo "=== gateways ==="
      "$KUBECTL" get gateway -A -o wide 2>>"$ERR_LOG" || true
      echo "=== httproutes ==="
      "$KUBECTL" get httproute -A -o wide 2>>"$ERR_LOG" || true
    } >"$OUT_DIR/gateway-api.txt"
    log_ok "gateway-api.txt"
  else
    log_info "Gateway API CRDs not installed — skip"
    echo "Gateway API CRDs not present" >"$OUT_DIR/gateway-api.txt"
  fi
}

curl_ingress_hosts() {
  [[ "$CURL_INGRESS_HOSTS" == "1" ]] || return
  command -v curl >/dev/null 2>&1 || { log_warn "curl missing — skip --curl-ingress-hosts"; return; }
  banner_test "Reachability probe: HTTPS HEAD to Ingress hosts (from this host)"
  [[ -f "$OUT_DIR/ingress-all.json" ]] || return
  : >"$OUT_DIR/curl-ingress-hosts.txt"
  local hosts
  hosts="$(jq -r '[.items[].spec.rules[]?.host? | select(length>0)] | unique | .[]' "$OUT_DIR/ingress-all.json" 2>/dev/null)"
  local h code
  while IFS= read -r h; do
    [[ -z "$h" ]] && continue
    log_info "Performing: curl -skI https://${h}/"
    code="$(curl -skI -o /dev/null -w '%{http_code}' --connect-timeout 8 "https://${h}/" 2>>"$ERR_LOG" </dev/null || true)"
    [[ "$code" =~ ^[0-9]{3}$ ]] || code="000"
    echo "https://${h}/ -> HTTP ${code}" | tee -a "$OUT_DIR/curl-ingress-hosts.txt"
  done <<<"$hosts"
  log_ok "curl-ingress-hosts.txt"
}

curl_loadbalancers() {
  [[ "$CURL_LOADBALANCERS" == "1" ]] || return
  command -v curl >/dev/null 2>&1 || { log_warn "curl missing — skip --curl-loadbalancers"; return; }
  banner_test "Reachability probe: LoadBalancer IPs (best-effort HTTP)"
  : >"$OUT_DIR/curl-loadbalancer.txt"
  awk -F'\t' 'NR>1 && $3=="LoadBalancer" && $6!="-" && $6!="" {
    split($6, a, ","); print $1"\t"$2"\t"a[1]
  }' "$OUT_DIR/services-external-candidates.tsv" | while IFS=$'\t' read -r ns name ip; do
    [[ -z "$ip" ]] && continue
    log_info "Performing: curl -skI http://${ip}/ (${ns}/${name})"
    code="$(curl -skI -o /dev/null -w '%{http_code}' --connect-timeout 8 "http://${ip}/" 2>>"$ERR_LOG" </dev/null || true)"
    [[ "$code" =~ ^[0-9]{3}$ ]] || code="000"
    echo "${ns}/${name} http://${ip}/ -> HTTP ${code}" | tee -a "$OUT_DIR/curl-loadbalancer.txt"
  done
  log_ok "curl-loadbalancer.txt"
}

ensure_probe_namespace() {
  if "$KUBECTL" get namespace "${PROBE_NAMESPACE}" >/dev/null 2>&1; then
    log_info "Probe namespace ${PROBE_NAMESPACE} already exists"
    return 0
  fi
  log_info "Creating namespace ${PROBE_NAMESPACE}"
  "$KUBECTL" create namespace "${PROBE_NAMESPACE}" >>"$RUN_LOG" 2>>"$ERR_LOG" || {
    log_err "kubectl create namespace ${PROBE_NAMESPACE} failed"
    exit 1
  }
}

label_probe_namespace_psa() {
  "$KUBECTL" label namespace "${PROBE_NAMESPACE}" \
    pod-security.kubernetes.io/enforce=baseline \
    pod-security.kubernetes.io/audit=baseline \
    pod-security.kubernetes.io/warn=baseline \
    --overwrite >>"$RUN_LOG" 2>>"$ERR_LOG" || \
    log_warn "Could not set PSA baseline labels on ${PROBE_NAMESPACE} (continuing)"
}

apply_probe_deployment() {
  log_info "Applying Deployment ${PROBE_DEPLOYMENT} in ${PROBE_NAMESPACE} (${PROBE_IMAGE})"
  if ! "$KUBECTL" apply -f - >>"$RUN_LOG" 2>>"$ERR_LOG" <<EOF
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
    log_err "kubectl apply Deployment ${PROBE_NAMESPACE}/${PROBE_DEPLOYMENT} failed"
    exit 1
  fi
}

delete_probe_workload() {
  "$KUBECTL" delete deployment "${PROBE_DEPLOYMENT}" -n "${PROBE_NAMESPACE}" --ignore-not-found --wait=false \
    >>"$RUN_LOG" 2>>"$ERR_LOG" || true
  "$KUBECTL" delete pod netprobe -n "${PROBE_NAMESPACE}" --ignore-not-found --wait=false \
    >>"$RUN_LOG" 2>>"$ERR_LOG" || true
  local i
  for i in 1 2 3 4 5 6 7 8 9 10; do
    "$KUBECTL" get deployment "${PROBE_DEPLOYMENT}" -n "${PROBE_NAMESPACE}" >/dev/null 2>&1 || return 0
    sleep 2
  done
  log_warn "Deployment ${PROBE_DEPLOYMENT} still present after delete; apply may retry"
}

wait_probe_ready() {
  local deadline=$((SECONDS + 180))
  while [[ $SECONDS -lt $deadline ]]; do
    local n
    n="$("$KUBECTL" get pods -n "${PROBE_NAMESPACE}" -l "${PROBE_LABEL_SELECTOR}" -o json 2>/dev/null | jq -r '
      [.items[]? | select(.status.phase=="Running")
       | select([.status.conditions[]? | select(.type=="Ready" and .status=="True")] | length > 0)] | length' 2>/dev/null || echo 0)"
    [[ "${n:-0}" -ge 1 ]] && return 0
    sleep 5
  done
  log_err "No Ready probe pod in ${PROBE_NAMESPACE} within 180s"
  "$KUBECTL" get events -n "${PROBE_NAMESPACE}" --sort-by=.lastTimestamp 2>>"$ERR_LOG" | tail -8 >>"$ERR_LOG" || true
  exit 1
}

resolve_probe_pod() {
  local pod
  pod="$("$KUBECTL" get pods -n "${PROBE_NAMESPACE}" -l "${PROBE_LABEL_SELECTOR}" -o json 2>/dev/null | jq -r '
    [.items[] | select(.status.phase=="Running")
     | select([.status.conditions[]? | select(.type=="Ready" and .status=="True")] | length > 0)
     | .metadata.name] | first // empty')"
  if [[ -z "$pod" ]] && "$KUBECTL" get pod netprobe -n "${PROBE_NAMESPACE}" >/dev/null 2>&1; then
    local phase
    phase="$("$KUBECTL" get pod netprobe -n "${PROBE_NAMESPACE}" -o jsonpath='{.status.phase}' 2>/dev/null || true)"
    [[ "$phase" == "Running" ]] && pod=netprobe
  fi
  printf '%s' "$pod"
}

probe_pod_has_curl() {
  "$KUBECTL" exec -n "$1" "$2" -c netshoot -- sh -c 'command -v curl >/dev/null' \
    >>"$RUN_LOG" 2>>"$ERR_LOG"
}

setup_probe_for_incluster() {
  [[ "$SETUP_PROBE" == "1" ]] || return 0
  banner_test "Setup probe pod for in-cluster Service DNS probes (--setup-probe)"
  ensure_probe_namespace
  label_probe_namespace_psa
  if [[ "$RECREATE_PROBE" == "1" ]]; then
    delete_probe_workload
    apply_probe_deployment
  elif ! "$KUBECTL" get deployment "${PROBE_DEPLOYMENT}" -n "${PROBE_NAMESPACE}" >/dev/null 2>&1; then
    apply_probe_deployment
  else
    log_info "Deployment ${PROBE_NAMESPACE}/${PROBE_DEPLOYMENT} already present (use --recreate-probe to replace)"
  fi
  wait_probe_ready
  PROBE_POD="$(resolve_probe_pod)"
  [[ -n "$PROBE_POD" ]] || { log_err "Cannot resolve probe pod name"; exit 1; }
  probe_pod_has_curl "${PROBE_NAMESPACE}" "${PROBE_POD}" || {
    log_err "Probe ${PROBE_NAMESPACE}/${PROBE_POD} needs curl (or exec denied)"
    exit 1
  }
  FROM_POD="${PROBE_NAMESPACE}/${PROBE_POD}"
  log_ok "Using probe pod ${FROM_POD} for in-cluster probes"
}

PROBE_CLEANED=0
cleanup_probe_namespace() {
  [[ "$CLEANUP_PROBE" == "1" ]] || return 0
  [[ "$PROBE_CLEANED" == "1" ]] && return 0
  PROBE_CLEANED=1
  if ! "$KUBECTL" get namespace "${PROBE_NAMESPACE}" >/dev/null 2>&1; then
    log_info "Probe cleanup: namespace ${PROBE_NAMESPACE} already absent"
    return 0
  fi
  banner_test "Cleanup probe pod + namespace (--setup-probe, not --keep-probe)"
  local pods
  pods="$("$KUBECTL" get pods -n "${PROBE_NAMESPACE}" -o jsonpath='{range .items[*]}{.metadata.name}{" "}{end}' 2>/dev/null || true)"
  log_info "Probe resources before delete: namespace=${PROBE_NAMESPACE} deployment=${PROBE_DEPLOYMENT} pod(s)=${pods:-none}"
  log_info "Performing: kubectl delete namespace ${PROBE_NAMESPACE} (removes Deployment ${PROBE_DEPLOYMENT} and pod(s))"
  "$KUBECTL" delete namespace "${PROBE_NAMESPACE}" --ignore-not-found --wait=false >>"$RUN_LOG" 2>>"$ERR_LOG" || {
    log_warn "Failed to delete namespace ${PROBE_NAMESPACE} (check RBAC) — remove manually: kubectl delete ns ${PROBE_NAMESPACE}"
    return 1
  }
  log_ok "Delete requested for namespace ${PROBE_NAMESPACE} (deployment ${PROBE_DEPLOYMENT}, pod(s): ${pods:-none})"
  local i
  for i in $(seq 1 30); do
    if ! "$KUBECTL" get namespace "${PROBE_NAMESPACE}" >/dev/null 2>&1; then
      log_ok "Verified: namespace ${PROBE_NAMESPACE} and its pod(s) are gone"
      return 0
    fi
    sleep 3
  done
  log_warn "Namespace ${PROBE_NAMESPACE} still Terminating after 90s — verify: kubectl get ns ${PROBE_NAMESPACE}"
  return 1
}

in_cluster_probes() {
  [[ -n "$FROM_POD" ]] || return
  banner_test "In-cluster Service DNS probes (K8S-040 comparison aid)"
  local ns pod ctr kubectl_exec=()
  if [[ "$FROM_POD" != */* ]]; then
    log_err "--from-pod must be NAMESPACE/POD or NAMESPACE/POD:container"
    return
  fi
  ns="${FROM_POD%%/*}"
  local rest="${FROM_POD#*/}"
  if [[ "$rest" == *:* ]]; then
    pod="${rest%%:*}"
    ctr="${rest#*:}"
  else
    pod="$rest"
    ctr=""
  fi
  kubectl_exec=("$KUBECTL" exec -n "$ns" "$pod")
  if [[ -n "$ctr" ]]; then
    kubectl_exec+=(-c "$ctr")
  elif [[ "$ns" == "$PROBE_NAMESPACE" ]]; then
    kubectl_exec+=(-c netshoot)
  fi

  {
    echo -e "namespace\tservice\tport\tcluster_url\thttp_code\tnote"
  } >"$OUT_DIR/in-cluster-service-probes.tsv"
  local count=0 sns sname ports dns port url code
  while IFS=$'\t' read -r sns sname ports dns; do
    [[ "$count" -ge "$IN_CLUSTER_MAX" ]] && break
    port="${ports%%;*}"
    port="${port%%:*}"
    [[ -z "$port" || "$port" == "-" ]] && continue
    url="http://${dns}:${port}/"
    log_info "Performing: kubectl exec ${ns}/${pod} curl -s -o /dev/null -w %{http_code} ${url}"
    code="$("${kubectl_exec[@]}" -- curl -s -o /dev/null -w '%{http_code}' --connect-timeout 5 "$url" 2>>"$ERR_LOG" </dev/null || true)"
    [[ "$code" =~ ^[0-9]{3}$ ]] || code="000"
    echo -e "${sns}\t${sname}\t${port}\t${url}\t${code}\tin-cluster (compare with external edge auth)" \
      >>"$OUT_DIR/in-cluster-service-probes.tsv"
    count=$((count + 1))
  done < <(awk -F'\t' 'NR>1 {print $1"\t"$2"\t"$7"\t"$8}' "$OUT_DIR/services-external-candidates.tsv")
  log_ok "in-cluster-service-probes.tsv (max ${IN_CLUSTER_MAX}; compare with Ingress curl for K8S-040)"
}

gcp_correlation() {
  local proj="$GCP_PROJECT"
  [[ -z "$proj" ]] && {
    log_info "GCP correlation skipped (set --gcp-project or GCP_PROJECT)"
    return
  }
  command -v gcloud >/dev/null 2>&1 || { log_warn "gcloud missing — skip GCP lists"; return; }
  banner_test "GCP forwarding rules and external addresses (correlate with Ingress/LB)"
  log_info "Performing: gcloud compute forwarding-rules list"
  gcloud compute forwarding-rules list --project="$proj" >"$OUT_DIR/gcp-forwarding-rules.txt" 2>>"$ERR_LOG" || log_warn "forwarding-rules list failed"
  log_info "Performing: gcloud compute addresses list (EXTERNAL)"
  gcloud compute addresses list --project="$proj" --filter="addressType=EXTERNAL" \
    >"$OUT_DIR/gcp-external-addresses.txt" 2>>"$ERR_LOG" || log_warn "addresses list failed"
  log_ok "gcp-forwarding-rules.txt, gcp-external-addresses.txt"
}

eks_correlation() {
  [[ -n "$AWS_REGION" ]] || {
    log_info "AWS/EKS ELB correlation skipped (set --aws-region or AWS_REGION)"
    return
  }
  command -v aws >/dev/null 2>&1 || { log_warn "aws CLI missing — skip EKS ELB list"; return; }
  banner_test "AWS ELBv2 load balancers (correlate with Ingress/Service LB)"
  local raw="$OUT_DIR/aws-elbv2-load-balancers.raw.json"
  log_info "Performing: aws elbv2 describe-load-balancers --region ${AWS_REGION}"
  if ! aws elbv2 describe-load-balancers --region "$AWS_REGION" >"$raw" 2>>"$ERR_LOG"; then
    log_warn "aws elbv2 describe-load-balancers failed"
    return
  fi
  {
    echo -e "name\tdns_name\tscheme\ttype"
    jq -r '.LoadBalancers[] | [.LoadBalancerName, .DNSName, .Scheme, .Type] | @tsv' "$raw"
  } >"$OUT_DIR/aws-elbv2-load-balancers.tsv"
  {
    echo -e "name\tdns_name\ttype"
    jq -r '.LoadBalancers[] | select(.Scheme=="internet-facing") | [.LoadBalancerName, .DNSName, .Type] | @tsv' "$raw"
  } >"$OUT_DIR/aws-elbv2-internet-facing.tsv"
  log_ok "aws-elbv2-load-balancers.tsv, aws-elbv2-internet-facing.tsv"
  if [[ -n "$AWS_EKS_CLUSTER" ]]; then
    log_info "Performing: aws resourcegroupstaggingapi (elbv2.k8s.aws/cluster=${AWS_EKS_CLUSTER})"
    if aws resourcegroupstaggingapi get-resources --region "$AWS_REGION" \
      --resource-type-filters elasticloadbalancing:loadbalancer \
      --tag-filters "Key=elbv2.k8s.aws/cluster,Values=${AWS_EKS_CLUSTER}" \
      >"$OUT_DIR/aws-elbv2-cluster-tagged.json" 2>>"$ERR_LOG"; then
      log_ok "aws-elbv2-cluster-tagged.json"
    else
      log_warn "resourcegroupstaggingapi failed (IAM?); use full ELB list + Ingress DNS match"
    fi
  fi
  rm -f "$raw"
}

aks_correlation() {
  [[ -n "$AZURE_RESOURCE_GROUP" ]] || {
    log_info "AKS Azure LB correlation skipped (set --azure-resource-group or AZURE_RESOURCE_GROUP)"
    return
  }
  command -v az >/dev/null 2>&1 || { log_warn "az CLI missing — skip AKS network lists"; return; }
  banner_test "Azure public IPs and load balancers (correlate with Ingress/Service)"
  local sub_args=()
  [[ -n "$AZURE_SUBSCRIPTION" ]] && sub_args=(--subscription "$AZURE_SUBSCRIPTION")
  log_info "Performing: az network public-ip list -g ${AZURE_RESOURCE_GROUP}"
  az network public-ip list "${sub_args[@]}" -g "$AZURE_RESOURCE_GROUP" -o json \
    >"$OUT_DIR/azure-public-ips.json" 2>>"$ERR_LOG" || log_warn "az network public-ip list failed"
  log_info "Performing: az network lb list -g ${AZURE_RESOURCE_GROUP}"
  az network lb list "${sub_args[@]}" -g "$AZURE_RESOURCE_GROUP" -o json \
    >"$OUT_DIR/azure-load-balancers.json" 2>>"$ERR_LOG" || log_warn "az network lb list failed"
  log_ok "azure-public-ips.json, azure-load-balancers.json"
  [[ -n "$AZURE_AKS_CLUSTER" ]] && log_info "AKS cluster name for correlation: ${AZURE_AKS_CLUSTER} (match frontend IPs to kubectl Ingress)"
}

cloud_correlation() {
  [[ "$SKIP_CLOUD" == "1" ]] && {
    log_info "Cloud correlation skipped (--skip-cloud)"
    return
  }
  gcp_correlation
  eks_correlation
  aks_correlation
}

write_signoff() {
  local cand lb ing
  cand="$(awk 'NR>1' "$OUT_DIR/services-external-candidates.tsv" 2>/dev/null | wc -l | tr -d ' ')"
  ing="$(awk 'NR>1' "$OUT_DIR/ingress-all.tsv" 2>/dev/null | wc -l | tr -d ' ')"
  cat >"$OUT_DIR/signoff.txt" <<EOF
K8s-ServiceExposureReview.sh v${VERSION}
Methodology: K8S-039 (primary); K8S-038 step 1 inventory; K8S-040 optional in-cluster probes
UTC stamp: ${STAMP}

Scope: ${#SCOPE_NAMESPACES[@]} namespace(s) (see meta.txt)
External-candidate Services: ${cand}
Ingress rows: ${ing}

Artifacts:
  services-external-candidates.tsv, services-likely-public.tsv
  ingress-all.tsv, ingress-likely-public.tsv
  infra-exposure-hints.tsv
  curl-ingress-hosts.txt (if --curl-ingress-hosts)
  in-cluster-service-probes.tsv (if --from-pod or --setup-probe)
  gcp-* / aws-elbv2-* / azure-*.json (per cloud flags; see meta.txt)

Triage:
  - Ingress with public LB IP + customer DNS = expected app exposure (not automatic vuln).
  - NodePort on private GKE nodes = usually NOT direct Internet exposure.
  - Flag infra-exposure-hints.tsv for dashboards/metrics exposed via LB/Ingress.
  - K8S-040: compare curl-ingress-hosts vs in-cluster-service-probes (auth only at edge).
  - API anonymous auth (K8S-053): K8s-ApiAnonymousAuthReview.sh.

Warnings: ${CNT_WARN}  Errors: ${CNT_ERR}
EOF
  log_ok "signoff.txt"
}

main() {
  parse_args "$@"
  resolve_cloud_ids
  need_tools
  # Always remove pt-netprobe on abort/error/Ctrl-C (when created via --setup-probe, not --keep-probe)
  trap 'cleanup_probe_namespace || true' EXIT
  trap 'exit 130' INT TERM

  STAMP="$(date -u +%Y%m%d-%H%M%S)"
  OUT_DIR="${OUTPUT_BASE%/}/${STAMP}"
  mkdir -p "$OUT_DIR"
  RUN_LOG="$OUT_DIR/run.log"
  ERR_LOG="$OUT_DIR/errors.log"
  : >"$ERR_LOG"

  banner_test "Initialize run"
  log_info "K8s-ServiceExposureReview.sh v${VERSION} → $OUT_DIR"
  warn_cloud_flag_hints

  discover_scope_namespaces
  log_info "Namespace scope: ${#SCOPE_NAMESPACES[@]} namespace(s)"

  {
    echo "version=$VERSION"
    echo "stamp=$STAMP"
    echo "scope_all_cluster=$SCOPE_ALL_CLUSTER"
    echo "namespace_count=${#SCOPE_NAMESPACES[@]}"
    echo "curl_ingress_hosts=$CURL_INGRESS_HOSTS"
    echo "curl_loadbalancers=$CURL_LOADBALANCERS"
    echo "from_pod=$FROM_POD"
    echo "setup_probe=$SETUP_PROBE"
    echo "keep_probe=$KEEP_PROBE"
    echo "probe_namespace=$PROBE_NAMESPACE"
    echo "probe_pod=$PROBE_POD"
    echo "skip_cloud=$SKIP_CLOUD"
    echo "gcp_project=$GCP_PROJECT"
    echo "aws_region=$AWS_REGION"
    echo "aws_eks_cluster=$AWS_EKS_CLUSTER"
    echo "azure_resource_group=$AZURE_RESOURCE_GROUP"
    echo "azure_aks_cluster=$AZURE_AKS_CLUSTER"
    echo "azure_subscription=$AZURE_SUBSCRIPTION"
  } >"$OUT_DIR/meta.txt"
  printf '%s\n' "${SCOPE_NAMESPACES[@]}" >"$OUT_DIR/scope-namespaces.txt"

  collect_cluster_server
  collect_services
  collect_ingresses
  annotate_infra_hints
  classify_likely_public
  collect_gateway_api
  curl_ingress_hosts
  curl_loadbalancers
  setup_probe_for_incluster
  in_cluster_probes
  cleanup_probe_namespace || true
  [[ -n "$PROBE_POD" ]] && echo "probe_pod=$PROBE_POD" >>"$OUT_DIR/meta.txt"
  cloud_correlation
  write_signoff

  if [[ "$CREATE_TAR" == "1" ]]; then
    banner_test "Create evidence archive"
    local tgz="${OUTPUT_BASE%/}/k8s-service-exposure-review-${STAMP}.tgz"
    tar -C "${OUTPUT_BASE%/}" -czf "$tgz" "$(basename "$OUT_DIR")" && log_ok "Archive: $tgz"
  fi

  [[ "$CNT_ERR" -gt 0 ]] && exit 1
  exit 0
}

main "$@"