#!/usr/bin/env bash
#
# K8s-ApiAnonymousAuthReview.sh
#
# Read-only collector for Kubernetes API anonymous / unauthenticated access posture
# and related RBAC (methodology K8S-053). Works on any cluster reachable from the
# runner via HTTPS (private or public API URL).
#
# Cross-cloud usability:
#   | Check / output                         | Any K8s | GKE | EKS | AKS |
#   |----------------------------------------|---------|-----|-----|-----|
#   | Unauthenticated HTTPS API path probes  |   Yes   | Yes | Yes | Yes |
#   | RBAC bindings for system:anonymous     |   Yes   | Yes | Yes | Yes |
#   | RBAC bindings for system:unauthenticated | Yes   | Yes | Yes | Yes |
#   | Authenticated contrast (kubectl --raw) |   Yes*  | Yes | Yes | Yes |
#   | kubectl auth whoami (redacted)           |   Yes*  | Yes | Yes | Yes |
#   | Cloud control-plane auth surface slice |   N/A   | gcloud | aws | az |
#   * Requires working kubectl credentials and API reachability from this host.
#
# Methodology mapping:
#   K8S-053 — Weak Kubernetes API configuration (authentication): anonymous access
#             disabled or limited to non-sensitive discovery; curl without credentials;
#             RBAC must not grant cluster data to system:anonymous / overly broad
#             system:unauthenticated bindings beyond defaults (e.g. public-info-viewer).
#   K8S-055 — Static token file on API server (--token-auth-file): NOT covered here
#             (master manifest review on self-managed clusters).
#   For legacy SA tokens, kubeconfig static tokens/certs, and OIDC/exec posture use:
#             K8s-AuthTokenReview.sh (K8S-022 / K8S-054 / K8S-056).
#   For Service/Ingress/Gateway exposure inventory (K8S-039, 038 step 1) use:
#             K8s-ServiceExposureReview.sh.
#   K8S-041 — reuse this bundle for anonymous API / endpoint exposure; CP CVE scan is
#             out of scope on managed GKE.
#
# Managed clouds (GKE/EKS/AKS):
#   --anonymous-auth and other kube-apiserver static flags are usually not visible.
#   This script relies on behavioural probes + cloud describe slices + RBAC export.
#
# Cloud flags (IMPORTANT — read before --gcp-full-describe / --aws-full-describe):
#   Cloud describe is OPTIONAL. Without cloud flags you still get curl probes + RBAC
#   (+ authenticated kubectl contrast) — enough for most K8S-053 sign-offs.
#
#   GKE slice (cloud-auth-surface.yaml) requires ALL THREE together (flags or env):
#     --gcp-cluster NAME  --gcp-location REGION_OR_ZONE  --gcp-project PROJECT_ID
#     (or GCP_CLUSTER, GCP_LOCATION, GCP_PROJECT)
#   If any one is missing, GKE describe is SKIPPED and you will see a WARN (not an error).
#
#   --gcp-full-describe does NOTHING unless the GKE trio above is complete: it only adds
#   gke-cluster-describe-full.yaml after the slim auth-surface describe succeeds.
#
#   EKS: --aws-eks-cluster + --aws-region together; --aws-full-describe needs both.
#   AKS: --azure-aks-cluster + --azure-resource-group together.
#   --skip-cloud disables every gcloud/aws/az call regardless of flags.
#
# Requirements:
#   - curl (HTTPS probes)
#   - kubectl (RBAC listing; optional authenticated contrast / whoami)
#   - jq recommended (RBAC JSON filter, whoami redaction, cloud JSON slimming)
#   - gcloud / aws / az only when matching optional flags are set
#
# Quick start:
#   chmod +x K8s-ApiAnonymousAuthReview.sh
#   ./K8s-ApiAnonymousAuthReview.sh -o ~/k8s-evidence/k8s-053
#   API_HOST=10.0.0.5 ./K8s-ApiAnonymousAuthReview.sh -o ./out --skip-cloud
#   ./K8s-ApiAnonymousAuthReview.sh -o ./out \
#       --gcp-cluster CLUSTER --gcp-location REGION_OR_ZONE --gcp-project PROJECT_ID
#   ./K8s-ApiAnonymousAuthReview.sh -o ./out \
#       --gcp-cluster CLUSTER --gcp-location REGION_OR_ZONE --gcp-project PROJECT_ID \
#       --gcp-full-describe
#   ./K8s-ApiAnonymousAuthReview.sh -o ./out \
#       --aws-eks-cluster CLUSTER --aws-region eu-west-1
#   ./K8s-ApiAnonymousAuthReview.sh -o ./out \
#       --azure-aks-cluster CLUSTER --azure-resource-group RG [--azure-subscription ID]
#
# API host resolution (first match wins unless --api-host set):
#   1) --api-host / API_HOST environment variable (hostname or host:port)
#   2) Host from minified kubectl cluster.server URL (current context)
#
# Output layout:
#   <output>/<UTC-stamp>/
#     meta.txt, signoff.txt, run.log, errors.log
#     api-unauthenticated-probes.txt
#     response-bodies/          (selected unauthenticated bodies)
#     rbac-anonymous-bindings.txt
#     kubectl-version.yaml      (unless --skip-authenticated)
#     kubectl-auth-whoami-redacted.json, kubectl-auth-whoami-summary.txt
#     version-authenticated.json, namespaces-authenticated-head.txt
#     cloud-auth-surface.yaml | eks-auth-surface.json | aks-auth-surface.json
#     gke-cluster-describe-full.yaml (only with --gcp-full-describe)
#   Tarball: <output>/k8s-api-anonymous-auth-review-<stamp>.tgz (unless --no-tar)
#
# Triage hints (K8S-053 — not automatic pass/fail):
#   - Unauthenticated GET /api/v1/namespaces → 403 with User "system:anonymous" → good.
#   - Unauthenticated GET /version → 200 is common (system:public-info-viewer); not a fail alone.
#   - ClusterRoleBinding to system:anonymous with powerful roles → review / fail.
#   - system:unauthenticated on system:public-info-viewer only → default Kubernetes.
#
# Exit codes:
#   0 — run completed (see signoff.txt; connection or kubectl warnings may be present)
#   1 — fatal misconfiguration (e.g. curl missing, cannot resolve API host)
#
# Halfluke: ship under Kube-RBAC_PoLP alongside K8s-AuthTokenReview.sh and GKE-rbac.sh.
#
set -u

VERSION="1.0.4"

OUTPUT_BASE="${OUTPUT_BASE:-./k8s-api-anonymous-auth-review}"
CREATE_TAR="${CREATE_TAR:-1}"
KUBECTL="${KUBECTL:-kubectl}"
API_HOST_OPT=""
API_PORT_OPT="443"
SKIP_AUTHENTICATED=0
SKIP_CLOUD=0

GCP_CLUSTER_OPT=""
GCP_LOCATION_OPT=""
GCP_PROJECT_OPT=""
GCP_FULL_DESCRIBE=0
AWS_EKS_CLUSTER_OPT=""
AWS_REGION_OPT=""
AWS_FULL_DESCRIBE=0
AZURE_AKS_CLUSTER_OPT=""
AZURE_RESOURCE_GROUP_OPT=""
AZURE_SUBSCRIPTION_OPT=""

# Methodology-aligned probe paths (unauthenticated GET).
PROBE_PATHS=(
  /version
  /healthz
  /readyz
  /livez
  /api
  /api/v1
  /api/v1/namespaces
)

ANONYMOUS_SUBJECTS=(system:anonymous system:unauthenticated)

CNT_ERR=0
CNT_WARN=0

usage() {
  cat <<'EOF'
Usage: K8s-ApiAnonymousAuthReview.sh [options]

Collect read-only evidence for API anonymous / unauthenticated access (K8S-053).

Options:
  -o, --output DIR              Output base directory (default: ./k8s-api-anonymous-auth-review)
  --no-tar                      Skip .tgz archive under output base
  --api-host HOST               API server hostname or host:port (overrides kubectl URL)
  --api-port PORT               HTTPS port when host has no port (default: 443)
  --skip-authenticated          Skip kubectl version, whoami, and authenticated --raw contrast
  --skip-cloud                  Skip gcloud/aws/az describe slices entirely

  --gcp-cluster NAME            GKE cluster name (optional; needs gcloud + location + project)
  --gcp-location REGION_OR_ZONE GKE region or zone
  --gcp-project PROJECT_ID      GCP project id
  --gcp-full-describe           Full gcloud describe YAML (ONLY if --gcp-cluster,
                                --gcp-location, and --gcp-project are all set)

  --aws-eks-cluster NAME        EKS cluster name (optional; needs aws CLI + --aws-region)
  --aws-region REGION           AWS region
  --aws-full-describe           Full EKS JSON (ONLY if --aws-eks-cluster and --aws-region set)

  --azure-aks-cluster NAME      AKS cluster name (optional; needs az + --azure-resource-group)
  --azure-resource-group RG       Azure resource group
  --azure-subscription ID         Azure subscription id (optional)

  -h, --help                    Show help

Environment:
  API_HOST                      Same as --api-host
  GCP_CLUSTER, GCP_LOCATION, GCP_PROJECT
  AWS_EKS_CLUSTER, AWS_REGION
  AZURE_AKS_CLUSTER, AZURE_RESOURCE_GROUP, AZURE_SUBSCRIPTION
  KUBECONFIG                    For cluster server URL and authenticated checks

Examples:
  ./K8s-ApiAnonymousAuthReview.sh -o ~/k8s-evidence/k8s-053
  API_HOST=api.internal.example.com ./K8s-ApiAnonymousAuthReview.sh -o ./out
  ./K8s-ApiAnonymousAuthReview.sh -o ./out \
      --gcp-cluster prod --gcp-location europe-west3 --gcp-project my-proj
  ./K8s-ApiAnonymousAuthReview.sh -o ./out \
      --gcp-cluster prod --gcp-location europe-west3 --gcp-project my-proj --gcp-full-describe
  ./K8s-ApiAnonymousAuthReview.sh -o ./out --aws-eks-cluster prod --aws-region eu-west-1
  ./K8s-ApiAnonymousAuthReview.sh -o ./out --azure-aks-cluster prod --azure-resource-group rg-aks

Note:
  Cloud slices are optional; without them you still get curl probes + RBAC (+ kubectl contrast).
  GKE: --gcp-full-describe alone has no effect — set all of --gcp-cluster, --gcp-location,
       --gcp-project (or GCP_* env).
  EKS: cloud-auth-surface.json needs --aws-eks-cluster and --aws-region (or env);
       --aws-full-describe alone has no effect without both.
  AKS: cloud-auth-surface.json needs --azure-aks-cluster and --azure-resource-group (or env).
  --skip-cloud forces curl+RBAC only even if cloud env vars are set.

Exit codes:
  0 — completed (see signoff.txt)
  1 — fatal error (missing tools or API host)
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
      --api-host) need_arg "$@"; API_HOST_OPT="$2"; shift 2 ;;
      --api-port) need_arg "$@"; API_PORT_OPT="$2"; shift 2 ;;
      --skip-authenticated) SKIP_AUTHENTICATED=1; shift ;;
      --skip-cloud) SKIP_CLOUD=1; shift ;;
      --gcp-cluster) need_arg "$@"; GCP_CLUSTER_OPT="$2"; shift 2 ;;
      --gcp-location) need_arg "$@"; GCP_LOCATION_OPT="$2"; shift 2 ;;
      --gcp-project) need_arg "$@"; GCP_PROJECT_OPT="$2"; shift 2 ;;
      --gcp-full-describe) GCP_FULL_DESCRIBE=1; shift ;;
      --aws-eks-cluster) need_arg "$@"; AWS_EKS_CLUSTER_OPT="$2"; shift 2 ;;
      --aws-region) need_arg "$@"; AWS_REGION_OPT="$2"; shift 2 ;;
      --aws-full-describe) AWS_FULL_DESCRIBE=1; shift ;;
      --azure-aks-cluster) need_arg "$@"; AZURE_AKS_CLUSTER_OPT="$2"; shift 2 ;;
      --azure-resource-group) need_arg "$@"; AZURE_RESOURCE_GROUP_OPT="$2"; shift 2 ;;
      --azure-subscription) need_arg "$@"; AZURE_SUBSCRIPTION_OPT="$2"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) log_err "Unknown option: $1"; usage; exit 1 ;;
    esac
  done
}

resolve_cloud_ids() {
  GCP_CLUSTER="${GCP_CLUSTER_OPT:-${GCP_CLUSTER:-}}"
  GCP_LOCATION="${GCP_LOCATION_OPT:-${GCP_LOCATION:-}}"
  GCP_PROJECT="${GCP_PROJECT_OPT:-${GCP_PROJECT:-}}"
  AWS_EKS_CLUSTER="${AWS_EKS_CLUSTER_OPT:-${AWS_EKS_CLUSTER:-}}"
  AWS_REGION="${AWS_REGION_OPT:-${AWS_REGION:-}}"
  AZURE_AKS_CLUSTER="${AZURE_AKS_CLUSTER_OPT:-${AZURE_AKS_CLUSTER:-}}"
  AZURE_RESOURCE_GROUP="${AZURE_RESOURCE_GROUP_OPT:-${AZURE_RESOURCE_GROUP:-}}"
  AZURE_SUBSCRIPTION="${AZURE_SUBSCRIPTION_OPT:-${AZURE_SUBSCRIPTION:-}}"
}

gcp_ids_complete() {
  [[ -n "$GCP_CLUSTER" && -n "$GCP_LOCATION" && -n "$GCP_PROJECT" ]]
}

warn_cloud_flag_misuse() {
  [[ "$SKIP_CLOUD" == "1" ]] && return

  local gcp_set=0 gcp_missing=""
  [[ -n "$GCP_CLUSTER" || -n "$GCP_LOCATION" || -n "$GCP_PROJECT" ]] && gcp_set=1
  [[ -z "$GCP_CLUSTER" ]] && gcp_missing="${gcp_missing} --gcp-cluster/GCP_CLUSTER"
  [[ -z "$GCP_LOCATION" ]] && gcp_missing="${gcp_missing} --gcp-location/GCP_LOCATION"
  [[ -z "$GCP_PROJECT" ]] && gcp_missing="${gcp_missing} --gcp-project/GCP_PROJECT"

  if [[ "$gcp_set" == "1" ]] && ! gcp_ids_complete; then
    log_warn "Incomplete GKE flags:${gcp_missing} — GKE describe will be SKIPPED (need all three)."
  fi
  if [[ "$GCP_FULL_DESCRIBE" == "1" ]] && ! gcp_ids_complete; then
    log_warn "--gcp-full-describe has no effect without all of: --gcp-cluster, --gcp-location, --gcp-project (or GCP_* env)."
  fi
  if [[ "$AWS_FULL_DESCRIBE" == "1" ]] && { [[ -z "$AWS_EKS_CLUSTER" ]] || [[ -z "$AWS_REGION" ]]; }; then
    log_warn "--aws-full-describe has no effect without --aws-eks-cluster and --aws-region (or env)."
  fi
}

need_curl() {
  command -v curl >/dev/null 2>&1 || { log_err "curl not found"; exit 1; }
}

resolve_api_endpoint() {
  local raw hostport host port
  if [[ -n "$API_HOST_OPT" ]]; then
    raw="$API_HOST_OPT"
  elif [[ -n "${API_HOST:-}" ]]; then
    raw="$API_HOST"
  elif command -v "$KUBECTL" >/dev/null 2>&1; then
    raw="$("$KUBECTL" config view --minify -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null || true)"
    raw="${raw#https://}"
    raw="${raw#http://}"
    raw="${raw%%/*}"
  else
    log_err "Cannot resolve API host: set --api-host or API_HOST, or install kubectl with a valid context"
    exit 1
  fi
  [[ -z "$raw" ]] && { log_err "Empty API host after resolution"; exit 1; }

  if [[ "$raw" == *:* ]]; then
    host="${raw%%:*}"
    port="${raw#*:}"
  else
    host="$raw"
    port="$API_PORT_OPT"
  fi
  API_RESOLVED_HOST="$host"
  API_RESOLVED_PORT="$port"
  API_BASE_URL="https://${host}:${port}"
}

unauthenticated_api_probes() {
  banner_test "Unauthenticated HTTPS GET probes (no Authorization header)"
  log_info "Target: ${API_BASE_URL}"
  mkdir -p "$OUT_DIR/response-bodies"

  {
    echo "API_BASE_URL=${API_BASE_URL}"
    echo "API_HOST=${API_RESOLVED_HOST}"
    echo "API_PORT=${API_RESOLVED_PORT}"
    echo "time_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "probe_paths=${#PROBE_PATHS[@]}"
    echo "---"
  } >"$OUT_DIR/api-unauthenticated-probes.txt"

  local path code bytes bodyfile safename
  for path in "${PROBE_PATHS[@]}"; do
    log_info "Performing: curl -sk GET ${API_BASE_URL}${path} (no credentials)"
    bodyfile="$OUT_DIR/response-bodies/unauth$(echo "$path" | sed 's|/|_|g').body"
    code="$(curl -sk -o "$bodyfile" -w '%{http_code}' "${API_BASE_URL}${path}" 2>>"$ERR_LOG")" || {
      log_warn "curl failed for ${path} (see errors.log)"
      code="000"
    }
    bytes=0
    [[ -f "$bodyfile" ]] && bytes="$(wc -c <"$bodyfile" | tr -d ' ')"
    echo "GET ${path} -> HTTP ${code} (${bytes} bytes)" | tee -a "$OUT_DIR/api-unauthenticated-probes.txt"
    log_ok "Result: ${path} HTTP ${code}"

    case "$path" in
      /version)
        cp "$bodyfile" "$OUT_DIR/version-unauthenticated.json" 2>/dev/null || true
        ;;
      /api/v1/namespaces)
        cp "$bodyfile" "$OUT_DIR/namespaces-unauthenticated.json" 2>/dev/null || true
        ;;
    esac
  done
  log_ok "Wrote api-unauthenticated-probes.txt and response-bodies/"
}

rbac_anonymous_bindings() {
  banner_test "RBAC: ClusterRoleBindings and RoleBindings referencing system:anonymous / system:unauthenticated"
  if ! command -v "$KUBECTL" >/dev/null 2>&1; then
    log_warn "kubectl not found — skip RBAC binding export"
    return
  fi
  if ! command -v jq >/dev/null 2>&1; then
    log_warn "jq not found — writing raw kubectl output only"
    {
      for subj in "${ANONYMOUS_SUBJECTS[@]}"; do
        echo "=== $subj (clusterrolebindings) ==="
        "$KUBECTL" get clusterrolebindings -o wide 2>>"$ERR_LOG" | grep -F "$subj" || echo "(no matches in table view)"
      done
    } >"$OUT_DIR/rbac-anonymous-bindings.txt"
    return
  fi

  local subj crb_json rb_json
  : >"$OUT_DIR/rbac-anonymous-bindings.txt"
  crb_json="$(mktemp)"
  rb_json="$(mktemp)"
  "$KUBECTL" get clusterrolebindings -o json >"$crb_json" 2>>"$ERR_LOG" || log_warn "kubectl get clusterrolebindings failed"
  "$KUBECTL" get rolebindings -A -o json >"$rb_json" 2>>"$ERR_LOG" || log_warn "kubectl get rolebindings failed"

  for subj in "${ANONYMOUS_SUBJECTS[@]}"; do
    log_info "Filtering bindings for subject: ${subj}"
    {
      echo "=== ClusterRoleBindings referencing ${subj} ==="
      jq --arg s "$subj" '[.items[] | select(.subjects[]? | .name==$s) | {name: .metadata.name, roleRef, subjects}]' "$crb_json"
      echo "=== RoleBindings referencing ${subj} ==="
      jq --arg s "$subj" '[.items[] | select(.subjects[]? | .name==$s) | {ns: .metadata.namespace, name: .metadata.name, roleRef, subjects}]' "$rb_json"
    } >>"$OUT_DIR/rbac-anonymous-bindings.txt"
    log_ok "Documented bindings for ${subj}"
  done
  rm -f "$crb_json" "$rb_json"
  log_ok "Wrote rbac-anonymous-bindings.txt"
}

authenticated_contrast() {
  [[ "$SKIP_AUTHENTICATED" == "1" ]] && {
    log_info "Skipping authenticated kubectl contrast (--skip-authenticated)"
    return
  }
  if ! command -v "$KUBECTL" >/dev/null 2>&1; then
    log_warn "kubectl not found — skip authenticated contrast"
    return
  fi

  banner_test "Authenticated API contrast (kubectl with current context credentials)"
  log_info "Performing: kubectl version --output=yaml"
  "$KUBECTL" version --output=yaml >"$OUT_DIR/kubectl-version.yaml" 2>>"$ERR_LOG" || log_warn "kubectl version failed"

  log_info "Performing: kubectl auth whoami -o json (redacted export)"
  local rawf="$OUT_DIR/.whoami-raw.json"
  if "$KUBECTL" auth whoami -o json >"$rawf" 2>>"$ERR_LOG"; then
    if command -v jq >/dev/null 2>&1; then
      jq 'del(.status.userInfo.extra)' "$rawf" >"$OUT_DIR/kubectl-auth-whoami-redacted.json"
      jq -r '.status.userInfo | "username=\(.username // "?")\nuid=\(.uid // "?")\ngroups=\(.groups // [] | join(","))"' \
        "$OUT_DIR/kubectl-auth-whoami-redacted.json" >"$OUT_DIR/kubectl-auth-whoami-summary.txt" 2>/dev/null || true
      log_ok "Wrote kubectl-auth-whoami-redacted.json"
    else
      log_warn "jq missing — not writing whoami JSON"
    fi
  else
    log_warn "kubectl auth whoami failed (needs kubectl 1.27+ and SelfSubjectReview)"
  fi
  rm -f "$rawf"

  log_info "Performing: kubectl get --raw=/version"
  "$KUBECTL" get --raw=/version >"$OUT_DIR/version-authenticated.json" 2>>"$ERR_LOG" || log_warn "authenticated /version failed"

  log_info "Performing: kubectl get --raw=/api/v1/namespaces (first lines)"
  "$KUBECTL" get --raw=/api/v1/namespaces >"$OUT_DIR/.ns-auth-full.txt" 2>>"$ERR_LOG" || log_warn "authenticated namespaces list failed"
  head -20 "$OUT_DIR/.ns-auth-full.txt" >"$OUT_DIR/namespaces-authenticated-head.txt" 2>/dev/null || true
  rm -f "$OUT_DIR/.ns-auth-full.txt"
  log_ok "Authenticated contrast artifacts written"
}

gcp_auth_surface() {
  [[ "$SKIP_CLOUD" == "1" ]] && return
  if ! gcp_ids_complete; then
    log_warn "GKE describe SKIPPED — set all three: --gcp-cluster, --gcp-location, --gcp-project (or GCP_CLUSTER, GCP_LOCATION, GCP_PROJECT). Curl+RBAC still ran."
    return
  fi
  command -v gcloud >/dev/null 2>&1 || { log_warn "gcloud not found — skip GKE describe"; return; }

  banner_test "GKE control-plane auth surface (gcloud describe slice)"
  local fmt='yaml(controlPlaneEndpointsConfig,masterAuthorizedNetworksConfig,privateClusterConfig,workloadIdentityConfig,legacyAbac,authenticatorGroupsConfig,masterAuth.clientCertificateConfig,currentMasterVersion)'
  local loc_arg=()
  if [[ "$GCP_LOCATION" =~ -[a-z]$ ]]; then
    loc_arg=(--zone="$GCP_LOCATION")
  else
    loc_arg=(--region="$GCP_LOCATION")
  fi
  log_info "Performing: gcloud container clusters describe ${GCP_CLUSTER} (auth surface fields)"
  if gcloud container clusters describe "$GCP_CLUSTER" \
    "${loc_arg[@]}" \
    --project="$GCP_PROJECT" \
    --format="$fmt" >"$OUT_DIR/cloud-auth-surface.yaml" 2>>"$ERR_LOG"; then
    log_ok "Wrote cloud-auth-surface.yaml (GKE)"
  else
    log_warn "gcloud describe slice failed"
    return
  fi
  if [[ "$GCP_FULL_DESCRIBE" == "1" ]]; then
    log_info "Performing: gcloud container clusters describe ${GCP_CLUSTER} (full YAML, --gcp-full-describe)"
    if gcloud container clusters describe "$GCP_CLUSTER" \
      "${loc_arg[@]}" \
      --project="$GCP_PROJECT" \
      --format=yaml >"$OUT_DIR/gke-cluster-describe-full.yaml" 2>>"$ERR_LOG"; then
      log_ok "Wrote gke-cluster-describe-full.yaml (--gcp-full-describe)"
    else
      log_warn "gcloud full describe failed (see errors.log)"
    fi
  fi
}

eks_auth_surface() {
  [[ "$SKIP_CLOUD" == "1" ]] && return
  [[ -n "$AWS_EKS_CLUSTER" && -n "$AWS_REGION" ]] || return
  command -v aws >/dev/null 2>&1 || { log_warn "aws CLI not found — skip EKS"; return; }

  banner_test "EKS control-plane auth surface (aws eks describe-cluster slice)"
  log_info "Performing: aws eks describe-cluster ${AWS_EKS_CLUSTER}"
  local fulljson="$OUT_DIR/.eks-raw.json"
  if ! aws eks describe-cluster --name "$AWS_EKS_CLUSTER" --region "$AWS_REGION" >"$fulljson" 2>>"$ERR_LOG"; then
    log_warn "aws eks describe-cluster failed"
    return
  fi
  if command -v jq >/dev/null 2>&1; then
    jq '{
      name: .cluster.name,
      version: .cluster.version,
      endpoint: .cluster.endpoint,
      accessConfig: .cluster.accessConfig,
      identity: .cluster.identity,
      kubernetesNetworkConfig: .cluster.kubernetesNetworkConfig
    }' "$fulljson" >"$OUT_DIR/cloud-auth-surface.json"
    log_ok "Wrote cloud-auth-surface.json (EKS)"
  fi
  [[ "$AWS_FULL_DESCRIBE" == "1" ]] && cp "$fulljson" "$OUT_DIR/eks-cluster-describe-full.json"
  rm -f "$fulljson"
}

aks_auth_surface() {
  [[ "$SKIP_CLOUD" == "1" ]] && return
  [[ -n "$AZURE_AKS_CLUSTER" && -n "$AZURE_RESOURCE_GROUP" ]] || return
  command -v az >/dev/null 2>&1 || { log_warn "az CLI not found — skip AKS"; return; }

  banner_test "AKS control-plane auth surface (az aks show slice)"
  local sub_args=()
  [[ -n "$AZURE_SUBSCRIPTION" ]] && sub_args=(--subscription "$AZURE_SUBSCRIPTION")
  local fulljson="$OUT_DIR/.aks-raw.json"
  log_info "Performing: az aks show ${AZURE_AKS_CLUSTER}"
  if ! az aks show "${sub_args[@]}" --resource-group "$AZURE_RESOURCE_GROUP" --name "$AZURE_AKS_CLUSTER" -o json >"$fulljson" 2>>"$ERR_LOG"; then
    log_warn "az aks show failed"
    return
  fi
  if command -v jq >/dev/null 2>&1; then
    jq '{
      name, location, kubernetesVersion,
      aadProfile, oidcIssuerProfile, disableLocalAccounts,
      enableAzureRBAC, apiServerAccessProfile, identity
    }' "$fulljson" >"$OUT_DIR/cloud-auth-surface.json"
    log_ok "Wrote cloud-auth-surface.json (AKS)"
  fi
  rm -f "$fulljson"
}

cloud_snapshots() {
  gcp_auth_surface
  eks_auth_surface
  aks_auth_surface
}

write_signoff() {
  cat >"$OUT_DIR/signoff.txt" <<EOF
K8s-ApiAnonymousAuthReview.sh v${VERSION}
Methodology: K8S-053 (API anonymous / authentication posture)
UTC stamp: ${STAMP}

API target: ${API_BASE_URL}
Cluster context: $("$KUBECTL" config current-context 2>/dev/null || echo unknown)

Primary artifacts:
  api-unauthenticated-probes.txt
  response-bodies/
  rbac-anonymous-bindings.txt
  kubectl-auth-whoami-redacted.json (if authenticated checks ran)
  cloud-auth-surface.yaml | cloud-auth-surface.json (per cloud flags)

Triage hints (manual):
  - Namespaces list without credentials should be 403 Forbidden for system:anonymous.
  - HTTP 200 on /version alone is not sufficient to fail K8S-053.
  - Review rbac-anonymous-bindings.txt for non-default powerful roles bound to anonymous groups.
  - Managed GKE/EKS/AKS: kube-apiserver --anonymous-auth flag not customer-visible.

Companion script for tokens/kubeconfig: K8s-AuthTokenReview.sh (K8S-022 / 054 / 056).

Warnings: ${CNT_WARN}  Errors: ${CNT_ERR}
EOF
  log_ok "signoff.txt written"
}

main() {
  parse_args "$@"
  resolve_cloud_ids
  need_curl

  STAMP="$(date -u +%Y%m%d-%H%M%S)"
  OUT_DIR="${OUTPUT_BASE%/}/${STAMP}"
  mkdir -p "$OUT_DIR"
  RUN_LOG="$OUT_DIR/run.log"
  ERR_LOG="$OUT_DIR/errors.log"
  : >"$ERR_LOG"

  banner_test "Initialize run"
  log_info "K8s-ApiAnonymousAuthReview.sh v${VERSION} → $OUT_DIR"
  warn_cloud_flag_misuse

  resolve_api_endpoint
  log_ok "Resolved API endpoint: ${API_BASE_URL}"

  {
    echo "version=$VERSION"
    echo "stamp=$STAMP"
    echo "api_base_url=$API_BASE_URL"
    echo "context=$("$KUBECTL" config current-context 2>/dev/null || true)"
    echo "skip_authenticated=$SKIP_AUTHENTICATED"
    echo "skip_cloud=$SKIP_CLOUD"
    echo "gcp_cluster=$GCP_CLUSTER"
    echo "gcp_location=$GCP_LOCATION"
    echo "gcp_project=$GCP_PROJECT"
    echo "aws_eks_cluster=$AWS_EKS_CLUSTER"
    echo "aws_region=$AWS_REGION"
    echo "azure_aks_cluster=$AZURE_AKS_CLUSTER"
    echo "azure_resource_group=$AZURE_RESOURCE_GROUP"
  } >"$OUT_DIR/meta.txt"

  unauthenticated_api_probes
  rbac_anonymous_bindings
  authenticated_contrast
  cloud_snapshots
  write_signoff

  if [[ "$CREATE_TAR" == "1" ]]; then
    banner_test "Create evidence archive"
    local tgz="${OUTPUT_BASE%/}/k8s-api-anonymous-auth-review-${STAMP}.tgz"
    tar -C "${OUTPUT_BASE%/}" -czf "$tgz" "$(basename "$OUT_DIR")" && log_ok "Archive: $tgz"
  fi

  [[ "$CNT_ERR" -gt 0 ]] && exit 1
  exit 0
}

main "$@"