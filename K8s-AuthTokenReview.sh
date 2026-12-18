#!/usr/bin/env bash
#
# K8s-AuthTokenReview.sh
#
# Read-only collector for long-lived Kubernetes credentials / modern auth posture.
# Works on GKE, EKS, AKS, and self-managed clusters (kubectl + optional cloud describe).
#
# Cross-cloud usability (kubectl core works everywhere; cloud CLI rows are optional):
#   | Check / output                         | Vanilla | GKE | EKS | AKS |
#   |----------------------------------------|---------|-----|-----|-----|
#   | Legacy SA token Secrets (cluster-wide)   |   Yes   | Yes | Yes | Yes |
#   | App-NS legacy + projected/automount    |   Yes   | Yes | Yes | Yes |
#   | Kubeconfig auth mechanism (no secrets)   |   Yes   | Yes | Yes | Yes |
#   | kubectl auth whoami (redacted)           |   Yes*  | Yes | Yes | Yes |
#   | Cloud auth snapshot                      |   N/A   | gcloud | aws eks | az aks show |
#   * whoami needs kubectl 1.27+ and API SelfSubjectReview
#
# Service account token delivery (three mechanisms — K8S-022 cares most about #1):
#   (1) Legacy Secret — type kubernetes.io/service-account-token; long-lived until Secret deleted.
#       Methodology fail when these exist for application workloads / app namespaces.
#   (2) Projected volume — spec.volumes[].projected.sources[].serviceAccountToken; bounded
#       lifetime and rotation configured on the volume; script reports projected=yes.
#   (3) Default automount — no projected block; automountServiceAccountToken true (default);
#       kubelet uses TokenRequest API and mounts a bound token at
#       /var/run/secrets/kubernetes.io/serviceaccount/ (projected=no in this script).
#       On modern clusters with zero legacy Secrets (common GKE/EKS/AKS), this is normal — not a fail.
#
# Methodology mapping:
#   K8S-022 — No user-managed long-lived tokens; OIDC (or equivalent) for users;
#             short-lived / bound tokens for service accounts (not legacy SA Secrets).
#   K8S-054 — Kubeconfig must not rely on static token: entries (prefer exec / IdP plugin).
#   K8S-056 — Human users must not authenticate via client-certificate-data in kubeconfig.
#   K8S-053 — Anonymous / unauthenticated API access and system:anonymous RBAC: use
#             K8s-ApiAnonymousAuthReview.sh (not this script).
#
# What this checks:
#   1) Legacy ServiceAccount token Secrets cluster-wide:
#        type kubernetes.io/service-account-token (non-expiring until Secret deleted).
#      Modern workloads should use projected serviceAccountToken volumes (bounded lifetime).
#   2) Optional application namespaces (-p / -n / -f):
#        legacy token Secrets in those NS only; Running pods: SA name, automountServiceAccountToken,
#        explicit projected serviceAccountToken volume (yes/no).
#   3) Minified kubeconfig for the current context (and optional --kubeconfig-review paths):
#        flags only — static token, client cert, auth-provider, exec command — no secret bytes.
#   4) kubectl auth whoami — redacted by default (username/groups/uid only; no assertion blobs).
#        Use --whoami-raw only when you need full SelfSubjectReview for a sealed evidence bundle.
#   5) Optional cloud auth snapshot (pass flags for the platform under test):
#        GKE — gcloud container clusters describe (--gcp-*; --gcp-full-describe for entire YAML)
#        EKS — aws eks describe-cluster (--aws-eks-cluster, --aws-region; --aws-full-describe)
#        AKS — az aks show (--azure-aks-cluster, --azure-resource-group)
#
# Default namespace exclusions (when using -p prefix discovery):
#   Prefixes: kube-, gke-, gmp-, config-management-, amazon-, aws-, azure-
#   Exact: kube-system, kube-public, kube-node-lease, amazon-cloudwatch, aws-observability,
#          gatekeeper-system, azure-arc (override with --exclude-prefix / --exclude-ns)
#
# Manual triage: platform legacy tokens in add-on namespaces are common; fail direction is
# legacy token Secrets in *application* namespaces or static human kubeconfigs.
#
# Requirements:
#   - kubectl with list/get secrets (cluster-wide) and get pods on selected namespaces
#   - jq recommended (summaries, projected-token analysis, cloud JSON slimming)
#   - gcloud / aws / az CLI only when matching optional flags or env vars are set
#
# Quick start:
#   chmod +x K8s-AuthTokenReview.sh
#   ./K8s-AuthTokenReview.sh -o ~/k8s-evidence/k8s-022
#   ./K8s-AuthTokenReview.sh -p app- -o ~/k8s-evidence/k8s-022
#   ./K8s-AuthTokenReview.sh -f customer-namespaces.txt -o ./out --no-tar
#   ./K8s-AuthTokenReview.sh -o ./out \
#       --gcp-cluster CLUSTER --gcp-location REGION_OR_ZONE --gcp-project PROJECT_ID
#   ./K8s-AuthTokenReview.sh -o ./out --aws-eks-cluster CLUSTER --aws-region eu-west-1
#   ./K8s-AuthTokenReview.sh -o ./out --azure-aks-cluster CLUSTER --azure-resource-group RG
#
# Namespace selection (optional): --namespaces, --namespace-file, or --prefix
#   If omitted, only cluster-wide legacy Secret export + kubeconfig/whoami (+ optional gcloud).
# See --help for --exclude-prefix, --exclude-ns (defaults skip kube-system, kube-public, …).
#
# Output layout:
#   <output>/<UTC-stamp>/
#     meta.txt, app-namespaces.txt, signoff.txt
#     run.log, errors.log
#     legacy-sa-token-secrets.txt / .json / legacy-sa-token-summary.tsv
#     legacy-sa-token-app-namespaces.tsv     (if namespaces selected)
#     projected-sa-token-pods.tsv, projected-sa-token-summary.tsv  (Running only; if ns + jq)
#     kubeconfig-meta.txt, kubeconfig-auth-mechanism.json [+ per --kubeconfig-review suffix]
#     kubectl-auth-whoami-redacted.json (+ whoami-summary.txt; --whoami-raw adds full JSON)
#     gke-auth-snapshot.yaml | eks-auth-snapshot.json | aks-auth-snapshot.json
#     (*-cluster-describe-full.* only with --gcp-full-describe / --aws-full-describe)
#   Tarball: <output>/k8s-auth-token-review-<stamp>.tgz (unless --no-tar)
#
# Known limitations:
#   - projected=no does not prove the pod has no API token; bound tokens via default automount
#     (mechanism 3 above) are invisible in spec. Use token_delivery_hint + legacy Secret count.
#   - Prefix excludes (amazon-/aws-/azure-) can skip legitimate app namespaces (e.g. aws-tools);
#     use -n / -f or adjust --exclude-* when discovery misses intended namespaces.
#   - GKE --gcp-location: names ending in -a..-z use --zone; otherwise --region. Odd zone IDs
#     may need an explicit zone value.
#   - Cloud slim snapshots (GKE/EKS/AKS) are auth-focused subsets, not full describes unless
#     --gcp-full-describe / --aws-full-describe (AKS always drops raw after slim).
#   - kubectl auth whoami requires kubectl 1.27+ and SelfSubjectReview; failure is WARN only.
#   - --kubeconfig-review paths must be valid kubeconfigs with a resolvable current context.
#   - jq is required for projected-pod analysis, whoami redaction, and cloud JSON slimming;
#     without jq, those sections are skipped or degraded (see run.log / signoff.txt).
#   - Does not scan etcd, node filesystems, or IAM cloud keys — only Kubernetes API + kubeconfig.
#
# Exit codes:
#   0 — run completed (see signoff.txt; WARN lines may be present)
#   1 — kubectl missing or unrecoverable ERR during run
#
# Halfluke: ship under Kube-RBAC_PoLP or Auth alongside GKE-rbac.sh and K8s-PodBuildReview.sh.
#
set -u

VERSION="1.2.1"

OUTPUT_BASE="${OUTPUT_BASE:-./k8s-auth-token-review}"
CREATE_TAR="${CREATE_TAR:-1}"
KUBECTL="${KUBECTL:-kubectl}"
NAMESPACE_PREFIXES=()
NAMESPACE_LIST=()
NAMESPACE_FILE=""
EXCLUDE_PREFIXES=(kube- gke- gmp- config-management- amazon- aws- azure-)
EXCLUDE_NAMESPACES=(
  kube-system kube-public kube-node-lease
  amazon-cloudwatch aws-observability gatekeeper-system azure-arc
)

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
WHOAMI_RAW=0
KUBECONFIG_REVIEW_PATHS=()

CNT_ERR=0
CNT_WARN=0

usage() {
  cat <<'EOF'
Usage: K8s-AuthTokenReview.sh [options]

Collect read-only evidence for legacy SA token Secrets and human kubeconfig auth.

Options:
  -o, --output DIR              Output base directory (default: ./k8s-auth-token-review)
  --no-tar                      Skip .tgz archive under output base
  -n, --namespaces LIST         Comma-separated app namespaces (optional triage slice)
  -f, --namespace-file FILE     One namespace per line (# comments)
  -p, --prefix PREFIX           Include namespaces starting with PREFIX (repeatable)
  --exclude-prefix PREFIX       Skip namespace prefix (repeatable)
  --exclude-ns NAME             Skip exact namespace (repeatable)
  --gcp-cluster NAME            GKE cluster name (optional; needs gcloud + location + project)
  --gcp-location REGION_OR_ZONE   GKE region or zone (e.g. europe-west3 or europe-west3-b)
  --gcp-project PROJECT_ID        GCP project id
  --gcp-full-describe           Also write full gcloud cluster describe YAML (contains cluster CA)
  --aws-eks-cluster NAME        EKS cluster name (optional; needs aws CLI + --aws-region)
  --aws-region REGION             AWS region (e.g. eu-west-1)
  --aws-full-describe             Also write full aws eks describe-cluster JSON
  --azure-aks-cluster NAME        AKS cluster name (optional; needs az + --azure-resource-group)
  --azure-resource-group RG         Azure resource group for the cluster
  --azure-subscription ID           Azure subscription id (optional; default: az account show)
  --kubeconfig-review PATH      Additional kubeconfig file to analyse (repeatable; e.g. laptop)
  --whoami-raw                  Write full kubectl auth whoami YAML (contains live IdP assertions)
  -h, --help                    Show help

Environment (alternative to cloud flags):
  GCP_CLUSTER, GCP_LOCATION, GCP_PROJECT
  AWS_EKS_CLUSTER, AWS_REGION
  AZURE_AKS_CLUSTER, AZURE_RESOURCE_GROUP, AZURE_SUBSCRIPTION
  KUBECONFIG                    Primary kubeconfig for default context review (standard kubectl)

Cluster-wide legacy token export always runs. Namespace options add per-app-namespace
legacy-token listing and projected serviceAccountToken volume checks.

Examples:
  ./K8s-AuthTokenReview.sh -o ~/k8s-evidence/k8s-022
  ./K8s-AuthTokenReview.sh -p customer- -o ./out
  GCP_CLUSTER=prod GCP_LOCATION=us-central1 GCP_PROJECT=my-proj ./K8s-AuthTokenReview.sh -o ./out
  ./K8s-AuthTokenReview.sh -o ./out --aws-eks-cluster prod --aws-region us-east-1
  ./K8s-AuthTokenReview.sh -o ./out --azure-aks-cluster prod --azure-resource-group rg-aks

Exit codes:
  0 — completed (see signoff.txt; warnings may be present)
  1 — fatal misconfiguration or kubectl missing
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
        IFS=',' read -r -a _ns <<<"$2"
        NAMESPACE_LIST+=("${_ns[@]}")
        shift 2
        ;;
      -f|--namespace-file) need_arg "$@"; NAMESPACE_FILE="$2"; shift 2 ;;
      -p|--prefix) need_arg "$@"; NAMESPACE_PREFIXES+=("$2"); shift 2 ;;
      --exclude-prefix) need_arg "$@"; EXCLUDE_PREFIXES+=("$2"); shift 2 ;;
      --exclude-ns) need_arg "$@"; EXCLUDE_NAMESPACES+=("$2"); shift 2 ;;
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
      --kubeconfig-review) need_arg "$@"; KUBECONFIG_REVIEW_PATHS+=("$2"); shift 2 ;;
      --whoami-raw) WHOAMI_RAW=1; shift ;;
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

need_kubectl() {
  if ! command -v "$KUBECTL" >/dev/null 2>&1; then
    log_err "kubectl not found (KUBECTL=$KUBECTL)"
    exit 1
  fi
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
  if [[ ${#NAMESPACE_LIST[@]} -gt 0 ]]; then
    local n
    for n in "${NAMESPACE_LIST[@]}"; do
      [[ "$ns" == "$n" ]] && return 0
    done
    return 1
  fi
  if [[ ${#NAMESPACE_PREFIXES[@]} -gt 0 ]]; then
    local p
    for p in "${NAMESPACE_PREFIXES[@]}"; do
      [[ -n "$p" && "$ns" == "$p"* ]] && return 0
    done
    return 1
  fi
  return 1
}

discover_app_namespaces() {
  local -n _out=$1
  _out=()

  if [[ -n "$NAMESPACE_FILE" ]]; then
    [[ -r "$NAMESPACE_FILE" ]] || { log_err "Cannot read: $NAMESPACE_FILE"; exit 1; }
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%%#*}"
      line="$(echo "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
      [[ -z "$line" ]] && continue
      should_exclude_ns "$line" && continue
      _out+=("$line")
    done <"$NAMESPACE_FILE"
    return
  fi

  if [[ ${#NAMESPACE_LIST[@]} -gt 0 ]]; then
    local ns
    for ns in "${NAMESPACE_LIST[@]}"; do
      should_exclude_ns "$ns" && continue
      _out+=("$ns")
    done
    return
  fi

  if [[ ${#NAMESPACE_PREFIXES[@]} -eq 0 ]]; then
    return
  fi

  local ns
  while IFS= read -r ns; do
    [[ -z "$ns" ]] && continue
    namespace_in_scope "$ns" && _out+=("$ns")
  done < <("$KUBECTL" get ns -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null || true)
}

get_legacy_sa_rows_for_ns() {
  local ns="$1"
  if command -v jq >/dev/null 2>&1; then
    "$KUBECTL" get secrets -n "$ns" \
      --field-selector type=kubernetes.io/service-account-token \
      -o json 2>/dev/null | jq -r '.items[] | "\(.metadata.name)\t\(.metadata.annotations["kubernetes.io/service-account.name"] // "?")"'
  else
    "$KUBECTL" get secrets -n "$ns" \
      --field-selector type=kubernetes.io/service-account-token \
      -o custom-columns=NAME:.metadata.name,SA:.metadata.annotations.kubernetes\\.io/service-account\\.name \
      --no-headers 2>/dev/null | awk '{print $1"\t"$2}'
  fi
}

legacy_tokens_cluster() {
  log_info "Listing legacy SA token Secrets (cluster-wide)…"
  "$KUBECTL" get secrets -A \
    --field-selector type=kubernetes.io/service-account-token \
    -o wide >"$OUT_DIR/legacy-sa-token-secrets.txt" 2>"$OUT_DIR/legacy-sa-token-secrets.err" || log_warn "kubectl get secrets failed (see legacy-sa-token-secrets.err)"

  "$KUBECTL" get secrets -A \
    --field-selector type=kubernetes.io/service-account-token \
    -o json >"$OUT_DIR/legacy-sa-token-secrets.json" 2>/dev/null || true

  local count=0
  if command -v jq >/dev/null 2>&1 && [[ -s "$OUT_DIR/legacy-sa-token-secrets.json" ]]; then
    count="$(jq '.items | length' "$OUT_DIR/legacy-sa-token-secrets.json")"
    jq -r '.items[] | [
      .metadata.namespace,
      .metadata.name,
      (.metadata.annotations["kubernetes.io/service-account.name"] // "?"),
      (.metadata.creationTimestamp // "")
    ] | @tsv' "$OUT_DIR/legacy-sa-token-secrets.json" >"$OUT_DIR/legacy-sa-token-summary.tsv"
    log_ok "Legacy token Secrets count: $count (legacy-sa-token-summary.tsv)"
  else
    count="$(grep -c '^[^ ]' "$OUT_DIR/legacy-sa-token-secrets.txt" 2>/dev/null || echo 0)"
    count=$((count > 0 ? count - 1 : 0))
    log_warn "jq missing or empty JSON — line count from table: $count"
  fi
  LEGACY_CLUSTER_COUNT="$count"
}

legacy_tokens_app_namespaces() {
  local ns name sa
  {
    echo -e "namespace\tsecret_name\tservice_account"
  } >"$OUT_DIR/legacy-sa-token-app-namespaces.tsv"
  local app_legacy=0

  for ns in "${APP_NAMESPACES[@]}"; do
    log_info "Legacy tokens in namespace: $ns"
    while IFS= read -r name sa; do
      [[ -z "$name" ]] && continue
      echo -e "${ns}\t${name}\t${sa}" >>"$OUT_DIR/legacy-sa-token-app-namespaces.tsv"
      app_legacy=$((app_legacy + 1))
    done < <(get_legacy_sa_rows_for_ns "$ns")
  done
  LEGACY_APP_COUNT="$app_legacy"
  log_ok "Legacy token rows in selected app namespaces: $app_legacy"
}

projected_token_check() {
  local ns pods_with pods_total pods_no_proj pods_automount_off
  {
    echo -e "namespace\trunning_pods\twith_projected_sa_volume\twithout_projected_volume\tautomount_false"
  } >"$OUT_DIR/projected-sa-token-summary.tsv"
  {
    echo -e "namespace\tpod\tphase\tservice_account\tautomount_sa_token\tprojected_sa_token_volume\ttoken_delivery_hint"
  } >"$OUT_DIR/projected-sa-token-pods.tsv"

  local legacy_note="legacy_sa_token_secrets_cluster_count=${LEGACY_CLUSTER_COUNT:-?}"

  for ns in "${APP_NAMESPACES[@]}"; do
    pods_with=0
    pods_no_proj=0
    pods_automount_off=0
    pods_total=0
    if ! command -v jq >/dev/null 2>&1; then
      log_warn "jq not available — skip projected token pod analysis for $ns"
      continue
    fi
    local jsonf="$OUT_DIR/pods-${ns}-running.json"
    "$KUBECTL" get pods -n "$ns" --field-selector=status.phase=Running -o json >"$jsonf" 2>/dev/null || continue
    pods_total="$(jq '.items | length' "$jsonf")"
    while IFS=$'\t' read -r pod phase sa automount proj hint; do
      [[ -z "$pod" ]] && continue
      echo -e "${ns}\t${pod}\t${phase}\t${sa}\t${automount}\t${proj}\t${hint}" >>"$OUT_DIR/projected-sa-token-pods.tsv"
      if [[ "$proj" == "yes" ]]; then
        pods_with=$((pods_with + 1))
      else
        pods_no_proj=$((pods_no_proj + 1))
      fi
      [[ "$automount" == "false" ]] && pods_automount_off=$((pods_automount_off + 1))
    done < <(jq -r --arg legacy "$LEGACY_CLUSTER_COUNT" '
      def projected_sa($p):
        ([$p.spec.volumes[]? | .projected.sources[]? | select(.serviceAccountToken)] | length) > 0;
      def automount_val($p):
        if $p.spec.automountServiceAccountToken == null then "default_true"
        elif $p.spec.automountServiceAccountToken then "true" else "false" end;
      def hint($p; $proj; $auto):
        if $auto == "false" then "no_automount"
        elif $proj == "yes" then "explicit_projected_serviceAccountToken_volume"
        elif (($legacy | tonumber?) // 0) == 0 then "default_kubelet_mount_bound_token_TokenRequest_no_legacy_secret"
        else "default_mount_review_legacy_secrets_for_sa"
        end;
      .items[] | select(.status.phase=="Running") | . as $p |
      (if projected_sa($p) then "yes" else "no" end) as $proj |
      (automount_val($p)) as $auto |
      "\($p.metadata.name)\t\($p.status.phase)\t\($p.spec.serviceAccountName // "default")\t\($auto)\t\($proj)\t\(hint($p; $proj; $auto))"
    ' "$jsonf")
    echo -e "${ns}\t${pods_total}\t${pods_with}\t${pods_no_proj}\t${pods_automount_off}" >>"$OUT_DIR/projected-sa-token-summary.tsv"
    log_info "Namespace $ns: $pods_with / $pods_total Running pods with explicit projected SA token ($legacy_note; without projected=$pods_no_proj automount_false=$pods_automount_off)"
  done
  log_ok "projected-sa-token-pods.tsv + projected-sa-token-summary.tsv (Running pods only)"
}

kubeconfig_review_one() {
  local label="$1"
  local kcfg_override="${2:-}"
  local suffix=""
  local kc_export="KUBECONFIG=${KUBECONFIG:-<default $HOME/.kube/config>}"
  [[ -n "$label" ]] && suffix="-${label}"
  [[ -n "$kcfg_override" ]] && kc_export="KUBECONFIG=${kcfg_override}"

  log_info "Kubeconfig review${suffix:+ ($suffix)}…"
  {
    echo "$kc_export"
    echo "minified_context:"
  } >>"$OUT_DIR/kubeconfig-meta.txt"

  local errf="$OUT_DIR/kubeconfig-minify${suffix}.err"
  local outf="$OUT_DIR/kubeconfig-auth-mechanism${suffix}.json"
  local kjson
  kjson="$(mktemp)"

  if [[ -n "$kcfg_override" ]]; then
    KUBECONFIG="$kcfg_override" "$KUBECTL" config current-context 2>/dev/null >>"$OUT_DIR/kubeconfig-meta.txt" || true
    if ! KUBECONFIG="$kcfg_override" "$KUBECTL" config view --minify --flatten -o json >"$kjson" 2>"$errf"; then
      log_warn "kubectl config view failed for ${kcfg_override}"
      rm -f "$kjson"
      return 1
    fi
  else
    "$KUBECTL" config current-context 2>/dev/null >>"$OUT_DIR/kubeconfig-meta.txt" || true
    if ! "$KUBECTL" config view --minify --flatten -o json >"$kjson" 2>"$errf"; then
      log_warn "kubectl config view --minify failed"
      rm -f "$kjson"
      return 1
    fi
  fi

  if ! command -v jq >/dev/null 2>&1; then
    log_warn "jq missing — not writing raw kubeconfig for ${suffix:-primary}"
    rm -f "$kjson"
    [[ -z "$suffix" ]] && KUBECONFIG_STATIC=-1
    return 1
  fi

  jq '[.users[] | {
      name,
      static_token: (.user.token != null),
      client_certificate: (.user["client-certificate-data"] != null),
      client_key: (.user["client-key-data"] != null),
      auth_provider: (.user["auth-provider"] != null),
      exec_command: (.user.exec.command // null),
      exec_apiVersion: (.user.exec.apiVersion // null)
    }]' "$kjson" >"$outf"
  rm -f "$kjson"
  log_ok "Wrote $(basename "$outf")"

  if [[ -z "$suffix" ]]; then
    if jq -e '[.[] | select(.static_token or .client_certificate)] | length > 0' "$outf" >/dev/null 2>&1; then
      KUBECONFIG_STATIC=1
      log_warn "Primary kubeconfig: static token and/or client certificate present"
    else
      KUBECONFIG_STATIC=0
      log_ok "Primary kubeconfig: no static token/client-cert"
    fi
  elif jq -e '[.[] | select(.static_token or .client_certificate)] | length > 0' "$outf" >/dev/null 2>&1; then
    log_warn "Kubeconfig ${suffix}: static token and/or client certificate present"
  else
    log_ok "Kubeconfig ${suffix}: no static token/client-cert"
  fi
}

kubeconfig_review_all() {
  : >"$OUT_DIR/kubeconfig-meta.txt"
  kubeconfig_review_one "" ""
  local path slug
  for path in "${KUBECONFIG_REVIEW_PATHS[@]}"; do
    [[ -r "$path" ]] || { log_warn "Unreadable --kubeconfig-review: $path"; continue; }
    slug="$(basename "$path" | sed 's/[^A-Za-z0-9._-]/_/g')"
    kubeconfig_review_one "$slug" "$path" || true
  done
}

kubectl_whoami() {
  log_info "kubectl auth whoami (redacted default)…"
  local rawf="$OUT_DIR/kubectl-auth-whoami-raw.json"
  local redf="$OUT_DIR/kubectl-auth-whoami-redacted.json"
  if ! "$KUBECTL" auth whoami -o json >"$rawf" 2>"$OUT_DIR/kubectl-auth-whoami.err"; then
    log_warn "kubectl auth whoami failed (needs kubectl 1.27+ and API SelfSubjectReview)"
    return
  fi
  if command -v jq >/dev/null 2>&1; then
    jq 'del(.status.userInfo.extra)' "$rawf" >"$redf"
    jq -r '.status.userInfo | "username=\(.username // "?")\nuid=\(.uid // "?")\ngroups=\(.groups // [] | join(","))"' "$redf" \
      >"$OUT_DIR/kubectl-auth-whoami-summary.txt" 2>/dev/null || true
  else
    log_warn "jq missing — cannot redact whoami; deleting raw JSON"
    rm -f "$rawf"
    return
  fi
  if [[ "$WHOAMI_RAW" == "1" ]]; then
    cp "$rawf" "$OUT_DIR/kubectl-auth-whoami-full.json"
    log_warn "Wrote kubectl-auth-whoami-full.json (--whoami-raw): contains live IdP assertion material"
  fi
  rm -f "$rawf"
  log_ok "Wrote kubectl-auth-whoami-redacted.json (no extra/assertion fields)"
}

gcp_cluster_snapshot() {
  [[ -n "$GCP_CLUSTER" && -n "$GCP_LOCATION" && -n "$GCP_PROJECT" ]] || {
    log_info "GCP cluster describe skipped (set --gcp-cluster, --gcp-location, --gcp-project or env)"
    return
  }
  command -v gcloud >/dev/null 2>&1 || { log_warn "gcloud not found — skip GKE describe"; return; }

  log_info "gcloud container clusters describe $GCP_CLUSTER (slim snapshot)…"
  local fmt='yaml(workloadIdentityConfig,authenticatorGroupsConfig,masterAuth,privateClusterConfig,addonsConfig)'
  local loc_arg=()
  if [[ "$GCP_LOCATION" =~ -[a-z]$ ]]; then
    loc_arg=(--zone="$GCP_LOCATION")
  else
    loc_arg=(--region="$GCP_LOCATION")
  fi
  if gcloud container clusters describe "$GCP_CLUSTER" \
    "${loc_arg[@]}" \
    --project="$GCP_PROJECT" \
    --format="$fmt" >"$OUT_DIR/gke-auth-snapshot.yaml" 2>"$OUT_DIR/gke-auth-snapshot.err"; then
    log_ok "GKE auth snapshot written (gke-auth-snapshot.yaml)"
  else
    log_warn "gcloud describe snapshot failed"
    return
  fi
  if [[ "$GCP_FULL_DESCRIBE" == "1" ]]; then
    gcloud container clusters describe "$GCP_CLUSTER" \
      "${loc_arg[@]}" \
      --project="$GCP_PROJECT" \
      --format=yaml >"$OUT_DIR/gke-cluster-describe-full.yaml" 2>>"$OUT_DIR/gke-auth-snapshot.err" || log_warn "gcloud full describe failed"
    log_ok "GKE full describe written (gke-cluster-describe-full.yaml)"
  else
    log_info "Skip full cluster describe (pass --gcp-full-describe to export entire YAML including cluster CA)"
  fi
}

eks_cluster_snapshot() {
  [[ -n "$AWS_EKS_CLUSTER" && -n "$AWS_REGION" ]] || {
    log_info "EKS describe skipped (set --aws-eks-cluster and --aws-region or env)"
    return
  }
  command -v aws >/dev/null 2>&1 || { log_warn "aws CLI not found — skip EKS describe"; return; }

  log_info "aws eks describe-cluster $AWS_EKS_CLUSTER (slim snapshot)…"
  local fulljson="$OUT_DIR/eks-describe-cluster.raw.json"
  if ! aws eks describe-cluster --name "$AWS_EKS_CLUSTER" --region "$AWS_REGION" >"$fulljson" 2>"$OUT_DIR/eks-auth-snapshot.err"; then
    log_warn "aws eks describe-cluster failed"
    return
  fi
  if command -v jq >/dev/null 2>&1; then
    if jq '{
      name: .cluster.name,
      arn: .cluster.arn,
      version: .cluster.version,
      platformVersion: .cluster.platformVersion,
      endpoint: .cluster.endpoint,
      identity: .cluster.identity,
      accessConfig: .cluster.accessConfig,
      kubernetesNetworkConfig: .cluster.kubernetesNetworkConfig,
      encryptionConfig: .cluster.encryptionConfig,
      roleArn: .cluster.roleArn,
      status: .cluster.status
    }' "$fulljson" >"$OUT_DIR/eks-auth-snapshot.json"; then
      log_ok "EKS auth snapshot written (eks-auth-snapshot.json)"
    else
      log_warn "jq could not slim EKS JSON (unexpected response shape?)"
    fi
  else
    log_warn "jq missing — cannot slim EKS JSON"
  fi
  if [[ "$AWS_FULL_DESCRIBE" == "1" ]]; then
    cp "$fulljson" "$OUT_DIR/eks-cluster-describe-full.json"
    log_ok "EKS full describe written (eks-cluster-describe-full.json)"
  else
    log_info "Skip full EKS JSON (pass --aws-full-describe to retain entire describe-cluster output)"
  fi
  rm -f "$fulljson"
}

aks_cluster_snapshot() {
  [[ -n "$AZURE_AKS_CLUSTER" && -n "$AZURE_RESOURCE_GROUP" ]] || {
    log_info "AKS show skipped (set --azure-aks-cluster and --azure-resource-group or env)"
    return
  }
  command -v az >/dev/null 2>&1 || { log_warn "az CLI not found — skip AKS show"; return; }

  log_info "az aks show $AZURE_AKS_CLUSTER (slim snapshot)…"
  local sub_args=()
  [[ -n "$AZURE_SUBSCRIPTION" ]] && sub_args=(--subscription "$AZURE_SUBSCRIPTION")
  local fulljson="$OUT_DIR/aks-show.raw.json"
  if ! az aks show "${sub_args[@]}" --resource-group "$AZURE_RESOURCE_GROUP" --name "$AZURE_AKS_CLUSTER" -o json >"$fulljson" 2>"$OUT_DIR/aks-auth-snapshot.err"; then
    log_warn "az aks show failed"
    return
  fi
  if command -v jq >/dev/null 2>&1; then
    if jq '{
      name, id, location, kubernetesVersion, provisioningState,
      aadProfile, oidcIssuerProfile, securityProfile,
      disableLocalAccounts,
      enableAzureRBAC, identity, apiServerAccessProfile, networkProfile,
      servicePrincipalProfile,
      workloadIdentity: (.workloadIdentity // .securityProfile.workloadIdentity // null)
    }' "$fulljson" >"$OUT_DIR/aks-auth-snapshot.json"; then
      log_ok "AKS auth snapshot written (aks-auth-snapshot.json)"
    else
      log_warn "jq could not slim AKS JSON (unexpected response shape?)"
    fi
  else
    log_warn "jq missing — cannot slim AKS JSON"
  fi
  rm -f "$fulljson"
}

cloud_cluster_snapshots() {
  gcp_cluster_snapshot
  eks_cluster_snapshot
  aks_cluster_snapshot
}

write_signoff() {
  local ns_note="none (cluster-wide legacy export only)"
  [[ ${#APP_NAMESPACES[@]} -gt 0 ]] && ns_note="${#APP_NAMESPACES[@]} namespaces (see meta.txt)"

  cat >"$OUT_DIR/signoff.txt" <<EOF
K8s-AuthTokenReview.sh v${VERSION}
Methodology: K8S-022 (+ kubeconfig slice for K8S-054 / K8S-056)
UTC stamp: ${STAMP}

Cluster context: $($KUBECTL config current-context 2>/dev/null || echo unknown)

Legacy ServiceAccount token Secrets (type kubernetes.io/service-account-token):
  cluster-wide count: ${LEGACY_CLUSTER_COUNT:-unknown}
  selected app namespaces (${ns_note}): ${LEGACY_APP_COUNT:-n/a} legacy token rows

Kubeconfig minified user block — static token or client certificate present: ${KUBECONFIG_STATIC:-unknown}
  (0 = good for GKE exec/OIDC-style auth; 1 = review K8S-054/056; -1 = jq missing)

Projected SA token volumes (Running pods only — see projected-sa-token-summary.tsv):
  projected=no means no explicit projected volume in pod spec, NOT "pod has no API token".
  When legacy_sa_token_secrets=0, default automount typically uses kubelet TokenRequest bound tokens.

Artifacts:
  legacy-sa-token-secrets.*, legacy-sa-token-app-namespaces.tsv
  projected-sa-token-pods.tsv, projected-sa-token-summary.tsv
  kubeconfig-auth-mechanism*.json, kubectl-auth-whoami-redacted.json
  gke-auth-snapshot.yaml | eks-auth-snapshot.json | aks-auth-snapshot.json (per flags)

Triage hints:
  - Fail K8S-022: legacy token Secrets in application namespaces, or static human kubeconfig tokens/certs.
  - projected=no with legacy count 0 → usually OK on modern GKE/EKS/AKS; read token_delivery_hint column.
  - whoami: default export is redacted; --whoami-raw only for sealed internal bundles.

Warnings: ${CNT_WARN}  Errors: ${CNT_ERR}
EOF
  log_ok "signoff.txt written"
}

main() {
  parse_args "$@"
  resolve_cloud_ids
  need_kubectl

  STAMP="$(date -u +%Y%m%d-%H%M%S)"
  OUT_DIR="${OUTPUT_BASE%/}/${STAMP}"
  mkdir -p "$OUT_DIR"
  RUN_LOG="$OUT_DIR/run.log"
  ERR_LOG="$OUT_DIR/errors.log"
  : >"$ERR_LOG"

  log_info "K8s-AuthTokenReview.sh v${VERSION} → $OUT_DIR"

  {
    echo "version=$VERSION"
    echo "stamp=$STAMP"
    echo "context=$("$KUBECTL" config current-context 2>/dev/null || true)"
    echo "namespace_prefixes=${NAMESPACE_PREFIXES[*]-}"
    echo "namespace_list=${NAMESPACE_LIST[*]-}"
    echo "namespace_file=${NAMESPACE_FILE:-}"
    echo "gcp_cluster=$GCP_CLUSTER"
    echo "gcp_location=$GCP_LOCATION"
    echo "gcp_project=$GCP_PROJECT"
    echo "gcp_full_describe=$GCP_FULL_DESCRIBE"
    echo "aws_eks_cluster=$AWS_EKS_CLUSTER"
    echo "aws_region=$AWS_REGION"
    echo "aws_full_describe=$AWS_FULL_DESCRIBE"
    echo "azure_aks_cluster=$AZURE_AKS_CLUSTER"
    echo "azure_resource_group=$AZURE_RESOURCE_GROUP"
    echo "azure_subscription=$AZURE_SUBSCRIPTION"
    echo "whoami_raw=$WHOAMI_RAW"
    echo "extra_kubeconfigs=${KUBECONFIG_REVIEW_PATHS[*]-}"
  } >"$OUT_DIR/meta.txt"

  APP_NAMESPACES=()
  discover_app_namespaces APP_NAMESPACES
  printf '%s\n' "${APP_NAMESPACES[@]}" >"$OUT_DIR/app-namespaces.txt"

  LEGACY_CLUSTER_COUNT=0
  LEGACY_APP_COUNT=0
  KUBECONFIG_STATIC=-1

  legacy_tokens_cluster

  if [[ ${#APP_NAMESPACES[@]} -gt 0 ]]; then
    legacy_tokens_app_namespaces
    projected_token_check
  else
    log_info "No app namespaces selected (-p / -n / -f); skipping per-namespace legacy/projected checks"
  fi

  kubeconfig_review_all
  kubectl_whoami
  cloud_cluster_snapshots
  write_signoff

  if [[ "$CREATE_TAR" == "1" ]]; then
    local tgz="${OUTPUT_BASE%/}/k8s-auth-token-review-${STAMP}.tgz"
    tar -C "${OUTPUT_BASE%/}" -czf "$tgz" "$(basename "$OUT_DIR")" && log_ok "Archive: $tgz"
  fi

  [[ "$CNT_ERR" -gt 0 ]] && exit 1
  exit 0
}

main "$@"