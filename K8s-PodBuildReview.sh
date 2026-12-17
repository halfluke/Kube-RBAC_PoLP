#!/usr/bin/env bash
#
# K8s-PodBuildReview.sh
#
# Read-only in-pod build review collector for K8S-029 (and similar container SBR checks).
# Works on GKE, EKS, AKS, and self-managed clusters — kubectl only, no cloud APIs.
#
# Cross-cloud usability:
#   | Requirement / behavior              | Vanilla | GKE | EKS | AKS |
#   |-------------------------------------|---------|-----|-----|-----|
#   | kubectl get pod + export pod.yaml   |   Yes   | Yes | Yes | Yes |
#   | pods/exec in-pod review script      |   Yes*  | Yes*| Yes*| Yes*|
#   | Cloud provider API / CLI needed     |    No   | No  | No  | No  |
#   * Needs RBAC pods/exec and a shell in the container (sh/bash). Distroless → ERR per
#     container. Windows containers not supported.
#
# Requirements:
#   - kubectl with pods/exec on target namespaces
#   - A shell in target containers (tries sh, /bin/sh, bash; distroless pods log ERR and continue)
#
# Quick start:
#   chmod +x K8s-PodBuildReview.sh
#   ./K8s-PodBuildReview.sh --prefix vbit- --output ~/k8s-evidence/k8s-029
#   ./K8s-PodBuildReview.sh --namespaces app-frontend,app-api --output /tmp/review
#   ./K8s-PodBuildReview.sh --namespace-file namespaces.txt --exclude-ns pt-netprobe
#
# Namespace selection (at least one): --namespaces, --namespace-file, or --prefix
# Default exclusions when using -p: kube-/gke-/gmp-/amazon-/aws-/azure- prefixes and
#   kube-system, amazon-cloudwatch, aws-observability, gatekeeper-system, azure-arc, etc.
# See --help for --exclude-prefix, --exclude-ns, --phases, --include-init, --no-tar
#
# Output layout:
#   <output>/<UTC-stamp>/
#     meta.txt, namespaces-cluster.txt, pods-<ns>.txt
#     run.log       # console trail [INFO|OK|WARN|ERR]
#     errors.log    # ERR lines only
#     summary.tsv   # per-container OK/ERR
#     reviews/<ns>__<pod>/pod.yaml, containers-<name>.log
#   Tarball: <output>/k8s-pod-build-review-<stamp>.tgz (unless --no-tar)
#
# Known limitations:
#   - Requires a shell in each target container (sh, /bin/sh, or bash). Distroless or minimal
#     images log ERR for that container; the run still exits 0 — triage summary.tsv.
#   - Needs RBAC pods/exec on selected namespaces; denied exec produces ERR rows, not script abort.
#   - Windows node / Windows containers are not supported (Linux-oriented review script).
#   - One sequential exec per container; large fleets can take a long time (no parallelism).
#   - In-pod checks are point-in-time; no guarantee every writable path or binary is enumerated.
#   - Prefix excludes (amazon-/aws-/azure-) can skip app namespaces when using -p; use -n/-f or
#     tune --exclude-* if discovery misses intended namespaces.
#   - Default phase is Running only; Completed/Failed jobs are skipped unless --phases is set.
#   - Sensitive filename grep inside containers is a shallow sample (depth/max count capped).
#
# Exit codes:
#   0 — run finished (per-container failures appear in summary.tsv / errors.log)
#   1 — bad CLI or kubectl missing
#   2 — no namespaces matched after filters
#
# Halfluke: ship alongside GKE-rbac.sh / GKE-ContainerCapabilities.sh in Kube-RBAC_PoLP.
#
set -u

VERSION="1.0.1"

# Defaults
OUTPUT_BASE="${OUTPUT_BASE:-./k8s-pod-build-review}"
CREATE_TAR="${CREATE_TAR:-1}"
INCLUDE_INIT_CONTAINERS="${INCLUDE_INIT_CONTAINERS:-0}"
POD_PHASES="${POD_PHASES:-Running}"
NAMESPACE_PREFIXES=()
NAMESPACE_LIST=()
NAMESPACE_FILE=""
# Platform add-on prefixes (GKE/EKS/AKS); override with --exclude-prefix / --exclude-ns
EXCLUDE_PREFIXES=(kube- gke- gmp- config-management- amazon- aws- azure-)
EXCLUDE_NAMESPACES=(
  kube-system kube-public kube-node-lease
  amazon-cloudwatch aws-observability gatekeeper-system azure-arc
)
KUBECTL="${KUBECTL:-kubectl}"

# Counters (global)
CNT_NS=0
CNT_POD=0
CNT_CONTAINER_ATTEMPT=0
CNT_CONTAINER_OK=0
CNT_ERR=0
CNT_WARN=0

usage() {
  cat <<'EOF'
Usage: K8s-PodBuildReview.sh [options]

Collect read-only in-container build review evidence for methodology K8S-029
(Linux SBR-style checks: user, mounts, writable paths, tooling, SA token, etc.).

Options:
  -o, --output DIR          Output base directory (default: ./k8s-pod-build-review)
  --no-tar                  Skip creating .tgz archive under output base
  -n, --namespaces LIST     Comma-separated namespaces (repeatable)
  -f, --namespace-file FILE One namespace per line (# comments allowed)
  -p, --prefix PREFIX       Include namespaces whose name starts with PREFIX (repeatable)
  --exclude-prefix PREFIX   Skip namespaces with this prefix (repeatable)
  --exclude-ns NAME         Skip exact namespace (repeatable)
  --phases LIST             Comma-separated pod phases (default: Running)
  --include-init            Also review initContainers (default: app containers only)
  -h, --help                Show this help

Namespace selection (at least one required):
  • --namespaces / --namespace-file / --prefix

Examples:
  ./K8s-PodBuildReview.sh -p vbit- -o ~/k8s-evidence/k8s-029
  ./K8s-PodBuildReview.sh -n app-one,app-two -o /tmp/review
  ./K8s-PodBuildReview.sh -f customer-namespaces.txt --exclude-ns pt-netprobe

Exit codes:
  0 — completed (errors may still be logged per container; see errors.log)
  1 — fatal misconfiguration or kubectl not available
  2 — no namespaces matched selection
EOF
}

log() {
  local level="$1"
  shift
  local msg="[$(date -u +%H:%M:%S)] [$level] $*"
  echo "$msg"
  if [[ -n "${RUN_LOG:-}" ]]; then
    echo "$msg" >>"$RUN_LOG"
  fi
  case "$level" in
    ERR)  CNT_ERR=$((CNT_ERR + 1)) ;;
    WARN) CNT_WARN=$((CNT_WARN + 1)) ;;
  esac
}

log_err()  { log "ERR"  "$@"; [[ -n "${ERR_LOG:-}" ]] && echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" >>"$ERR_LOG"; }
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
      --phases) need_arg "$@"; POD_PHASES="$2"; shift 2 ;;
      --include-init) INCLUDE_INIT_CONTAINERS=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) log_err "Unknown option: $1"; usage; exit 1 ;;
    esac
  done
}

need_kubectl() {
  if ! command -v "$KUBECTL" >/dev/null 2>&1; then
    log_err "kubectl not found (KUBECTL=$KUBECTL)"
    exit 1
  fi
  if ! "$KUBECTL" cluster-info >/dev/null 2>&1; then
    log_warn "kubectl cluster-info failed — continuing if context is set"
  fi
}

should_exclude_ns() {
  local ns="$1"
  local x p
  for x in "${EXCLUDE_NAMESPACES[@]}"; do
    [[ "$ns" == "$x" ]] && return 0
  done
  for p in "${EXCLUDE_PREFIXES[@]}"; do
    [[ -n "$p" && "$ns" == "$p"* ]] && return 0
  done
  return 1
}

namespace_selected() {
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

discover_namespaces() {
  local -n _out=$1
  _out=()

  if [[ -n "$NAMESPACE_FILE" ]]; then
    if [[ ! -r "$NAMESPACE_FILE" ]]; then
      log_err "Cannot read namespace file: $NAMESPACE_FILE"
      exit 1
    fi
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%%#*}"
      line="$(echo "$line" | xargs)"
      [[ -z "$line" ]] && continue
      if should_exclude_ns "$line"; then
        log_warn "Excluded namespace from file: $line"
        continue
      fi
      _out+=("$line")
    done <"$NAMESPACE_FILE"
    return
  fi

  if [[ ${#NAMESPACE_LIST[@]} -gt 0 ]]; then
    local n
    for n in "${NAMESPACE_LIST[@]}"; do
      n="$(echo "$n" | xargs)"
      [[ -z "$n" ]] && continue
      if should_exclude_ns "$n"; then
        log_warn "Excluded explicit namespace: $n"
        continue
      fi
      _out+=("$n")
    done
    return
  fi

  if [[ ${#NAMESPACE_PREFIXES[@]} -eq 0 ]]; then
    log_err "No namespaces selected. Use -n, -f, or -p (see --help)."
    exit 1
  fi

  local ns
  while IFS= read -r ns; do
    [[ -z "$ns" ]] && continue
    if namespace_selected "$ns"; then
      _out+=("$ns")
    fi
  done < <("$KUBECTL" get ns -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null)

  if [[ ${#_out[@]} -eq 0 ]]; then
    log_err "No namespaces matched selection (check -p/-n/-f and --exclude-* filters)."
    exit 2
  fi
}

# Runs inside the target container (POSIX sh)
read -r -d '' IN_POD_REVIEW_SCRIPT <<'INPOD' || true
set +e
echo "--- id ---"
id 2>&1
echo "--- uname ---"
uname -a 2>&1
echo "--- passwd (head) ---"
head -n 20 /etc/passwd 2>&1
echo "--- rootfs writability (/) ---"
touch /.__podbuildreview_writetest 2>&1
_rm_rt=$?
rm -f /.__podbuildreview_writetest 2>/dev/null
echo "root_writable_exit=${_rm_rt}"
echo "--- mounts (head) ---"
(cat /proc/1/mountinfo 2>/dev/null || mount) 2>&1 | head -n 40
echo "--- writable dirs (maxdepth 3, sample) ---"
for d in /tmp /var/tmp /app /opt /srv /run /home; do
  if [ -d "$d" ]; then
    echo "# $d"
    find "$d" -maxdepth 3 -type d -writable 2>/dev/null | head -n 25
  fi
done
echo "--- tooling present ---"
for b in sh bash ash wget curl nc ncat netcat python python3 perl gcc cc git vim vi nano; do
  command -v "$b" 2>/dev/null && echo "FOUND $b"
done
echo "--- env variable names only (no values) ---"
env 2>/dev/null | cut -d= -f1 | sort -u | head -n 100
echo "--- service account mount ---"
ls -la /var/run/secrets/kubernetes.io/serviceaccount/ 2>&1
echo "--- capabilities (pid 1) ---"
grep -E "^Cap" /proc/1/status 2>&1
echo "--- sensitive filename hits (sample, depth 4) ---"
for root in /app /opt /srv /etc /home /var/www; do
  [ -d "$root" ] || continue
  find "$root" -maxdepth 4 -type f \
    \( -iname "*password*" -o -iname "*secret*" -o -iname "*.pem" \
       -o -iname "*.key" -o -iname "id_rsa*" \) 2>/dev/null
done | head -n 50
INPOD

exec_container_review() {
  local ns="$1" pod="$2" container="$3" outfile="$4"
  local rc=0
  : >"$outfile"

  {
    echo "=== review namespace=${ns} pod=${pod} container=${container} ==="
  } >>"$outfile"

  if "$KUBECTL" exec -n "$ns" "$pod" -c "$container" -- sh -c "$IN_POD_REVIEW_SCRIPT" >>"$outfile" 2>&1; then
    echo "=== exec_status=OK shell=sh ===" >>"$outfile"
    return 0
  fi

  if "$KUBECTL" exec -n "$ns" "$pod" -c "$container" -- /bin/sh -c "$IN_POD_REVIEW_SCRIPT" >>"$outfile" 2>&1; then
    echo "=== exec_status=OK shell=/bin/sh ===" >>"$outfile"
    return 0
  fi

  if "$KUBECTL" exec -n "$ns" "$pod" -c "$container" -- bash -c "$IN_POD_REVIEW_SCRIPT" >>"$outfile" 2>&1; then
    echo "=== exec_status=OK shell=bash ===" >>"$outfile"
    return 0
  fi

  {
    echo "=== exec_status=FAILED ==="
    echo "Could not run review script (distroless, no shell, or pods/exec denied)."
  } >>"$outfile"
  return 1
}

append_summary_row() {
  local ns="$1" pod="$2" container="$3" status="$4" detail="$5"
  printf '%s\t%s\t%s\t%s\t%s\n' "$ns" "$pod" "$container" "$status" "$detail" >>"$SUMMARY_TSV"
}

main() {
  parse_args "$@"
  need_kubectl

  local STAMP
  STAMP="$(date -u +%Y%m%d-%H%M%S)"
  OUT="${OUTPUT_BASE}/${STAMP}"
  mkdir -p "$OUT/reviews" || { log_err "Cannot create $OUT"; exit 1; }

  RUN_LOG="$OUT/run.log"
  ERR_LOG="$OUT/errors.log"
  SUMMARY_TSV="$OUT/summary.tsv"
  : >"$ERR_LOG"
  printf 'namespace\tpod\tcontainer\tstatus\tdetail\n' >"$SUMMARY_TSV"

  log_info "K8s-PodBuildReview.sh v${VERSION} — output: $OUT"

  local NAMESPACES=()
  discover_namespaces NAMESPACES

  # Deduplicate
  local -A seen=()
  local unique=() ns
  for ns in "${NAMESPACES[@]}"; do
    [[ -n "${seen[$ns]:-}" ]] && continue
    seen[$ns]=1
    unique+=("$ns")
  done
  NAMESPACES=("${unique[@]}")

  if [[ ${#NAMESPACES[@]} -eq 0 ]]; then
    log_err "No namespaces to scan after filters."
    exit 2
  fi

  log_info "Namespaces (${#NAMESPACES[@]}): ${NAMESPACES[*]}"

  {
    echo "context=$("$KUBECTL" config current-context 2>/dev/null || echo unknown)"
    echo "stamp_utc=$STAMP"
    echo "phases=$POD_PHASES"
    echo "include_init=$INCLUDE_INIT_CONTAINERS"
    "$KUBECTL" version 2>/dev/null || true
  } >"$OUT/meta.txt" || log_warn "Could not write meta.txt"

  if ! "$KUBECTL" get ns -o wide >"$OUT/namespaces-cluster.txt" 2>>"$ERR_LOG"; then
    log_warn "kubectl get ns -o wide failed (see errors.log)"
  fi

  IFS=',' read -r -a PHASE_ARR <<<"$POD_PHASES"

  for ns in "${NAMESPACES[@]}"; do
    CNT_NS=$((CNT_NS + 1))
    log_info "=== Namespace: $ns ==="

    if ! "$KUBECTL" get ns "$ns" >/dev/null 2>&1; then
      log_err "Namespace not found or no access: $ns"
      append_summary_row "$ns" "-" "-" "ERR" "namespace not found or forbidden"
      continue
    fi

    if ! "$KUBECTL" get pods -n "$ns" -o wide >"$OUT/pods-${ns}.txt" 2>>"$ERR_LOG"; then
      log_err "kubectl get pods failed for namespace: $ns"
      append_summary_row "$ns" "-" "-" "ERR" "get pods failed"
      continue
    fi

    local phase pod
    for phase in "${PHASE_ARR[@]}"; do
      phase="$(echo "$phase" | xargs)"
      [[ -z "$phase" ]] && continue

      mapfile -t PODS < <(
        "$KUBECTL" get pods -n "$ns" --field-selector="status.phase=${phase}" \
          -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null
      ) || {
        log_err "list pods failed: ns=$ns phase=$phase"
        continue
      }

      if [[ ${#PODS[@]} -eq 0 ]]; then
        log_info "No pods in phase=$phase for ns=$ns"
        continue
      fi

      for pod in "${PODS[@]}"; do
        [[ -z "$pod" ]] && continue
        CNT_POD=$((CNT_POD + 1))
        local safens="${ns//\//_}"
        local safepod="${pod//\//_}"
        local PODDIR="$OUT/reviews/${safens}__${safepod}"
        mkdir -p "$PODDIR"

        if ! "$KUBECTL" get pod "$pod" -n "$ns" -o yaml >"$PODDIR/pod.yaml" 2>>"$ERR_LOG"; then
          log_err "get pod yaml failed: $ns/$pod"
          append_summary_row "$ns" "$pod" "-" "ERR" "get pod yaml failed"
          continue
        fi

        mapfile -t CONTAINERS < <(
          "$KUBECTL" get pod "$pod" -n "$ns" -o jsonpath='{range .spec.containers[*]}{.name}{"\n"}{end}' 2>/dev/null
        )
        local INIT_CONTAINERS=()
        if [[ "$INCLUDE_INIT_CONTAINERS" == "1" ]]; then
          mapfile -t INIT_CONTAINERS < <(
            "$KUBECTL" get pod "$pod" -n "$ns" -o jsonpath='{range .spec.initContainers[*]}{.name}{"\n"}{end}' 2>/dev/null
          )
        fi

        local c ctype
        for ctype in containers initContainers; do
          [[ "$ctype" == "initContainers" && "$INCLUDE_INIT_CONTAINERS" != "1" ]] && continue
          local -a CLIST=()
          if [[ "$ctype" == "containers" ]]; then
            CLIST=("${CONTAINERS[@]}")
          else
            CLIST=("${INIT_CONTAINERS[@]}")
          fi
          for c in "${CLIST[@]}"; do
            [[ -z "$c" ]] && continue
            CNT_CONTAINER_ATTEMPT=$((CNT_CONTAINER_ATTEMPT + 1))
            local csafe="${c//\//_}"
            local CFILE="$PODDIR/${ctype}-${csafe}.log"
            log_info "Review: $ns/$pod ($ctype/$c)"

            if exec_container_review "$ns" "$pod" "$c" "$CFILE"; then
              CNT_CONTAINER_OK=$((CNT_CONTAINER_OK + 1))
              log_ok "Review saved: $ns/$pod/$c"
              append_summary_row "$ns" "$pod" "$c" "OK" "$ctype"
            else
              log_err "Exec review failed: $ns/$pod/$c (see ${CFILE})"
              append_summary_row "$ns" "$pod" "$c" "ERR" "exec failed — $ctype"
            fi
          done
        done
      done
    done
  done

  {
    echo ""
    echo "========== FINAL SUMMARY =========="
    echo "Output directory: $OUT"
    echo "Namespaces scanned: $CNT_NS"
    echo "Pods touched: $CNT_POD"
    echo "Container reviews attempted: $CNT_CONTAINER_ATTEMPT"
    echo "Container reviews OK: $CNT_CONTAINER_OK"
    echo "Warnings (logged): $CNT_WARN"
    echo "Errors (logged): $CNT_ERR"
    echo "Summary TSV: $SUMMARY_TSV"
    echo "Error detail: $ERR_LOG"
    if [[ $CNT_ERR -gt 0 ]]; then
      echo ""
      echo "ERR entries (see run.log for full trail):"
      tail -n 20 "$ERR_LOG" 2>/dev/null || true
    fi
    echo "==================================="
  } | tee -a "$RUN_LOG"

  if [[ "$CREATE_TAR" == "1" ]]; then
    local tgz="${OUTPUT_BASE}/k8s-pod-build-review-${STAMP}.tgz"
    if tar -C "$OUTPUT_BASE" -czf "$tgz" "$(basename "$OUT")" 2>>"$ERR_LOG"; then
      log_ok "Archive: $tgz"
    else
      log_err "Failed to create tarball: $tgz"
    fi
  fi

  # Success exit even with per-container errors — operator reads summary
  exit 0
}

main "$@"