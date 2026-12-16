#!/usr/bin/env python3
"""Read-only CIS Google Kubernetes Engine Benchmark v2.1.0 (12-01-2026) scorer.

Scores the automated recommendations whose pass rule is a configuration value.
Recommendations the benchmark marks Manual are listed and not scored. A command
that fails, including a permissions error, is Manual. It is not a Fail.

The script only calls describe, list, and get. It does not create pods, service
account keys, clusters, or IAM bindings. It stores no credentials and no cluster
names. gcloud uses the active account, or --gcloud-account when that flag is set.
Worker-node file checks use SSH only when --ssh-user is set. They do not start a
privileged pod.

Data collection (before scoring):
+------------------+-------------------------------------------------------------+
| Source           | What is loaded                                              |
+------------------+-------------------------------------------------------------+
| gcloud           | clusters describe; each node-pools describe; services list  |
|                  | (enabled APIs); projects get-iam-policy. Optional: Artifact |
|                  | Registry repos (5.1.1); binauthz policy export (5.1.3);     |
|                  | compute networks subnets describe for cluster subnet (5.6.1). |
| kubectl          | nodes; namespaces; pods -A; deploy,sts,ds,job,cronjob -A;  |
|                  | rolebindings,clusterrolebindings -A; networkpolicy -A;      |
|                  | serviceaccounts -A.                                         |
| SSH              | Only with --ssh-user (and --ssh-key if needed). On each     |
|                  | Ready node internal IP (--node-ips optional): kubelet       |
|                  | kubeconfig and kubelet config path/mode/owner via remote    |
|                  | stat. Requires kubectl nodes for internal IPs.              |
+------------------+-------------------------------------------------------------+

Section 3 worker nodes (SSH only for the automated file checks):
+-------+----------------------------------------------------------+
| Check | Evidence                                                 |
+-------+----------------------------------------------------------+
| 3.1.1 | SSH: kubeconfig file mode (644 or stricter)              |
| 3.1.2 | SSH: kubeconfig ownership root:root                      |
| 3.1.3 | SSH: kubelet config file mode                            |
| 3.1.4 | SSH: kubelet config file ownership root:root             |
+-------+----------------------------------------------------------+
Without --ssh-user these four score MANUAL (SSH was not requested).

Section 4 policies — automated checks in this script:
+-------+--------+------------------+----------------------------------------+
| Check | gcloud | kubectl          | What                                   |
+-------+--------+------------------+----------------------------------------+
| 4.1.4 |        | yes              | default service account on workloads   |
| 4.1.6 |        | yes              | system:masters / cluster-admin binds   |
| 4.1.8 |        | yes              | RBAC not bound to unauthenticated (L2) |
| 4.1.9 |        | yes              | RBAC not bound to all authenticated    |
| 4.3.2 | yes    | yes              | default-deny NetworkPolicy per app NS  |
| 4.4.1 |        | yes              | secrets in env on workloads (L2)       |
+-------+--------+------------------+----------------------------------------+
4.1.1, 4.1.2, 4.1.3, 4.1.5, 4.1.7, 4.2.1, 4.3.1, 4.4.2, 4.6.x are Manual in
the benchmark and are listed but not scored here.

Section 5 managed services — automated checks in this script:
+-------+--------+---------+------------------------------------------------+
| Check | gcloud | kubectl | Notes                                          |
+-------+--------+---------+------------------------------------------------+
| 5.1.1 | yes    |         | enabled APIs + Artifact Registry repo scanning |
| 5.1.3 | yes    |         | cluster binauthz + policy export               |
| 5.2.1 | yes    |         | node pool SA + project IAM                     |
| 5.3.1 | yes    |         | application-layer Secrets encryption (L2)        |
| 5.4.1 | yes    |         | GKE metadata server on pools (L2)                |
| 5.5.1 | yes    |         | COS_CONTAINERD node image                        |
| 5.5.2 | yes    |         | node auto-repair (L2)                            |
| 5.5.3 | yes    |         | node auto-upgrade (L2)                           |
| 5.5.4 | yes    |         | release channel                                |
| 5.5.5 | yes    |         | Shielded GKE nodes                               |
| 5.5.6 | yes    |         | integrity monitoring on pools                    |
| 5.5.7 | yes    |         | Secure Boot on pools (L2)                        |
| 5.6.1 | yes    |         | cluster + subnet (flow logs / intranode) (L2)  |
| 5.6.2 | yes    |         | VPC-native / alias IPs                         |
| 5.6.3 | yes    |         | control plane authorized networks (L2)         |
| 5.6.4 | yes    |         | private endpoint / DNS access (L2)             |
| 5.6.5 | yes    | yes     | private nodes; node external IPs from kubectl  |
| 5.7.1 | yes    |         | logging and monitoring                           |
| 5.8.1 | yes    |         | legacy client certificate issuance disabled    |
| 5.8.3 | yes    |         | ABAC disabled                                  |
| 5.9.2 | yes    |         | CMEK node boot disks (L2)                        |
| 5.10.1| yes    |         | alpha clusters not used                        |
| 5.10.2| yes    | hint    | pool sandbox config; counts gvisor pods; MANUAL|
| 5.10.3| yes    |         | security posture dashboard (L2)                |
+-------+--------+---------+------------------------------------------------+
(L2) runs only with --profile level2. 5.10.2 always returns MANUAL in code.

Level 2 in this benchmark extends Level 1. --profile level1 is the default.
--profile level2 runs both.

Roles, apart from OS Login. Level 1:
  roles/container.viewer
  roles/iam.securityReviewer
Level 2 adds:
  roles/artifactregistry.reader
  roles/binaryauthorization.policyViewer
  roles/compute.networkViewer
The caller must also be inside any VPC Service Controls perimeter that protects
the GKE API. These roles do not grant that.

Usage:
  python3 cis-gke-2.1.0-audit.py \\
    --project PROJECT_ID \\
    --cluster CLUSTER_NAME \\
    --location LOCATION \\
    --ssh-user OS_LOGIN_USER \\
    --ssh-key /path/to/private-key \\
    --gcloud-account USER@DOMAIN \\
    --csv report.csv \\
    --html report.html \\
    --pdf report.pdf
"""

from __future__ import annotations

import argparse
import csv
import datetime
import html
import json
import subprocess
import sys
from dataclasses import dataclass, field


BENCHMARK = "CIS Google Kubernetes Engine (GKE) Benchmark v2.1.0"

# Application namespaces are everything except these platform namespaces.
SYSTEM_NAMESPACE_EXACT = {
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "gmp-system",
    "gke-managed-system",
    "gke-gmp-system",
    "config-connector-system",
    "config-connector-operator-system",
    "istio-system",
    "gatekeeper-system",
    "anthos-identity-service",
}

# Extra project roles that are normal on a GKE node service account.
# roles/container.defaultNodeServiceAccount is required by 5.2.1.
NODE_SA_EXTRA_ROLES = {
    "roles/artifactregistry.reader",
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter",
    "roles/monitoring.viewer",
    "roles/stackdriver.resourceMetadata.writer",
    "roles/container.nodeServiceAccount",
}
NODE_SA_BROAD_ROLES = {
    "roles/owner",
    "roles/editor",
    "roles/iam.securityAdmin",
    "roles/iam.serviceAccountAdmin",
    "roles/iam.serviceAccountUser",
    "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountKeyAdmin",
    "roles/resourcemanager.projectIamAdmin",
    "roles/container.admin",
    "roles/compute.admin",
    "roles/compute.instanceAdmin",
    "roles/compute.instanceAdmin.v1",
}
AUTHENTICATED_DEFAULTS = {
    "system:basic-user",
    "system:discovery",
    "system:public-info-viewer",
}
BINAUTHZ_ENFORCE = {
    "PROJECT_SINGLETON_POLICY_ENFORCE",
    "POLICY_BINDINGS_AND_PROJECT_SINGLETON_POLICY_ENFORCE",
}

TITLES = {
    "3.1.1": ("Level 1", "Automated", "kubeconfig file permissions are 644 or more restrictive"),
    "3.1.2": ("Level 1", "Automated", "kubelet kubeconfig file ownership is root:root"),
    "3.1.3": ("Level 1", "Automated", "kubelet configuration file permissions are 644 or more restrictive"),
    "3.1.4": ("Level 1", "Automated", "kubelet configuration file ownership is root:root"),
    "4.1.1": ("Level 1", "Manual", "cluster-admin ClusterRole is only used when required"),
    "4.1.2": ("Level 1", "Manual", "access to Secrets is minimized"),
    "4.1.3": ("Level 1", "Manual", "wildcard use in Roles and ClusterRoles is minimized"),
    "4.1.4": ("Level 1", "Automated", "default service accounts are not actively used"),
    "4.1.5": ("Level 1", "Manual", "service account tokens are mounted only when API access is required"),
    "4.1.6": ("Level 1", "Automated", "cluster-admin access is not granted through system:masters"),
    "4.1.7": ("Level 1", "Manual", "Bind, Impersonate, and Escalate permissions are limited"),
    "4.1.8": ("Level 2", "Automated", "RBAC is not bound to unauthenticated users and groups"),
    "4.1.9": ("Level 1", "Automated", "RBAC is not bound to all authenticated users"),
    "4.2.1": ("Level 1", "Manual", "baseline or restricted Pod Security Standards on workload namespaces"),
    "4.3.1": ("Level 1", "Manual", "NetworkPolicy enforcement with Dataplane V2 or Calico"),
    "4.3.2": ("Level 2", "Automated", "default deny NetworkPolicies for each workload namespace"),
    "4.4.1": ("Level 2", "Automated", "Secrets are not consumed through environment variables"),
    "4.4.2": ("Level 2", "Manual", "Secret Manager for external workload secret storage"),
    "4.5.1": ("Level 2", "Manual", "image provenance using Binary Authorization"),
    "4.6.1": ("Level 1", "Manual", "namespaces separate workload administration"),
    "4.6.2": ("Level 2", "Manual", "RuntimeDefault seccomp or an approved custom profile"),
    "4.6.3": ("Level 2", "Manual", "hardened security contexts for workload Pods"),
    "4.6.4": ("Level 2", "Manual", "workloads are not deployed in the default namespace"),
    "5.1.1": ("Level 2", "Automated", "Artifact Analysis scanning for Artifact Registry images"),
    "5.1.2": ("Level 2", "Manual", "least privilege IAM access to Artifact Registry repositories"),
    "5.1.3": ("Level 2", "Automated", "Binary Authorization enforcement for image deployments"),
    "5.2.1": ("Level 1", "Automated", "custom least privilege service accounts for node pools"),
    "5.2.2": ("Level 2", "Manual", "dedicated Kubernetes service accounts with Workload Identity"),
    "5.3.1": ("Level 2", "Automated", "application-layer Secrets encryption with a Cloud KMS key"),
    "5.4.1": ("Level 2", "Automated", "GKE metadata server on Standard node pools"),
    "5.5.1": ("Level 1", "Automated", "COS_CONTAINERD node images"),
    "5.5.2": ("Level 2", "Automated", "node auto-repair is enabled"),
    "5.5.3": ("Level 2", "Automated", "node auto-upgrade is enabled"),
    "5.5.4": ("Level 1", "Automated", "cluster is enrolled in a release channel"),
    "5.5.5": ("Level 1", "Automated", "Shielded GKE Nodes are enabled"),
    "5.5.6": ("Level 1", "Automated", "Shielded GKE Node integrity monitoring is enabled"),
    "5.5.7": ("Level 2", "Automated", "Secure Boot is enabled on Shielded node pools"),
    "5.6.1": ("Level 2", "Automated", "VPC Flow Logs and intranode visibility"),
    "5.6.2": ("Level 1", "Automated", "VPC-native cluster with alias IP ranges"),
    "5.6.3": ("Level 2", "Automated", "control plane authorized networks"),
    "5.6.4": ("Level 2", "Automated", "DNS-based access or a private control plane endpoint"),
    "5.6.5": ("Level 1", "Automated", "private nodes without external IP addresses"),
    "5.6.6": ("Level 2", "Manual", "least privilege firewall rules for worker nodes"),
    "5.6.7": ("Level 2", "Manual", "Google-managed SSL certificates for Ingress TLS"),
    "5.7.1": ("Level 1", "Automated", "Cloud Logging and Cloud Monitoring are enabled"),
    "5.7.2": ("Level 2", "Manual", "Linux auditd logging on Container-Optimized OS nodes"),
    "5.8.1": ("Level 1", "Automated", "legacy client certificate issuance is disabled"),
    "5.8.2": ("Level 2", "Manual", "Google Groups for Kubernetes RBAC"),
    "5.8.3": ("Level 1", "Automated", "legacy ABAC authorization is disabled"),
    "5.9.1": ("Level 2", "Manual", "CMEK protected StorageClasses for Persistent Disk volumes"),
    "5.9.2": ("Level 2", "Automated", "CMEK protected boot disks for node pools"),
    "5.10.1": ("Level 1", "Automated", "alpha clusters are not used"),
    "5.10.2": ("Level 2", "Automated", "GKE Sandbox for untrusted or high risk workloads"),
    "5.10.3": ("Level 2", "Automated", "GKE security posture dashboard"),
}


@dataclass
class Result:
    check_id: str
    status: str
    detail: str


@dataclass
class Inventory:
    project: str
    cluster_name: str
    location: str
    cluster: dict = field(default_factory=dict)
    pools: list = field(default_factory=list)
    services: set = field(default_factory=set)
    nodes: list = field(default_factory=list)
    namespaces: list = field(default_factory=list)
    pods: list = field(default_factory=list)
    workloads: list = field(default_factory=list)
    bindings: list = field(default_factory=list)
    policies: list = field(default_factory=list)
    service_accounts: list = field(default_factory=list)
    kubectl_error: str = ""
    gcloud_error: str = ""
    iam_policy: dict | None = None
    iam_error: str = ""
    repositories: list | None = None
    repositories_error: str = ""
    binauthz_policy: str = ""
    binauthz_error: str = ""
    subnet: dict | None = None
    subnet_error: str = ""
    node_files: dict = field(default_factory=dict)
    node_file_error: str = ""


def sort_key(check_id: str) -> tuple:
    return tuple(int(part) for part in check_id.split("."))


def dig(obj, path, default=None):
    current = obj
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return default
        current = current[part]
    return current


def is_system_namespace(name: str) -> bool:
    return (
        name in SYSTEM_NAMESPACE_EXACT
        or name.startswith("kube-")
        or name.startswith("gke-")
        or name.startswith("gmp-")
    )


def mode_is_644_or_stricter(mode_text: str) -> bool:
    mode = int(str(mode_text).strip(), 8)
    return (mode & 0o777 & ~0o644) == 0


def progress(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def run(argv: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        argv,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )


GCLOUD_ACCOUNT = None


def gcloud_command(args: list[str], json_output: bool = False) -> list[str]:
    command = ["gcloud", "--quiet"]
    if GCLOUD_ACCOUNT:
        command.append(f"--account={GCLOUD_ACCOUNT}")
    command.extend(args)
    if json_output:
        command.append("--format=json")
    return command


def gcloud_identity() -> str:
    if GCLOUD_ACCOUNT:
        return GCLOUD_ACCOUNT
    proc = run(["gcloud", "--quiet", "config", "get-value", "account"], timeout=30)
    account = (proc.stdout or "").strip()
    if account in {"", "(unset)"}:
        return "the active gcloud account"
    return account


def gcloud_json(args: list[str], timeout: int = 120):
    proc = run(gcloud_command(args, json_output=True), timeout=timeout)
    if proc.returncode != 0:
        message = (proc.stderr or proc.stdout or "gcloud failed").strip()
        last = message.splitlines()[-1][:400]
        if "PERMISSION_DENIED" in message or "AUTH_PERMISSION_DENIED" in message:
            raise RuntimeError(
                f"AUTH_PERMISSION_DENIED for {gcloud_identity()}. "
                "This identity cannot read the cluster. Pass --gcloud-account for an account that can. "
                "That flag does not change the active gcloud account."
            )
        raise RuntimeError(last)
    text = proc.stdout.strip()
    if not text:
        return None
    return json.loads(text)


def kubectl_json(args: list[str]):
    proc = run(["kubectl", *args, "-o", "json"], timeout=180)
    if proc.returncode != 0:
        message = (proc.stderr or proc.stdout or "kubectl failed").strip()
        raise RuntimeError(message.splitlines()[-1][:400])
    return json.loads(proc.stdout or "{}")


def cap(items: list[str], limit: int = 12) -> str:
    shown = items[:limit]
    extra = len(items) - len(shown)
    text = "; ".join(shown)
    if extra:
        text += f"; and {extra} more"
    return text


def pod_spec(obj: dict) -> dict:
    spec = obj.get("spec") or {}
    kind = obj.get("kind")
    if kind == "CronJob":
        return dig(spec, "jobTemplate.spec.template.spec", {}) or {}
    if kind == "Pod":
        return spec
    return dig(spec, "template.spec", {}) or {}


def workload_uses_secret_env(obj: dict) -> list[str]:
    found = []
    spec = pod_spec(obj)
    containers = (spec.get("containers") or []) + (spec.get("initContainers") or [])
    for container in containers:
        name = container.get("name") or "?"
        if any((item.get("valueFrom") or {}).get("secretKeyRef") for item in container.get("env") or []):
            found.append(f"{name}:secretKeyRef")
        if any(item.get("secretRef") for item in container.get("envFrom") or []):
            found.append(f"{name}:secretRef")
    return found


def object_ref(obj: dict) -> str:
    meta = obj.get("metadata") or {}
    namespace = meta.get("namespace") or "-"
    return f"{obj.get('kind')}/{namespace}/{meta.get('name')}"


def binding_subjects(binding: dict, kind: str, name: str) -> bool:
    for subject in binding.get("subjects") or []:
        if subject.get("kind") == kind and subject.get("name") == name:
            return True
    return False


def default_service_account_subject(binding: dict) -> str | None:
    for subject in binding.get("subjects") or []:
        if subject.get("kind") == "ServiceAccount" and subject.get("name") == "default":
            namespace = subject.get("namespace") or (binding.get("metadata") or {}).get("namespace") or "-"
            binding_name = (binding.get("metadata") or {}).get("name")
            return f"{binding.get('kind')}/{namespace}/{binding_name}"
    return None


def policy_selects_all_pods(policy: dict) -> bool:
    selector = dig(policy, "spec.podSelector", {})
    return selector in ({}, None)


def direction_denied(policy: dict, direction: str) -> bool:
    if not policy_selects_all_pods(policy):
        return False
    kind = "Ingress" if direction == "ingress" else "Egress"
    if kind not in (dig(policy, "spec.policyTypes", []) or []):
        return False
    rules = dig(policy, f"spec.{direction}")
    return not rules


def direction_allows_all(policy: dict, direction: str) -> bool:
    if not policy_selects_all_pods(policy):
        return False
    rules = dig(policy, f"spec.{direction}")
    if not rules:
        return False
    peer_key = "from" if direction == "ingress" else "to"
    for rule in rules:
        if not rule:
            return True
        peers = rule.get(peer_key)
        if not peers and "ports" not in rule:
            return True
        for peer in peers or []:
            cidr = dig(peer, "ipBlock.cidr")
            if cidr in {"0.0.0.0/0", "::/0"}:
                return True
    return False


def parse_time(value: str | None) -> datetime.datetime | None:
    if not value:
        return None
    text = value.replace("Z", "+00:00")
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed


def exclusion_is_active(exclusion: dict, now: datetime.datetime) -> bool:
    end = parse_time((exclusion.get("endTime") or exclusion.get("end_time")))
    return end is None or end > now


def is_default_compute_sa(email: str, project_number: str | None) -> bool:
    value = (email or "").strip()
    if value in {"", "default"}:
        return True
    if value.endswith("-compute@developer.gserviceaccount.com"):
        return True
    if project_number and value == f"{project_number}-compute@developer.gserviceaccount.com":
        return True
    return False


def member_roles(policy: dict, email: str) -> list[str]:
    wanted = f"serviceAccount:{email}"
    roles = []
    for binding in policy.get("bindings") or []:
        members = binding.get("members") or []
        if wanted in members:
            roles.append(binding.get("role") or "")
    return sorted(set(roles))


def service_names(services_json) -> set[str]:
    names = set()
    for item in services_json or []:
        config_name = dig(item, "config.name")
        raw_name = item.get("name") or ""
        if config_name:
            names.add(config_name)
        if "/" in raw_name:
            names.add(raw_name.rsplit("/", 1)[-1])
    return names


def yaml_block_field(block: str, field_name: str) -> str | None:
    prefix = f"{field_name}:"
    for line in block.splitlines():
        stripped = line.strip()
        if stripped.startswith(prefix):
            return stripped.split(":", 1)[1].strip().strip("'\"")
    return None


def top_level_blocks(text: str) -> dict[str, str]:
    blocks: dict[str, list[str]] = {}
    current = None
    for line in text.splitlines():
        if line and not line.startswith((" ", "\t", "#")) and ":" in line:
            current = line.split(":", 1)[0].strip()
            blocks[current] = [line]
        elif current:
            blocks[current].append(line)
    return {key: "\n".join(value) for key, value in blocks.items()}


def broad_cidr(cidr: str) -> bool:
    return cidr in {"0.0.0.0/0", "::/0"} or cidr.endswith("/0")


def authorized_networks(cluster: dict) -> dict:
    return cluster.get("masterAuthorizedNetworksConfig") or {}


def private_endpoint_only(cluster: dict) -> bool:
    endpoints = cluster.get("controlPlaneEndpointsConfig") or {}
    if endpoints:
        ip_config = endpoints.get("ipEndpointsConfig") or {}
        return bool(ip_config.get("enabled")) and ip_config.get("enablePublicEndpoint") is False and bool(
            ip_config.get("privateEndpoint")
        )
    private = cluster.get("privateClusterConfig") or {}
    return private.get("enablePrivateEndpoint") is True and bool(private.get("privateEndpoint"))


def dns_only(cluster: dict) -> bool:
    endpoints = cluster.get("controlPlaneEndpointsConfig") or {}
    dns = endpoints.get("dnsEndpointConfig") or {}
    ip_config = endpoints.get("ipEndpointsConfig") or {}
    return bool(dns.get("endpoint")) and dns.get("allowExternalTraffic") is True and ip_config.get("enabled") is False


def public_endpoint_enabled(cluster: dict) -> bool:
    endpoints = cluster.get("controlPlaneEndpointsConfig") or {}
    if endpoints:
        ip_config = endpoints.get("ipEndpointsConfig") or {}
        return bool(ip_config.get("enabled")) and ip_config.get("enablePublicEndpoint") is True
    private = cluster.get("privateClusterConfig") or {}
    if private.get("enablePrivateEndpoint") is True:
        return False
    return bool(private.get("publicEndpoint"))


def subnet_parts(cluster: dict) -> tuple[str | None, str | None]:
    raw = cluster.get("subnetwork") or dig(cluster, "networkConfig.subnetwork") or ""
    if "/subnetworks/" in raw and "/regions/" in raw:
        region = raw.split("/regions/", 1)[1].split("/", 1)[0]
        name = raw.rsplit("/", 1)[-1]
        return name, region
    location = cluster.get("location") or ""
    region = location if location.count("-") == 2 else location
    # A zonal location ends in a zone letter. The subnet region drops that letter.
    if region.count("-") == 2:
        region = region.rsplit("-", 1)[0]
    return (raw or None), (region or None)


def pool_nodes(inventory: Inventory, pool_name: str) -> list[dict]:
    matched = []
    for node in inventory.nodes:
        labels = dig(node, "metadata.labels", {}) or {}
        if labels.get("cloud.google.com/gke-nodepool") == pool_name:
            matched.append(node)
    return matched


def node_has_external_ip(node: dict) -> bool:
    for address in dig(node, "status.addresses", []) or []:
        if address.get("type") == "ExternalIP" and address.get("address"):
            return True
    return False


def shielded_enabled(cluster: dict) -> bool | None:
    value = cluster.get("shieldedNodes")
    if isinstance(value, dict):
        enabled = value.get("enabled")
        if isinstance(enabled, bool):
            return enabled
        return None
    if isinstance(value, bool):
        return value
    return None


def manual(check_id: str, detail: str) -> Result:
    return Result(check_id, "MANUAL", detail)


def done(check_id: str, status: str, detail: str) -> Result:
    return Result(check_id, status, detail)


def selected(check_id: str, profile: str, only: set[str] | None) -> bool:
    level, _, _ = TITLES[check_id]
    if only and check_id not in only:
        return False
    if profile == "level1":
        return level == "Level 1"
    return True


def collect(args, inventory: Inventory) -> None:
    try:
        progress("reading the cluster")
        inventory.cluster = gcloud_json(
            [
                "container",
                "clusters",
                "describe",
                args.cluster,
                f"--location={args.location}",
                f"--project={args.project}",
            ]
        )
        listed = gcloud_json(
            [
                "container",
                "node-pools",
                "list",
                f"--cluster={args.cluster}",
                f"--location={args.location}",
                f"--project={args.project}",
            ]
        )
        inventory.pools = []
        for item in listed or []:
            name = item.get("name")
            progress(f"reading node pool {name}")
            described = gcloud_json(
                [
                    "container",
                    "node-pools",
                    "describe",
                    name,
                    f"--cluster={args.cluster}",
                    f"--location={args.location}",
                    f"--project={args.project}",
                ]
            )
            inventory.pools.append(described)
        progress("reading enabled APIs")
        services = gcloud_json(["services", "list", "--enabled", f"--project={args.project}"])
        inventory.services = service_names(services)
    except (RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        inventory.gcloud_error = str(exc)
        progress(f"gcloud failed: {exc}")

    try:
        progress("reading nodes")
        inventory.nodes = kubectl_json(["get", "nodes"]).get("items") or []
        progress("reading namespaces")
        inventory.namespaces = kubectl_json(["get", "ns"]).get("items") or []
        progress("reading pods")
        inventory.pods = kubectl_json(["get", "pods", "-A"]).get("items") or []
        progress("reading workloads")
        inventory.workloads = kubectl_json(["get", "deploy,sts,ds,job,cronjob", "-A"]).get("items") or []
        progress("reading RBAC bindings")
        inventory.bindings = kubectl_json(["get", "rolebindings,clusterrolebindings", "-A"]).get("items") or []
        progress("reading network policies")
        inventory.policies = kubectl_json(["get", "networkpolicy", "-A"]).get("items") or []
        progress("reading service accounts")
        inventory.service_accounts = kubectl_json(["get", "serviceaccounts", "-A"]).get("items") or []
    except (RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        inventory.kubectl_error = str(exc)
        progress(f"kubectl failed: {exc}")

    if inventory.cluster and not inventory.gcloud_error:
        try:
            progress("reading the project IAM policy")
            inventory.iam_policy = gcloud_json(["projects", "get-iam-policy", args.project])
        except (RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
            inventory.iam_error = str(exc)
            progress(f"project IAM policy was not readable: {exc}")
        if selected("5.1.1", args.profile, args.only):
            progress("reading Artifact Registry repositories")
            collect_repositories(args, inventory)
        if selected("5.1.3", args.profile, args.only):
            progress("reading the Binary Authorization policy")
            collect_binauthz(args, inventory)
        if selected("5.6.1", args.profile, args.only):
            progress("reading the cluster subnet")
            collect_subnet(args, inventory)
    if args.ssh_user and not inventory.kubectl_error:
        collect_node_files(args, inventory)


def collect_repositories(args, inventory: Inventory) -> None:
    try:
        locations = gcloud_json(["artifacts", "locations", "list", f"--project={args.project}"])
    except (RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        inventory.repositories_error = str(exc)
        return
    repos = []
    errors = []
    for location in locations or []:
        name = location.get("name") or ""
        short = name.rsplit("/", 1)[-1]
        if not short:
            continue
        try:
            found = gcloud_json(
                [
                    "artifacts",
                    "repositories",
                    "list",
                    f"--location={short}",
                    f"--project={args.project}",
                ],
                timeout=60,
            )
            repos.extend(found or [])
        except (RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
            errors.append(f"{short}: {exc}")
    inventory.repositories = repos
    if errors and not repos:
        inventory.repositories_error = errors[0]


def collect_binauthz(args, inventory: Inventory) -> None:
    proc = run(gcloud_command(["container", "binauthz", "policy", "export", f"--project={args.project}"]))
    if proc.returncode != 0:
        inventory.binauthz_error = (proc.stderr or proc.stdout or "policy export failed").strip().splitlines()[-1][:400]
        return
    inventory.binauthz_policy = proc.stdout


def collect_subnet(args, inventory: Inventory) -> None:
    name, region = subnet_parts(inventory.cluster)
    if not name or not region:
        inventory.subnet_error = "cluster subnet name or region was not in the cluster description"
        return
    try:
        inventory.subnet = gcloud_json(
            ["compute", "networks", "subnets", "describe", name, f"--region={region}", f"--project={args.project}"]
        )
    except (RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
        inventory.subnet_error = str(exc)


def collect_node_files(args, inventory: Inventory) -> None:
    ready = []
    for node in inventory.nodes:
        conditions = dig(node, "status.conditions", []) or []
        is_ready = any(item.get("type") == "Ready" and item.get("status") == "True" for item in conditions)
        if not is_ready:
            continue
        addresses = dig(node, "status.addresses", []) or []
        internal = next((item.get("address") for item in addresses if item.get("type") == "InternalIP"), None)
        if args.node_ips and internal not in args.node_ips:
            continue
        if internal:
            ready.append((node["metadata"]["name"], internal))
    if not ready:
        inventory.node_file_error = "no Ready node internal IP was available"
        return
    for name, ip in ready:
        progress(f"reading kubelet files on {name} ({ip})")
        inventory.node_files[name] = ssh_node_stat(args, ip)


def ssh_node_stat(args, ip: str) -> dict:
    remote = r"""
set -eu
cmdline() { tr '\0' '\n' < /proc/$(pgrep -xo kubelet)/cmdline; }
if cmdline >/tmp/kubelet-cmdline 2>/dev/null; then
  :
elif sudo -n sh -c 'tr "\0" "\n" < /proc/$(pgrep -xo kubelet)/cmdline' >/tmp/kubelet-cmdline 2>/dev/null; then
  :
else
  echo ERROR=kubelet command line was not readable
  exit 0
fi
path_for() { awk -v flag="$1" 'prev==flag {print; exit} {prev=$0} $0 ~ ("^" flag "=") {split($0, a, "="); print a[2]; exit}' /tmp/kubelet-cmdline; }
kcfg=$(path_for --kubeconfig)
cfg=$(path_for --config)
stat_one() {
  target=$1
  label=$2
  if [ -z "$target" ]; then echo "$label=MISSING"; return; fi
  if line=$(stat -c '%a %U:%G' "$target" 2>/dev/null); then echo "$label=$target $line"; return; fi
  if line=$(sudo -n stat -c '%a %U:%G' "$target" 2>/dev/null); then echo "$label=$target $line"; return; fi
  echo "$label=UNREADABLE $target"
}
stat_one "$kcfg" KUBECONFIG
stat_one "$cfg" KUBELET_CONFIG
"""
    argv = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]
    if args.ssh_key:
        argv.extend(["-i", args.ssh_key])
    argv.append(f"{args.ssh_user}@{ip}")
    argv.append(remote)
    try:
        proc = run(argv, timeout=40)
    except subprocess.TimeoutExpired:
        return {"error": "ssh timed out"}
    if proc.returncode != 0 and "KUBECONFIG=" not in proc.stdout:
        message = (proc.stderr or proc.stdout or "ssh failed").strip().splitlines()
        return {"error": message[-1][:300] if message else "ssh failed"}
    parsed = {"error": ""}
    for line in proc.stdout.splitlines():
        if line.startswith("ERROR="):
            parsed["error"] = line.split("=", 1)[1]
        elif line.startswith("KUBECONFIG="):
            parsed["kubeconfig"] = line.split("=", 1)[1]
        elif line.startswith("KUBELET_CONFIG="):
            parsed["kubelet_config"] = line.split("=", 1)[1]
    return parsed


def parse_stat(value: str | None) -> tuple[str | None, str | None, str | None]:
    if not value or value.startswith("MISSING") or value.startswith("UNREADABLE"):
        return None, None, value
    parts = value.split()
    if len(parts) < 3:
        return None, None, value
    path, mode, owner = parts[0], parts[1], parts[2]
    return path, mode, owner


def node_file_result(inventory: Inventory, check_id: str, kind: str, want_owner: bool) -> Result:
    if inventory.node_file_error:
        return manual(check_id, inventory.node_file_error)
    if not inventory.node_files:
        return manual(check_id, "SSH was not requested, so the node files were not read")
    bad = []
    unread = []
    good = []
    for node, info in sorted(inventory.node_files.items()):
        if info.get("error"):
            unread.append(f"{node}: {info['error']}")
            continue
        raw = info.get("kubeconfig" if kind == "kubeconfig" else "kubelet_config")
        path, mode, owner = parse_stat(raw)
        if path is None:
            unread.append(f"{node}: {raw or 'path not found'}")
            continue
        if want_owner:
            ok = owner == "root:root"
            shown = owner
        else:
            ok = mode_is_644_or_stricter(mode)
            shown = mode
        if ok:
            good.append(f"{node} {path} {shown}")
        else:
            bad.append(f"{node} {path} {shown}")
    if bad:
        return done(check_id, "FAIL", cap(bad))
    if unread:
        return manual(check_id, cap(unread + good))
    if not good:
        return manual(check_id, "no node file was read")
    return done(check_id, "PASS", cap(good))


def require_gcloud(inventory: Inventory, check_id: str) -> Result | None:
    if inventory.gcloud_error:
        return manual(check_id, f"gcloud did not return the cluster: {inventory.gcloud_error}")
    if not inventory.cluster:
        return manual(check_id, "cluster description was empty")
    return None


def require_kubectl(inventory: Inventory, check_id: str) -> Result | None:
    if inventory.kubectl_error:
        return manual(check_id, f"kubectl did not return cluster objects: {inventory.kubectl_error}")
    return None


def check_4_1_4(inventory: Inventory) -> Result:
    blocked = require_kubectl(inventory, "4.1.4")
    if blocked:
        return blocked
    used = []
    for obj in inventory.workloads + [pod for pod in inventory.pods if not dig(pod, "metadata.ownerReferences")]:
        namespace = dig(obj, "metadata.namespace", "")
        if is_system_namespace(namespace):
            continue
        account = pod_spec(obj).get("serviceAccountName")
        if not account or account == "default":
            used.append(f"{object_ref(obj)} serviceAccountName={account or '<omitted>'}")
    bound = []
    for binding in inventory.bindings:
        ref = default_service_account_subject(binding)
        if not ref:
            continue
        namespace = ref.split("/")[1]
        if is_system_namespace(namespace):
            continue
        bound.append(ref)
    if used or bound:
        return done("4.1.4", "FAIL", cap(used + bound))
    return done("4.1.4", "PASS", "application workloads set a dedicated service account, and the default account has no application binding")


def check_masters(inventory: Inventory) -> Result:
    blocked = require_kubectl(inventory, "4.1.6")
    if blocked:
        return blocked
    extra = []
    for binding in inventory.bindings:
        if not binding_subjects(binding, "Group", "system:masters"):
            continue
        name = dig(binding, "metadata.name")
        role = dig(binding, "roleRef.name")
        kind = binding.get("kind")
        if kind == "ClusterRoleBinding" and name == "cluster-admin" and role == "cluster-admin":
            continue
        extra.append(f"{kind}/{dig(binding, 'metadata.namespace', '-')} / {name} -> {role}")
    if extra:
        return done("4.1.6", "FAIL", cap(extra))
    return done(
        "4.1.6",
        "PASS",
        "the only system:masters ClusterRoleBinding is the default cluster-admin binding. Identity-provider group membership is not in the Kubernetes API",
    )


def check_unauthenticated(inventory: Inventory) -> Result:
    blocked = require_kubectl(inventory, "4.1.8")
    if blocked:
        return blocked
    bad = []
    for binding in inventory.bindings:
        name = dig(binding, "metadata.name")
        kind = binding.get("kind")
        namespace = dig(binding, "metadata.namespace", "-")
        if binding_subjects(binding, "User", "system:anonymous"):
            bad.append(f"anonymous {kind}/{namespace}/{name}")
        if binding_subjects(binding, "Group", "system:unauthenticated"):
            if not (kind == "ClusterRoleBinding" and name == "system:public-info-viewer"):
                bad.append(f"unauthenticated {kind}/{namespace}/{name}")
    if bad:
        return done("4.1.8", "FAIL", cap(bad))
    return done("4.1.8", "PASS", "no custom binding grants system:anonymous or system:unauthenticated")


def check_authenticated(inventory: Inventory) -> Result:
    blocked = require_kubectl(inventory, "4.1.9")
    if blocked:
        return blocked
    bad = []
    for binding in inventory.bindings:
        if not binding_subjects(binding, "Group", "system:authenticated"):
            continue
        name = dig(binding, "metadata.name")
        kind = binding.get("kind")
        if kind == "ClusterRoleBinding" and name in AUTHENTICATED_DEFAULTS:
            continue
        bad.append(f"{kind}/{dig(binding, 'metadata.namespace', '-')} / {name}")
    if bad:
        return done("4.1.9", "FAIL", cap(bad))
    return done("4.1.9", "PASS", "system:authenticated is limited to system:basic-user, system:discovery, and system:public-info-viewer")


def enforcement_ok(cluster: dict) -> tuple[bool, str]:
    datapath = dig(cluster, "networkConfig.datapathProvider")
    addon_disabled = dig(cluster, "addonsConfig.networkPolicyConfig.disabled")
    if datapath == "ADVANCED_DATAPATH":
        return True, "ADVANCED_DATAPATH"
    enabled = dig(cluster, "networkPolicy.enabled")
    provider = dig(cluster, "networkPolicy.provider")
    if datapath == "LEGACY_DATAPATH" and enabled is True and provider == "CALICO" and addon_disabled is False:
        return True, "LEGACY_DATAPATH CALICO"
    return False, f"datapath={datapath} networkPolicy.enabled={enabled} provider={provider} addonDisabled={addon_disabled}"


def workload_namespaces(inventory: Inventory) -> list[str]:
    names = set()
    for obj in inventory.pods + inventory.workloads:
        namespace = dig(obj, "metadata.namespace")
        if namespace and not is_system_namespace(namespace):
            names.add(namespace)
    return sorted(names)


def check_default_deny(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "4.3.2") or require_kubectl(inventory, "4.3.2")
    if blocked:
        return blocked
    ok, detail = enforcement_ok(inventory.cluster)
    if not ok:
        return done("4.3.2", "FAIL", f"NetworkPolicy enforcement is not Dataplane V2 or Calico ({detail})")
    missing = []
    allow_all = []
    for namespace in workload_namespaces(inventory):
        policies = [item for item in inventory.policies if dig(item, "metadata.namespace") == namespace]
        ingress = any(direction_denied(item, "ingress") for item in policies)
        egress = any(direction_denied(item, "egress") for item in policies)
        if not ingress or not egress:
            missing.append(f"{namespace} ingress={ingress} egress={egress}")
        if any(direction_allows_all(item, "ingress") or direction_allows_all(item, "egress") for item in policies):
            allow_all.append(namespace)
    if missing or allow_all:
        parts = []
        if missing:
            parts.append("missing default deny: " + cap(missing))
        if allow_all:
            parts.append("allow-all policy: " + cap(allow_all))
        return done("4.3.2", "FAIL", " ".join(parts))
    return done("4.3.2", "PASS", f"{detail}; each workload namespace has an all-pod ingress and egress default deny")


def check_secret_env(inventory: Inventory) -> Result:
    blocked = require_kubectl(inventory, "4.4.1")
    if blocked:
        return blocked
    found = []
    seen = set()
    objects = inventory.workloads + [pod for pod in inventory.pods if not dig(pod, "metadata.ownerReferences")]
    for obj in objects:
        namespace = dig(obj, "metadata.namespace", "")
        if is_system_namespace(namespace):
            continue
        hits = workload_uses_secret_env(obj)
        if not hits:
            continue
        ref = object_ref(obj)
        if ref in seen:
            continue
        seen.add(ref)
        found.append(f"{ref} {','.join(hits)}")
    if found:
        return done("4.4.1", "FAIL", "application workloads reference a Secret from the environment: " + cap(found))
    return done("4.4.1", "PASS", "no application workload references a Secret through env or envFrom")


def check_scanning(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.1.1")
    if blocked:
        return blocked
    required = ["artifactregistry.googleapis.com", "containerscanning.googleapis.com"]
    missing = [name for name in required if name not in inventory.services]
    if missing:
        return done("5.1.1", "FAIL", "enabled APIs are missing: " + ", ".join(missing))
    if inventory.repositories_error:
        return manual("5.1.1", f"APIs are enabled; repository list failed: {inventory.repositories_error}")
    disabled = []
    considered = 0
    for repo in inventory.repositories or []:
        if repo.get("format") != "DOCKER":
            continue
        mode = repo.get("mode") or "STANDARD_REPOSITORY"
        if mode not in {"STANDARD_REPOSITORY", "REMOTE_REPOSITORY"}:
            continue
        considered += 1
        state = dig(repo, "vulnerabilityScanningConfig.enablementState")
        config = dig(repo, "vulnerabilityScanningConfig.enablementConfig")
        if state == "SCANNING_DISABLED" or config == "DISABLED":
            disabled.append(f"{repo.get('name')} {state or config}")
    # The v2.1.0 audit sentence says repositories should not show SCANNING_ACTIVE.
    # The control is to enable scanning, and the next sentence says scanning can be
    # disabled per repository. SCANNING_DISABLED is the failure.
    if disabled:
        return done("5.1.1", "FAIL", cap(disabled))
    return done("5.1.1", "PASS", f"Container Scanning is enabled; {considered} standard or remote Docker repositories are not disabled")


def binauthz_rule(inventory: Inventory) -> tuple[str | None, str | None, str]:
    blocks = top_level_blocks(inventory.binauthz_policy)
    cluster_rules = blocks.get("clusterAdmissionRules", "")
    if inventory.cluster_name and inventory.cluster_name in cluster_rules:
        evaluation = yaml_block_field(cluster_rules, "evaluationMode")
        enforcement = yaml_block_field(cluster_rules, "enforcementMode")
        return evaluation, enforcement, "clusterAdmissionRules"
    default_rule = blocks.get("defaultAdmissionRule", "")
    return (
        yaml_block_field(default_rule, "evaluationMode"),
        yaml_block_field(default_rule, "enforcementMode"),
        "defaultAdmissionRule",
    )


def check_binauthz(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.1.3")
    if blocked:
        return blocked
    mode = dig(inventory.cluster, "binaryAuthorization.evaluationMode")
    if mode not in BINAUTHZ_ENFORCE:
        return done("5.1.3", "FAIL", f"binaryAuthorization.evaluationMode={mode or '<unset>'}")
    if inventory.binauthz_error:
        return manual("5.1.3", f"cluster enforcement is {mode}; policy export failed: {inventory.binauthz_error}")
    evaluation, enforcement, source = binauthz_rule(inventory)
    if evaluation is None:
        return manual("5.1.3", f"cluster enforcement is {mode}; {source} evaluationMode was not readable")
    if evaluation == "ALWAYS_ALLOW" or enforcement == "DRYRUN_AUDIT_LOG_ONLY":
        return done("5.1.3", "FAIL", f"{source} evaluationMode={evaluation} enforcementMode={enforcement}")
    if enforcement not in {None, "ENFORCED_BLOCK_AND_AUDIT_LOG"}:
        return manual("5.1.3", f"{source} evaluationMode={evaluation} enforcementMode={enforcement}")
    return done("5.1.3", "PASS", f"{mode}; {source} evaluationMode={evaluation} enforcementMode={enforcement}")


def check_node_sa(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.2.1")
    if blocked:
        return blocked
    accounts = {}
    defaults = []
    for pool in inventory.pools:
        email = dig(pool, "config.serviceAccount") or ""
        accounts.setdefault(email, []).append(pool.get("name"))
        if is_default_compute_sa(email, None):
            defaults.append(f"{pool.get('name')}={email or 'default'}")
    if defaults:
        return done("5.2.1", "FAIL", "node pool uses the Compute Engine default service account: " + cap(defaults))
    if inventory.iam_error:
        return manual("5.2.1", "node pools use a custom service account; project IAM could not be read: " + inventory.iam_error)
    problems = []
    reviews = []
    for email, pools in accounts.items():
        roles = member_roles(inventory.iam_policy or {}, email)
        broad = sorted(set(roles) & NODE_SA_BROAD_ROLES)
        if broad:
            problems.append(f"{email} broad roles {', '.join(broad)}")
            continue
        if "roles/container.defaultNodeServiceAccount" not in roles:
            problems.append(f"{email} missing roles/container.defaultNodeServiceAccount; roles={', '.join(roles) or '<none>'}")
            continue
        extra = [role for role in roles if role != "roles/container.defaultNodeServiceAccount" and role not in NODE_SA_EXTRA_ROLES]
        if extra:
            reviews.append(f"{email} additional roles {', '.join(extra)}")
    if problems:
        return done("5.2.1", "FAIL", cap(problems))
    if reviews:
        return manual("5.2.1", "custom service accounts are set; additional roles need an owner decision: " + cap(reviews))
    listed = ", ".join(f"{email} ({', '.join(pools)})" for email, pools in accounts.items())
    return done("5.2.1", "PASS", listed)


def check_secrets_cmek(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.3.1")
    if blocked:
        return blocked
    state = dig(inventory.cluster, "databaseEncryption.state")
    current = dig(inventory.cluster, "databaseEncryption.currentState")
    key_name = dig(inventory.cluster, "databaseEncryption.keyName")
    good_state = state in {"ENCRYPTED", "ALL_OBJECTS_ENCRYPTION_ENABLED"} or current in {
        "CURRENT_STATE_ENCRYPTED",
        "CURRENT_STATE_ALL_OBJECTS_ENCRYPTION_ENABLED",
    }
    if state in {"DECRYPTED", "DECRYPTION_ERROR"} or current in {"CURRENT_STATE_DECRYPTED"}:
        return done("5.3.1", "FAIL", f"state={state} currentState={current}")
    if "PENDING" in {state, current}:
        return manual("5.3.1", f"encryption update is pending: state={state} currentState={current}")
    if good_state and key_name:
        return done("5.3.1", "PASS", f"state={state or current} key={key_name}")
    return done("5.3.1", "FAIL", f"state={state} currentState={current} key={key_name or '<unset>'}")


def check_metadata_server(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.4.1")
    if blocked:
        return blocked
    expected = f"{inventory.project}.svc.id.goog"
    pool = dig(inventory.cluster, "workloadIdentityConfig.workloadPool")
    if pool != expected:
        return done("5.4.1", "FAIL", f"workloadPool={pool or '<unset>'} expected {expected}")
    bad = []
    for node_pool in inventory.pools:
        mode = dig(node_pool, "config.workloadMetadataConfig.mode")
        if mode != "GKE_METADATA":
            bad.append(f"{node_pool.get('name')}={mode or '<unset>'}")
    if bad:
        return done("5.4.1", "FAIL", cap(bad))
    return done("5.4.1", "PASS", f"workload pool {pool}; every node pool is GKE_METADATA")


def check_image_type(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.5.1")
    if blocked:
        return blocked
    other = []
    for pool in inventory.pools:
        image = dig(pool, "config.imageType")
        if image != "COS_CONTAINERD":
            other.append(f"{pool.get('name')}={image or '<unset>'}")
    if other:
        return manual("5.5.1", "a node pool is not COS_CONTAINERD and needs a documented exception: " + cap(other))
    return done("5.5.1", "PASS", "every node pool imageType is COS_CONTAINERD")


def pool_flag(inventory: Inventory, check_id: str, path: str, expected=True) -> Result:
    blocked = require_gcloud(inventory, check_id)
    if blocked:
        return blocked
    bad = []
    for pool in inventory.pools:
        value = dig(pool, path)
        if value is not expected:
            bad.append(f"{pool.get('name')}={value}")
    if bad:
        return done(check_id, "FAIL", cap(bad))
    names = ", ".join(pool.get("name") or "?" for pool in inventory.pools)
    return done(check_id, "PASS", names)


def check_auto_upgrade(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.5.3")
    if blocked:
        return blocked
    bad = [f"{pool.get('name')}={dig(pool, 'management.autoUpgrade')}" for pool in inventory.pools if dig(pool, "management.autoUpgrade") is not True]
    if bad:
        return done("5.5.3", "FAIL", cap(bad))
    now = datetime.datetime.now(datetime.timezone.utc)
    active = []
    exclusions = dig(inventory.cluster, "maintenancePolicy.maintenanceExclusions", {}) or {}
    for name, exclusion in exclusions.items():
        if isinstance(exclusion, dict) and exclusion_is_active(exclusion, now):
            active.append(name)
    if active:
        return manual("5.5.3", "autoUpgrade is true, and a maintenance exclusion is active: " + cap(active))
    return done("5.5.3", "PASS", "autoUpgrade is true on every node pool and no maintenance exclusion is active")


def check_release_channel(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.5.4")
    if blocked:
        return blocked
    channel = dig(inventory.cluster, "releaseChannel.channel")
    if channel in {"STABLE", "REGULAR"}:
        return done("5.5.4", "PASS", channel)
    if channel in {"RAPID", "EXTENDED"}:
        return manual("5.5.4", f"{channel} is only accepted with a documented operational requirement")
    return done("5.5.4", "FAIL", f"releaseChannel={channel or '<unset>'}")


def check_shielded(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.5.5")
    if blocked:
        return blocked
    enabled = shielded_enabled(inventory.cluster)
    if enabled is True:
        return done("5.5.5", "PASS", "shieldedNodes.enabled=true")
    return done("5.5.5", "FAIL", f"shieldedNodes={inventory.cluster.get('shieldedNodes')}")


def check_flow_logs(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.6.1")
    if blocked:
        return blocked
    intra = dig(inventory.cluster, "networkConfig.enableIntraNodeVisibility")
    if intra is not True:
        return done("5.6.1", "FAIL", f"enableIntraNodeVisibility={intra}")
    if inventory.subnet_error:
        return manual("5.6.1", f"intranode visibility is true; subnet flow logs were not read: {inventory.subnet_error}")
    flow = (inventory.subnet or {}).get("enableFlowLogs")
    if flow is True:
        return done("5.6.1", "PASS", "enableIntraNodeVisibility=true and subnet enableFlowLogs=true")
    return manual("5.6.1", f"intranode visibility is true; subnet enableFlowLogs={flow}. Another flow-log configuration was not searched")


def check_alias_ips(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.6.2")
    if blocked:
        return blocked
    value = dig(inventory.cluster, "ipAllocationPolicy.useIpAliases")
    if value is True:
        return done("5.6.2", "PASS", "ipAllocationPolicy.useIpAliases=true")
    return done("5.6.2", "FAIL", f"ipAllocationPolicy.useIpAliases={value}")


def check_authorized_networks(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.6.3")
    if blocked:
        return blocked
    if dns_only(inventory.cluster):
        return done("5.6.3", "NOT_APPLICABLE", "IP endpoints are disabled and access uses the DNS endpoint")
    config = authorized_networks(inventory.cluster)
    if config.get("enabled") is not True:
        return done("5.6.3", "FAIL", "masterAuthorizedNetworksConfig.enabled is not true")
    cidrs = [item.get("cidrBlock") for item in config.get("cidrBlocks") or [] if item.get("cidrBlock")]
    broad = [cidr for cidr in cidrs if broad_cidr(cidr)]
    if broad:
        return done("5.6.3", "FAIL", "authorized networks include " + ", ".join(broad))
    if config.get("gcpPublicCidrsAccessEnabled") is True:
        return manual("5.6.3", "authorized networks are enabled and gcpPublicCidrsAccessEnabled=true, which needs an explicit approval")
    shown = ", ".join(cidrs) if cidrs else "no extra client ranges"
    return done("5.6.3", "PASS", f"enabled, gcpPublicCidrsAccessEnabled=false, ranges: {shown}")


def check_control_plane_access(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.6.4")
    if blocked:
        return blocked
    if dns_only(inventory.cluster) or private_endpoint_only(inventory.cluster):
        kind = "DNS endpoint only" if dns_only(inventory.cluster) else "private endpoint with the public endpoint disabled"
        return done("5.6.4", "PASS", kind)
    if public_endpoint_enabled(inventory.cluster):
        config = authorized_networks(inventory.cluster)
        cidrs = [item.get("cidrBlock") for item in config.get("cidrBlocks") or []]
        if config.get("enabled") is True and not any(broad_cidr(cidr or "") for cidr in cidrs):
            return done("5.6.4", "PASS", "the public endpoint remains enabled and authorized networks restrict it")
        return done("5.6.4", "FAIL", "the public endpoint is enabled without a restrictive authorized-network list")
    return done("5.6.4", "FAIL", "neither DNS-based access nor a private control plane endpoint is configured")


def check_private_nodes(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.6.5") or require_kubectl(inventory, "5.6.5")
    if blocked:
        return blocked
    cluster_private = dig(inventory.cluster, "privateClusterConfig.enablePrivateNodes")
    bad = []
    if cluster_private is not True:
        bad.append(f"cluster enablePrivateNodes={cluster_private}")
    for pool in inventory.pools:
        pool_private = dig(pool, "networkConfig.enablePrivateNodes")
        nodes = pool_nodes(inventory, pool.get("name"))
        exposed = [dig(node, "metadata.name") for node in nodes if node_has_external_ip(node)]
        if exposed:
            bad.append(f"{pool.get('name')} external IP on {cap(exposed)}")
        elif pool_private is False:
            bad.append(f"{pool.get('name')} enablePrivateNodes=false")
        elif pool_private is not True and cluster_private is not True:
            bad.append(f"{pool.get('name')} enablePrivateNodes unset")
    if bad:
        return done("5.6.5", "FAIL", cap(bad))
    return done("5.6.5", "PASS", "private nodes are enabled and no Ready node has an external IP")


def check_logging(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.7.1")
    if blocked:
        return blocked
    logging_service = inventory.cluster.get("loggingService")
    monitoring_service = inventory.cluster.get("monitoringService")
    logs = dig(inventory.cluster, "loggingConfig.componentConfig.enableComponents")
    metrics = dig(inventory.cluster, "monitoringConfig.componentConfig.enableComponents")
    if logging_service == "none" or monitoring_service == "none":
        return done("5.7.1", "FAIL", f"loggingService={logging_service} monitoringService={monitoring_service}")
    if logs == [] or metrics == [] or logs == ["NONE"] or metrics == ["NONE"]:
        return done("5.7.1", "FAIL", f"loggingComponents={logs} monitoringComponents={metrics}")
    if isinstance(logs, list) and "SYSTEM_COMPONENTS" not in logs:
        return done("5.7.1", "FAIL", f"logging components omit SYSTEM_COMPONENTS: {logs}")
    if isinstance(metrics, list) and "SYSTEM_COMPONENTS" not in metrics:
        return done("5.7.1", "FAIL", f"monitoring components omit SYSTEM_COMPONENTS: {metrics}")
    if isinstance(logs, list) and "WORKLOADS" not in logs:
        return manual("5.7.1", f"SYSTEM_COMPONENTS is collected and WORKLOADS is not: {logs}")
    return done("5.7.1", "PASS", f"loggingService={logging_service} monitoringService={monitoring_service}")


def check_client_cert(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.8.1")
    if blocked:
        return blocked
    certificate = inventory.cluster.get("masterAuth") or {}
    has_certificate = bool(certificate.get("clientCertificate"))
    has_key = bool(certificate.get("clientKey"))
    if has_certificate or has_key:
        return done("5.8.1", "FAIL", "legacy client certificate material is present")
    return done("5.8.1", "PASS", "clientCertificate and clientKey are absent")


def check_abac(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.8.3")
    if blocked:
        return blocked
    enabled = dig(inventory.cluster, "legacyAbac.enabled")
    if enabled is True:
        return done("5.8.3", "FAIL", "legacyAbac.enabled=true")
    return done("5.8.3", "PASS", f"legacyAbac.enabled={enabled}")


def check_boot_disk(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.9.2")
    if blocked:
        return blocked
    missing = []
    shown = []
    for pool in inventory.pools:
        key = dig(pool, "config.bootDiskKmsKey")
        if not key:
            missing.append(pool.get("name") or "?")
        else:
            shown.append(f"{pool.get('name')}={key}")
    if missing:
        return done("5.9.2", "FAIL", "bootDiskKmsKey is unset on " + ", ".join(missing))
    return done("5.9.2", "PASS", cap(shown))


def check_alpha(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.10.1")
    if blocked:
        return blocked
    value = inventory.cluster.get("enableKubernetesAlpha")
    if value is True:
        return done("5.10.1", "FAIL", "enableKubernetesAlpha=true")
    return done("5.10.1", "PASS", f"enableKubernetesAlpha={value}")


def check_sandbox(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.10.2")
    if blocked:
        return blocked
    pools = []
    for pool in inventory.pools:
        sandbox = dig(pool, "config.sandboxConfig.type") or dig(pool, "config.sandboxConfig.sandboxType")
        pools.append(f"{pool.get('name')}={sandbox or '<unset>'}")
    gvisor = 0
    if not inventory.kubectl_error:
        gvisor = sum(1 for pod in inventory.pods if dig(pod, "spec.runtimeClassName") == "gvisor")
    return manual(
        "5.10.2",
        "the control applies to pools that run untrusted workloads, and the API has no such designation. "
        + cap(pools)
        + f"; pods with runtimeClassName=gvisor: {gvisor}",
    )


def check_posture(inventory: Inventory) -> Result:
    blocked = require_gcloud(inventory, "5.10.3")
    if blocked:
        return blocked
    mode = dig(inventory.cluster, "securityPostureConfig.mode")
    vulnerability = dig(inventory.cluster, "securityPostureConfig.vulnerabilityMode")
    if mode in {None, "", "DISABLED", "MODE_UNSPECIFIED"}:
        return done("5.10.3", "FAIL", f"securityPostureConfig.mode={mode or '<unset>'}")
    if "containersecurity.googleapis.com" not in inventory.services:
        return done("5.10.3", "FAIL", f"mode={mode} and containersecurity.googleapis.com is not enabled")
    if mode not in {"BASIC", "ENTERPRISE"}:
        return manual("5.10.3", f"mode={mode} vulnerabilityMode={vulnerability}")
    return done("5.10.3", "PASS", f"mode={mode} vulnerabilityMode={vulnerability}")


AUTOMATED = {
    "3.1.1": lambda inv: node_file_result(inv, "3.1.1", "kubeconfig", False),
    "3.1.2": lambda inv: node_file_result(inv, "3.1.2", "kubeconfig", True),
    "3.1.3": lambda inv: node_file_result(inv, "3.1.3", "kubelet_config", False),
    "3.1.4": lambda inv: node_file_result(inv, "3.1.4", "kubelet_config", True),
    "4.1.4": check_4_1_4,
    "4.1.6": check_masters,
    "4.1.8": check_unauthenticated,
    "4.1.9": check_authenticated,
    "4.3.2": check_default_deny,
    "4.4.1": check_secret_env,
    "5.1.1": check_scanning,
    "5.1.3": check_binauthz,
    "5.2.1": check_node_sa,
    "5.3.1": check_secrets_cmek,
    "5.4.1": check_metadata_server,
    "5.5.1": check_image_type,
    "5.5.2": lambda inv: pool_flag(inv, "5.5.2", "management.autoRepair"),
    "5.5.3": check_auto_upgrade,
    "5.5.4": check_release_channel,
    "5.5.5": check_shielded,
    "5.5.6": lambda inv: pool_flag(inv, "5.5.6", "config.shieldedInstanceConfig.enableIntegrityMonitoring"),
    "5.5.7": lambda inv: pool_flag(inv, "5.5.7", "config.shieldedInstanceConfig.enableSecureBoot"),
    "5.6.1": check_flow_logs,
    "5.6.2": check_alias_ips,
    "5.6.3": check_authorized_networks,
    "5.6.4": check_control_plane_access,
    "5.6.5": check_private_nodes,
    "5.7.1": check_logging,
    "5.8.1": check_client_cert,
    "5.8.3": check_abac,
    "5.9.2": check_boot_disk,
    "5.10.1": check_alpha,
    "5.10.2": check_sandbox,
    "5.10.3": check_posture,
}


def evaluate(args, inventory: Inventory) -> list[Result]:
    results = []
    chosen = [check_id for check_id in sorted(TITLES, key=sort_key) if selected(check_id, args.profile, args.only)]
    for index, check_id in enumerate(chosen, start=1):
        _, kind, _ = TITLES[check_id]
        if kind == "Manual":
            result = manual(check_id, "the benchmark marks this recommendation Manual")
        else:
            try:
                result = AUTOMATED[check_id](inventory)
            except Exception as exc:  # a scoring bug must not become a false fail
                result = manual(check_id, f"the check could not be completed: {exc}")
        results.append(result)
        progress(f"[{index}/{len(chosen)}] {check_id} {result.status}")
    return results


def tally(results: list[Result]) -> dict:
    scored = [item for item in results if item.status in {"PASS", "FAIL"}]
    passed = sum(item.status == "PASS" for item in scored)
    failed = sum(item.status == "FAIL" for item in scored)
    total = len(scored)
    return {
        "scored": total,
        "passed": passed,
        "failed": failed,
        "manual": sum(item.status == "MANUAL" for item in results),
        "not_applicable": sum(item.status == "NOT_APPLICABLE" for item in results),
        "pass_pct": (passed / total * 100) if total else 0.0,
        "fail_pct": (failed / total * 100) if total else 0.0,
    }


def summary_sentence(counts: dict) -> str:
    sentence = (
        f"Scored {counts['scored']}. Passed {counts['passed']}. Failed {counts['failed']}. "
        f"Manual {counts['manual']}. Not applicable {counts['not_applicable']}."
    )
    if counts["scored"]:
        sentence += (
            f" Of the {counts['scored']} checks with a pass or fail, {counts['passed']} passed "
            f"({counts['pass_pct']:.1f}%) and {counts['failed']} failed ({counts['fail_pct']:.1f}%). "
            "Manual checks are excluded."
        )
    return sentence


def result_rows(results: list[Result]) -> list[dict]:
    rows = []
    for item in results:
        level, kind, title = TITLES[item.check_id]
        rows.append(
            {
                "id": item.check_id,
                "profile": level,
                "benchmark_status": kind,
                "title": title,
                "result": item.status,
                "detail": item.detail,
            }
        )
    return rows


def render(args, results: list[Result]) -> str:
    lines = [
        BENCHMARK,
        f"project={args.project} cluster={args.cluster} location={args.location} profile={args.profile}",
        "",
    ]
    for row in result_rows(results):
        lines.append(f"{row['id']:<8} {row['profile']:<8} {row['benchmark_status']:<10} {row['result']:<16} {row['title']}")
        lines.append(f"         {row['detail']}")
    lines.append("")
    lines.append(summary_sentence(tally(results)))
    return "\n".join(lines)


def report_payload(args, results: list[Result]) -> dict:
    return {
        "benchmark": BENCHMARK,
        "project": args.project,
        "cluster": args.cluster,
        "location": args.location,
        "profile": args.profile,
        "summary": tally(results),
        "results": result_rows(results),
    }


def write_json(path: str, args, results: list[Result]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report_payload(args, results), handle, indent=2)
        handle.write("\n")


def write_csv(path: str, args, results: list[Result]) -> None:
    fields = ["id", "profile", "benchmark_status", "title", "result", "detail"]
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(result_rows(results))


def render_html(args, results: list[Result]) -> str:
    counts = tally(results)
    rows = []
    for row in result_rows(results):
        status = html.escape(row["result"])
        rows.append(
            "<tr>"
            f"<td>{html.escape(row['id'])}</td>"
            f"<td>{html.escape(row['profile'])}</td>"
            f"<td>{html.escape(row['benchmark_status'])}</td>"
            f"<td class=\"status {status}\">{status}</td>"
            f"<td>{html.escape(row['title'])}</td>"
            f"<td>{html.escape(row['detail'])}</td>"
            "</tr>"
        )
    cards = [
        ("Passed", counts["passed"]),
        ("Failed", counts["failed"]),
        ("Manual", counts["manual"]),
        ("Not applicable", counts["not_applicable"]),
    ]
    card_html = "".join(f"<div class=\"card\"><span>{html.escape(str(value))}</span>{html.escape(label)}</div>" for label, value in cards)
    generated = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(BENCHMARK)}</title>
<style>
  body {{ font-family: "Liberation Sans", Arial, sans-serif; color: #1c1c1c; margin: 24px; }}
  h1 {{ font-size: 20px; margin: 0 0 8px; }}
  p {{ margin: 4px 0; }}
  .meta {{ color: #444; font-size: 13px; }}
  .cards {{ display: flex; gap: 12px; margin: 16px 0; }}
  .card {{ border: 1px solid #ccc; padding: 8px 12px; min-width: 90px; }}
  .card span {{ display: block; font-size: 20px; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ border: 1px solid #ccc; padding: 6px 8px; vertical-align: top; text-align: left; }}
  th {{ background: #f3f3f3; }}
  td.status {{ font-weight: 700; white-space: nowrap; }}
  .PASS {{ color: #1b7f3a; }}
  .FAIL {{ color: #a32020; }}
  .MANUAL {{ color: #8a5a00; }}
  .NOT_APPLICABLE {{ color: #555; }}
  @page {{ size: A4 landscape; margin: 14mm; }}
</style>
</head>
<body>
<h1>{html.escape(BENCHMARK)}</h1>
<p class="meta">Project {html.escape(args.project)} · Cluster {html.escape(args.cluster)} · Location {html.escape(args.location)} · Profile {html.escape(args.profile)}</p>
<p class="meta">Generated {generated}</p>
<div class="cards">{card_html}</div>
<p>{html.escape(summary_sentence(counts))}</p>
<table>
<thead><tr><th>ID</th><th>Profile</th><th>Benchmark</th><th>Result</th><th>Recommendation</th><th>Detail</th></tr></thead>
<tbody>
{"".join(rows)}
</tbody>
</table>
</body>
</html>
"""


def write_html(path: str, args, results: list[Result]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(render_html(args, results))


def wrap_pdf_line(text: str, width: int = 150) -> list[str]:
    lines = []
    for paragraph in text.splitlines() or [""]:
        while len(paragraph) > width:
            cut = paragraph.rfind(" ", 0, width)
            if cut < 40:
                cut = width
            lines.append(paragraph[:cut])
            paragraph = paragraph[cut:].lstrip()
        lines.append(paragraph)
    return lines


def pdf_escape(text: str) -> str:
    encoded = text.encode("latin-1", "replace").decode("latin-1")
    return encoded.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_pdf(page_streams: list[str]) -> bytes:
    objects: list[bytes] = []

    def add(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    font_id = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    content_ids = []
    for stream in page_streams:
        raw = stream.encode("latin-1", "replace")
        content_ids.append(add(b"<< /Length %d >>\nstream\n" % len(raw) + raw + b"\nendstream"))
    page_ids = []
    pages_id_placeholder = 0
    for content_id in content_ids:
        page_ids.append(
            add(
                b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 842 595] /Contents %d 0 R "
                b"/Resources << /Font << /F1 %d 0 R >> >> >>" % (pages_id_placeholder, content_id, font_id)
            )
        )
    kids = b" ".join(b"%d 0 R" % page_id for page_id in page_ids)
    pages_id = add(b"<< /Type /Pages /Count %d /Kids [%s] >>" % (len(page_ids), kids))
    catalog_id = add(b"<< /Type /Catalog /Pages %d 0 R >>" % pages_id)
    fixed = []
    for body in objects:
        fixed.append(body.replace(b"/Parent 0 0 R", b"/Parent %d 0 R" % pages_id))
    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, body in enumerate(fixed, start=1):
        offsets.append(len(output))
        output.extend(b"%d 0 obj\n" % number)
        output.extend(body)
        output.extend(b"\nendobj\n")
    xref = len(output)
    output.extend(b"xref\n0 %d\n" % (len(fixed) + 1))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(b"%010d 00000 n \n" % offset)
    output.extend(b"trailer << /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(fixed) + 1, catalog_id, xref))
    return bytes(output)


def write_pdf(path: str, args, results: list[Result]) -> None:
    page_w, page_h, margin = 842, 595, 36
    commands: list[str] = []
    pages: list[str] = []
    y = page_h - margin

    def new_page() -> None:
        nonlocal y
        if commands:
            pages.append("\n".join(commands))
            commands.clear()
        y = page_h - margin

    def draw(text: str, size: int) -> None:
        nonlocal y
        if y < margin:
            new_page()
        commands.append(f"BT /F1 {size} Tf {margin} {y:.1f} Td ({pdf_escape(text)}) Tj ET")
        y -= size + 3

    draw(BENCHMARK, 14)
    draw(f"Project {args.project}  Cluster {args.cluster}  Location {args.location}  Profile {args.profile}", 9)
    draw(summary_sentence(tally(results)), 9)
    draw("", 6)
    for row in result_rows(results):
        heading = f"{row['id']}  {row['profile']}  {row['benchmark_status']}  {row['result']}  {row['title']}"
        for line in wrap_pdf_line(heading, 140):
            draw(line, 9)
        for line in wrap_pdf_line(row["detail"], 145):
            draw(f"    {line}", 8)
        draw("", 4)
    if commands:
        pages.append("\n".join(commands))
    with open(path, "wb") as handle:
        handle.write(build_pdf(pages or [""]))


def write_reports(args, results: list[Result]) -> None:
    writers = (
        (args.json_path, write_json),
        (args.csv_path, write_csv),
        (args.html_path, write_html),
        (args.pdf_path, write_pdf),
    )
    for path, writer in writers:
        if path:
            progress(f"writing {path}")
            writer(path, args, results)
            progress(f"wrote {path}")


def self_test() -> None:
    assert mode_is_644_or_stricter("644")
    assert mode_is_644_or_stricter("600")
    assert mode_is_644_or_stricter("640")
    assert not mode_is_644_or_stricter("664")
    assert not mode_is_644_or_stricter("755")
    deny = {"spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}}
    assert direction_denied(deny, "ingress") and direction_denied(deny, "egress")
    allow = {"spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{}]}}
    assert direction_allows_all(allow, "ingress")
    assert is_default_compute_sa("default", None)
    assert is_default_compute_sa("123-compute@developer.gserviceaccount.com", None)
    assert not is_default_compute_sa("gke-service-account@proj.iam.gserviceaccount.com", None)
    cluster = {
        "masterAuthorizedNetworksConfig": {
            "enabled": True,
            "cidrBlocks": [{"cidrBlock": "203.0.113.0/24"}],
            "gcpPublicCidrsAccessEnabled": False,
        },
        "privateClusterConfig": {"enablePrivateEndpoint": True, "privateEndpoint": "192.0.2.2", "publicEndpoint": "198.51.100.10"},
    }
    assert private_endpoint_only(cluster)
    assert not public_endpoint_enabled(cluster)
    assert not broad_cidr("203.0.113.0/24")
    assert broad_cidr("0.0.0.0/0")
    policy = "defaultAdmissionRule:\n  evaluationMode: REQUIRE_ATTESTATION\n  enforcementMode: ENFORCED_BLOCK_AND_AUDIT_LOG\n"
    block = top_level_blocks(policy)["defaultAdmissionRule"]
    assert yaml_block_field(block, "evaluationMode") == "REQUIRE_ATTESTATION"
    secret_pod = {
        "kind": "Deployment",
        "metadata": {"namespace": "app", "name": "ui"},
        "spec": {"template": {"spec": {"containers": [{"name": "ui", "env": [{"valueFrom": {"secretKeyRef": {"name": "tls"}}}]}]}}},
    }
    assert workload_uses_secret_env(secret_pod)
    print("self-test passed")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Score CIS GKE Benchmark v2.1.0 with read-only gcloud and kubectl calls. "
        "No project, cluster, account, or key is built in."
    )
    parser.add_argument("--project", help="GCP project id")
    parser.add_argument("--cluster", help="GKE cluster name")
    parser.add_argument("--location", help="cluster region or zone")
    parser.add_argument("--profile", choices=("level1", "level2"), default="level1")
    parser.add_argument("--ssh-user", help="OS Login user for worker-node file checks")
    parser.add_argument("--ssh-key", help="private key for --ssh-user")
    parser.add_argument(
        "--gcloud-account",
        help="gcloud identity for the API checks. Does not change the active account",
    )
    parser.add_argument("--node-ips", nargs="*", default=None, help="limit node file checks to these internal IPs")
    parser.add_argument("--checks", help="comma-separated recommendation IDs to run")
    parser.add_argument("--json", dest="json_path", help="write the results as JSON")
    parser.add_argument("--csv", dest="csv_path", help="write the results as CSV")
    parser.add_argument("--html", dest="html_path", help="write the results as HTML")
    parser.add_argument("--pdf", dest="pdf_path", help="write the results as PDF")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    args.only = {item.strip() for item in args.checks.split(",")} if args.checks else None
    unknown = (args.only or set()) - set(TITLES)
    if unknown:
        parser.error("unknown recommendation IDs: " + ", ".join(sorted(unknown)))
    if not args.self_test and not (args.project and args.cluster and args.location):
        parser.error("--project, --cluster, and --location are required")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.self_test:
        self_test()
        return 0
    global GCLOUD_ACCOUNT
    GCLOUD_ACCOUNT = args.gcloud_account
    progress(f"{BENCHMARK}, profile {args.profile}, cluster {args.cluster}")
    inventory = Inventory(args.project, args.cluster, args.location)
    collect(args, inventory)
    if inventory.nodes:
        names = [dig(node, "metadata.name", "") for node in inventory.nodes]
        if not any(args.cluster in name for name in names):
            print(
                f"warning: no Ready node name contains {args.cluster}. The kubectl context may be a different cluster.",
                file=sys.stderr,
            )
    results = evaluate(args, inventory)
    print(render(args, results))
    write_reports(args, results)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
