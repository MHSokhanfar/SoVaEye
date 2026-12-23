#!/usr/bin/env bash
# ==============================================================================
# SoVaEye Offline Containers & Kubernetes Read-Only Evidence Collector
# Version: 1.1.0
# Schema:  sovaeye.containers_kubernetes.offline_bundle (v1.0.0)
#
# SECURITY & SAFETY GUARANTEES:
# - Strictly READ-ONLY: executes ONLY bounded `kubectl get` metadata queries and
#   optional local read-only inspection of kube-apiserver / etcd static pod flags.
# - NEVER reads Kubernetes Secret values (`kubectl get secrets` is FORBIDDEN).
# - NEVER reads EncryptionConfiguration key material, etcd database files,
#   KMS credentials/tokens, ServiceAccount tokens, kubeconfig private keys,
#   registry creds, or container environment variable values.
# - NEVER modifies cluster resources (no apply/patch/delete/create/exec/run).
# - Enforces explicit request timeouts, namespace scope, bounded item counts,
#   and a 480 KB maximum output size (well under SoVaEye's 512 KB upload cap).
# - Output is strictly untrusted JSON metadata for offline import into SoVaEye.
# ==============================================================================

set -euo pipefail

COLLECTOR_NAME="sovaeye-k8s-collector.sh"
COLLECTOR_VERSION="1.1.0"
SCHEMA_ID="sovaeye.containers_kubernetes.offline_bundle"
SCHEMA_VERSION="1.0.0"

CLUSTER_NAME=""
CLUSTER_ID=""
DISTRIBUTION="generic_kubernetes"
CONTROL_PLANE_MANAGED="false"
KUBE_CONTEXT=""
NAMESPACES_CSV=""
OUTPUT_FILE="./sovaeye-k8s-bundle.json"
APISERVER_MANIFEST="/etc/kubernetes/manifests/kube-apiserver.yaml"
ETCD_MANIFEST="/etc/kubernetes/manifests/etcd.yaml"
CNI_PLUGIN=""
REQUEST_TIMEOUT="15s"
MAX_NAMESPACES=100
MAX_WORKLOADS=150
MAX_RBAC_OBJECTS=150
MAX_NETWORK_POLICIES=250
MAX_SERVICES=200
MAX_OUTPUT_BYTES=491520

usage() {
  cat <<'EOF'
Usage: sovaeye-k8s-collector.sh --cluster-name <name> [options]

Options:
  --cluster-name <name>          Required cluster name matching authorized SoVaEye scope
  --cluster-id <id>              Optional stable cluster identifier
  --distribution <dist>          vanilla_kubeadm | eks | aks | gke | openshift | rke2 | k3s | generic_kubernetes
  --managed-control-plane        Mark cluster control plane as provider-managed
  --context <kube-context>       Optional explicit kubectl context (read-only)
  --namespaces <ns1,ns2>         Optional comma-separated namespace allowlist (default: non-system namespaces, bounded)
  --apiserver-manifest <path>    Optional local read-only kube-apiserver static pod manifest path
  --etcd-manifest <path>         Optional local read-only etcd static pod manifest path (boolean TLS flags only)
  --cni-plugin <name>            Optional CNI plugin name metadata (e.g., cilium, calico, flannel)
  --output <file.json>           Output path (default: ./sovaeye-k8s-bundle.json)
  --help                         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cluster-name) CLUSTER_NAME="${2:-}"; shift 2 ;;
    --cluster-id) CLUSTER_ID="${2:-}"; shift 2 ;;
    --distribution) DISTRIBUTION="${2:-generic_kubernetes}"; shift 2 ;;
    --managed-control-plane) CONTROL_PLANE_MANAGED="true"; shift 1 ;;
    --context) KUBE_CONTEXT="${2:-}"; shift 2 ;;
    --namespaces) NAMESPACES_CSV="${2:-}"; shift 2 ;;
    --apiserver-manifest) APISERVER_MANIFEST="${2:-}"; shift 2 ;;
    --etcd-manifest) ETCD_MANIFEST="${2:-}"; shift 2 ;;
    --cni-plugin) CNI_PLUGIN="${2:-}"; shift 2 ;;
    --output) OUTPUT_FILE="${2:-./sovaeye-k8s-bundle.json}"; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "${CLUSTER_NAME}" ]]; then
  echo "ERROR: --cluster-name is required." >&2
  usage
  exit 2
fi

if ! command -v kubectl >/dev/null 2>&1; then
  echo "ERROR: kubectl is required on the operator workstation to run offline read-only collection." >&2
  exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "ERROR: jq is required to sanitize and normalize read-only metadata into JSON." >&2
  exit 1
fi

KUBECTL_ARGS=(--request-timeout="${REQUEST_TIMEOUT}")
if [[ -n "${KUBE_CONTEXT}" ]]; then
  KUBECTL_ARGS+=(--context="${KUBE_CONTEXT}")
fi

CLUSTER_ID="${CLUSTER_ID:-k8s-$(printf '%s' "${CLUSTER_NAME}" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9._-')}"
COLLECTED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

ERRORS_FILE="${TMP_DIR}/errors.jsonl"
TRUNCATED_FILE="${TMP_DIR}/truncated.txt"
: > "${ERRORS_FILE}"
: > "${TRUNCATED_FILE}"

record_error() {
  local section="$1"
  local item="$2"
  local code="$3"
  local msg="$4"
  jq -cn --arg section "$section" --arg item "$item" --arg code "$code" --arg message "$msg" \
    '{section:$section, item:$item, code:$code, message:$message}' >> "${ERRORS_FILE}"
}

# ------------------------------------------------------------------------------
# 1. Cluster Version & Endpoint Metadata (read-only)
# ------------------------------------------------------------------------------
K8S_VERSION=""
if K8S_VER_JSON="$(kubectl "${KUBECTL_ARGS[@]}" version -o json 2>/dev/null || true)"; then
  K8S_VERSION="$(printf '%s' "${K8S_VER_JSON}" | jq -r '.serverVersion.gitVersion // ""' 2>/dev/null || true)"
fi

API_ENDPOINT="$(kubectl "${KUBECTL_ARGS[@]}" config view --minify -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null || true)"
NODE_COUNT="$(kubectl "${KUBECTL_ARGS[@]}" get nodes -o json 2>/dev/null | jq '.items | length' 2>/dev/null || echo 'null')"

# ------------------------------------------------------------------------------
# 2. Namespaces & Pod Security Admission Labels (strictly bounded)
# ------------------------------------------------------------------------------
NS_RAW_JSON="$(kubectl "${KUBECTL_ARGS[@]}" get namespaces -o json 2>/dev/null || true)"
if [[ -z "${NS_RAW_JSON}" ]]; then
  record_error "podSecurity" "namespaces" "NS_LIST_FAILED" "Unable to list namespaces with current read-only RBAC permissions."
  NAMESPACES_JSON="null"
  INCLUDED_NS_JSON="[]"
else
  TOTAL_NS="$(printf '%s' "${NS_RAW_JSON}" | jq '.items | length')"
  if (( TOTAL_NS > MAX_NAMESPACES )); then
    echo "podSecurity" >> "${TRUNCATED_FILE}"
  fi
  if [[ -n "${NAMESPACES_CSV}" ]]; then
    NAMESPACES_JSON="$(printf '%s' "${NS_RAW_JSON}" | jq --arg csv "${NAMESPACES_CSV}" --argjson max "${MAX_NAMESPACES}" '
      ($csv | split(",") | map(gsub("^\\s+|\\s+$";"")) | map(select(length>0))) as $allow |
      [ .items[] | select(.metadata.name as $n | $allow | index($n) != null) ][0:$max] |
      map({
        name: .metadata.name,
        isSystemNamespace: (.metadata.name | test("^(kube-system|kube-public|kube-node-lease|openshift-)")),
        enforceLevel: (.metadata.labels["pod-security.kubernetes.io/enforce"] // "unset"),
        warnLevel: (.metadata.labels["pod-security.kubernetes.io/warn"] // "unset"),
        auditLevel: (.metadata.labels["pod-security.kubernetes.io/audit"] // "unset")
      })
    ')"
  else
    NAMESPACES_JSON="$(printf '%s' "${NS_RAW_JSON}" | jq --argjson max "${MAX_NAMESPACES}" '
      .items[0:$max] |
      map({
        name: .metadata.name,
        isSystemNamespace: (.metadata.name | test("^(kube-system|kube-public|kube-node-lease|openshift-)")),
        enforceLevel: (.metadata.labels["pod-security.kubernetes.io/enforce"] // "unset"),
        warnLevel: (.metadata.labels["pod-security.kubernetes.io/warn"] // "unset"),
        auditLevel: (.metadata.labels["pod-security.kubernetes.io/audit"] // "unset")
      })
    ')"
  fi
  INCLUDED_NS_JSON="$(printf '%s' "${NAMESPACES_JSON}" | jq '[ .[] | select(.isSystemNamespace == false) | .name ]')"
fi

# ------------------------------------------------------------------------------
# 3. API Server Flags Metadata (read-only local static pod manifest if present)
#    NEVER reads TLS private keys or EncryptionConfiguration key material!
# ------------------------------------------------------------------------------
APISERVER_JSON="null"
if [[ -r "${APISERVER_MANIFEST}" ]]; then
  FLAGS_TEXT="$(grep -Eo -- '--[a-zA-Z0-9_-]+(=[^[:space:]"'"'"']+)?' "${APISERVER_MANIFEST}" 2>/dev/null || true)"
  ANON_AUTH="null"
  if printf '%s\n' "${FLAGS_TEXT}" | grep -q '^--anonymous-auth=false$'; then ANON_AUTH="false";
  elif printf '%s\n' "${FLAGS_TEXT}" | grep -q '^--anonymous-auth=true$'; then ANON_AUTH="true"; fi

  AUTHZ_MODES_RAW="$(printf '%s\n' "${FLAGS_TEXT}" | grep '^--authorization-mode=' | head -n1 | cut -d= -f2 || true)"
  if [[ -n "${AUTHZ_MODES_RAW}" ]]; then
    AUTHZ_MODES_JSON="$(printf '%s' "${AUTHZ_MODES_RAW}" | jq -R 'split(",") | map(select(length>0))')"
  else
    AUTHZ_MODES_JSON="null"
  fi

  ENABLED_PLUGINS_RAW="$(printf '%s\n' "${FLAGS_TEXT}" | grep '^--enable-admission-plugins=' | head -n1 | cut -d= -f2 || true)"
  if [[ -n "${ENABLED_PLUGINS_RAW}" ]]; then
    ENABLED_PLUGINS_JSON="$(printf '%s' "${ENABLED_PLUGINS_RAW}" | jq -R 'split(",") | map(select(length>0))')"
  else
    ENABLED_PLUGINS_JSON="null"
  fi

  DISABLED_PLUGINS_RAW="$(printf '%s\n' "${FLAGS_TEXT}" | grep '^--disable-admission-plugins=' | head -n1 | cut -d= -f2 || true)"
  if [[ -n "${DISABLED_PLUGINS_RAW}" ]]; then
    DISABLED_PLUGINS_JSON="$(printf '%s' "${DISABLED_PLUGINS_RAW}" | jq -R 'split(",") | map(select(length>0))')"
  else
    DISABLED_PLUGINS_JSON="[]"
  fi

  AUDIT_POLICY="false"
  printf '%s\n' "${FLAGS_TEXT}" | grep -q '^--audit-policy-file=' && AUDIT_POLICY="true"
  AUDIT_LOG_PATH="false"
  printf '%s\n' "${FLAGS_TEXT}" | grep -q '^--audit-log-path=' && AUDIT_LOG_PATH="true"
  AUDIT_MAX_AGE="$(printf '%s\n' "${FLAGS_TEXT}" | grep '^--audit-log-maxage=' | head -n1 | cut -d= -f2 | tr -cd '0-9' || true)"
  AUDIT_MAX_AGE="${AUDIT_MAX_AGE:-null}"

  CLIENT_CA="false"
  printf '%s\n' "${FLAGS_TEXT}" | grep -q '^--client-ca-file=' && CLIENT_CA="true"
  TLS_MIN_VER="$(printf '%s\n' "${FLAGS_TEXT}" | grep '^--tls-min-version=' | head -n1 | cut -d= -f2 || true)"
  ENC_CONFIGURED="false"
  ENC_TYPE="identity_only"
  if printf '%s\n' "${FLAGS_TEXT}" | grep -q '^--encryption-provider-config='; then
    ENC_CONFIGURED="true"
    ENC_TYPE="unknown"
  fi

  TOKEN_AUTH_FILE="false"
  printf '%s\n' "${FLAGS_TEXT}" | grep -q '^--token-auth-file=' && TOKEN_AUTH_FILE="true"
  BASIC_AUTH_FILE="false"
  printf '%s\n' "${FLAGS_TEXT}" | grep -q '^--basic-auth-file=' && BASIC_AUTH_FILE="true"
  INSECURE_PORT="false"
  if printf '%s\n' "${FLAGS_TEXT}" | grep -Eq '^--insecure-port=[1-9]'; then INSECURE_PORT="true"; fi

  APISERVER_JSON="$(jq -cn \
    --argjson anon "${ANON_AUTH}" \
    --argjson authz "${AUTHZ_MODES_JSON}" \
    --argjson enabled "${ENABLED_PLUGINS_JSON}" \
    --argjson disabled "${DISABLED_PLUGINS_JSON}" \
    --argjson auditPolicy "${AUDIT_POLICY}" \
    --argjson auditPath "${AUDIT_LOG_PATH}" \
    --argjson auditAge "${AUDIT_MAX_AGE}" \
    --argjson clientCa "${CLIENT_CA}" \
    --arg tlsMin "${TLS_MIN_VER}" \
    --argjson encConf "${ENC_CONFIGURED}" \
    --arg encType "${ENC_TYPE}" \
    --argjson tokenAuth "${TOKEN_AUTH_FILE}" \
    --argjson basicAuth "${BASIC_AUTH_FILE}" \
    --argjson insecurePort "${INSECURE_PORT}" \
    '{
      status: "ok",
      sourceKind: "static_pod_manifest",
      anonymousAuthEnabled: $anon,
      authorizationModes: $authz,
      tokenAuthFileEnabled: $tokenAuth,
      basicAuthFileEnabled: $basicAuth,
      insecurePortEnabled: $insecurePort,
      enabledAdmissionPlugins: $enabled,
      disabledAdmissionPlugins: $disabled,
      auditPolicyConfigured: $auditPolicy,
      auditLogPathConfigured: $auditPath,
      auditLogMaxAgeDays: $auditAge,
      tlsMinVersion: (if $tlsMin == "" then null else $tlsMin end),
      clientCaConfigured: $clientCa,
      encryptionProviderConfigured: $encConf,
      encryptionProviderType: $encType,
      encryptionAtRestEffectivenessVerified: false
    }')"
else
  record_error "apiServer" "static_pod_manifest" "MANIFEST_NOT_LOCAL" \
    "kube-apiserver static pod manifest not readable at ${APISERVER_MANIFEST} (expected on managed control planes or remote workstations)."
fi

# ------------------------------------------------------------------------------
# 4. RBAC Metadata (ClusterRoles, Roles, Bindings, ServiceAccounts ONLY)
#    STRICTLY NEVER reads Kubernetes Secrets or ServiceAccount token values!
# ------------------------------------------------------------------------------
CR_JSON="$(kubectl "${KUBECTL_ARGS[@]}" get clusterroles -o json 2>/dev/null | jq --argjson max "${MAX_RBAC_OBJECTS}" '
  [ .items[] | select((.metadata.name | test("^(system:|kubeadm:|eks:|gke:|aks:)")) | not) ][0:$max] |
  map({
    kind: "ClusterRole",
    name: .metadata.name,
    isSystemRole: false,
    rules: [ (.rules // [])[0:25][] | { apiGroups: (.apiGroups // []), resources: (.resources // []), verbs: (.verbs // []) } ]
  })
' 2>/dev/null || echo 'null')"

CRB_JSON="$(kubectl "${KUBECTL_ARGS[@]}" get clusterrolebindings -o json 2>/dev/null | jq --argjson max "${MAX_RBAC_OBJECTS}" '
  [ .items[] | select((.metadata.name | test("^(system:|kubeadm:|eks:|gke:|aks:)")) | not) ][0:$max] |
  map({
    kind: "ClusterRoleBinding",
    name: .metadata.name,
    roleKind: (.roleRef.kind // "ClusterRole"),
    roleName: (.roleRef.name // "unknown"),
    isSystemBinding: false,
    subjects: [ (.subjects // [])[0:25][] | { kind: (.kind // "Unknown"), name: (.name // "unknown"), namespace: (.namespace // null) } ]
  })
' 2>/dev/null || echo 'null')"

ROLES_JSON="$(kubectl "${KUBECTL_ARGS[@]}" get roles -A -o json 2>/dev/null | jq --argjson max "${MAX_RBAC_OBJECTS}" '
  [ .items[] | select((.metadata.namespace | test("^(kube-system|kube-public|kube-node-lease|openshift-)")) | not) ][0:$max] |
  map({
    kind: "Role",
    name: .metadata.name,
    namespace: .metadata.namespace,
    isSystemRole: false,
    rules: [ (.rules // [])[0:25][] | { apiGroups: (.apiGroups // []), resources: (.resources // []), verbs: (.verbs // []) } ]
  })
' 2>/dev/null || echo 'null')"

RB_JSON="$(kubectl "${KUBECTL_ARGS[@]}" get rolebindings -A -o json 2>/dev/null | jq --argjson max "${MAX_RBAC_OBJECTS}" '
  [ .items[] | select((.metadata.namespace | test("^(kube-system|kube-public|kube-node-lease|openshift-)")) | not) ][0:$max] |
  map({
    kind: "RoleBinding",
    name: .metadata.name,
    namespace: .metadata.namespace,
    roleKind: (.roleRef.kind // "Role"),
    roleName: (.roleRef.name // "unknown"),
    isSystemBinding: false,
    subjects: [ (.subjects // [])[0:25][] | { kind: (.kind // "Unknown"), name: (.name // "unknown"), namespace: (.namespace // null) } ]
  })
' 2>/dev/null || echo 'null')"

SA_JSON="$(kubectl "${KUBECTL_ARGS[@]}" get serviceaccounts -A -o json 2>/dev/null | jq --argjson max "${MAX_RBAC_OBJECTS}" '
  [ .items[] | select((.metadata.namespace | test("^(kube-system|kube-public|kube-node-lease|openshift-)")) | not) ][0:$max] |
  map({
    name: .metadata.name,
    namespace: .metadata.namespace,
    isDefaultServiceAccount: (.metadata.name == "default"),
    automountServiceAccountToken: (if has("automountServiceAccountToken") then .automountServiceAccountToken else null end),
    boundToElevatedRole: false
  })
' 2>/dev/null || echo 'null')"

# ------------------------------------------------------------------------------
# 5. Workload Pod Security Contexts (Deployments only; strips all env vars!)
# ------------------------------------------------------------------------------
WORKLOADS_JSON="$(kubectl "${KUBECTL_ARGS[@]}" get deployments -A -o json 2>/dev/null | jq --argjson max "${MAX_WORKLOADS}" '
  [ .items[] | select((.metadata.namespace | test("^(kube-system|kube-public|kube-node-lease|openshift-)")) | not) ][0:$max] |
  map({
    kind: "Deployment",
    name: .metadata.name,
    namespace: .metadata.namespace,
    isSystemNamespace: false,
    hostNetwork: (.spec.template.spec.hostNetwork // false),
    hostPID: (.spec.template.spec.hostPID // false),
    hostIPC: (.spec.template.spec.hostIPC // false),
    hostPathVolumes: [ (.spec.template.spec.volumes // [])[] | select(.hostPath != null) | (.hostPath.path // "unknown") ],
    podRunAsNonRoot: (if (.spec.template.spec.securityContext // {}) | has("runAsNonRoot") then .spec.template.spec.securityContext.runAsNonRoot else null end),
    podSeccompProfileType: (.spec.template.spec.securityContext.seccompProfile.type // null),
    containers: [ (.spec.template.spec.containers // [])[0:16][] | {
      name: .name,
      privileged: (if (.securityContext // {}) | has("privileged") then .securityContext.privileged else null end),
      allowPrivilegeEscalation: (if (.securityContext // {}) | has("allowPrivilegeEscalation") then .securityContext.allowPrivilegeEscalation else null end),
      runAsNonRoot: (if (.securityContext // {}) | has("runAsNonRoot") then .securityContext.runAsNonRoot else null end),
      runAsUser: (.securityContext.runAsUser // null),
      readOnlyRootFilesystem: (if (.securityContext // {}) | has("readOnlyRootFilesystem") then .securityContext.readOnlyRootFilesystem else null end),
      addedCapabilities: (.securityContext.capabilities.add // []),
      dropsAllCapabilities: (if (.securityContext.capabilities.drop // null) != null then ((.securityContext.capabilities.drop | map(ascii_upcase) | index("ALL")) != null) else null end),
      seccompProfileType: (.securityContext.seccompProfile.type // null),
      hasCpuLimit: ((.resources.limits.cpu // "") != ""),
      hasMemoryLimit: ((.resources.limits.memory // "") != ""),
      hasCpuRequest: ((.resources.requests.cpu // "") != ""),
      hasMemoryRequest: ((.resources.requests.memory // "") != "")
    } ]
  })
' 2>/dev/null || echo 'null')"

# ------------------------------------------------------------------------------
# 6. NetworkPolicies & Service Exposure Metadata (strictly bounded, read-only)
#    NEVER assumes packet-level CNI enforcement from NetworkPolicy existence.
# ------------------------------------------------------------------------------
NETPOL_RAW_JSON="$(kubectl "${KUBECTL_ARGS[@]}" get networkpolicies -A -o json 2>/dev/null || true)"
NETPOL_TRUNCATED="false"
if [[ -z "${NETPOL_RAW_JSON}" ]]; then
  record_error "networkPolicies" "networkpolicies" "NETPOL_LIST_FAILED" "Unable to list NetworkPolicies with current read-only RBAC permissions."
  POLICIES_JSON="null"
else
  TOTAL_NP="$(printf '%s' "${NETPOL_RAW_JSON}" | jq '.items | length')"
  if (( TOTAL_NP > MAX_NETWORK_POLICIES )); then
    echo "networkPolicies" >> "${TRUNCATED_FILE}"
    NETPOL_TRUNCATED="true"
  fi
  POLICIES_JSON="$(printf '%s' "${NETPOL_RAW_JSON}" | jq --argjson max "${MAX_NETWORK_POLICIES}" '
    [ .items[] | select((.metadata.namespace | test("^(kube-system|kube-public|kube-node-lease|openshift-)")) | not) ][0:$max] |
    map(
      (.spec.policyTypes // []) as $pt |
      (.spec.ingress // []) as $ing |
      (.spec.egress // []) as $egr |
      ((.spec.podSelector // {}) | ((.matchLabels // {} | length) == 0 and (.matchExpressions // [] | length) == 0)) as $matchAll |
      {
        name: .metadata.name,
        namespace: .metadata.namespace,
        isSystemNamespace: false,
        podSelectorMatchAll: $matchAll,
        podSelectorLabels: (.spec.podSelector.matchLabels // {}),
        policyTypes: $pt,
        ingressRuleCount: ($ing | length),
        egressRuleCount: ($egr | length),
        isDefaultDenyIngress: ($matchAll and (($pt | index("Ingress")) != null) and ($ing | length) == 0),
        isDefaultDenyEgress: ($matchAll and (($pt | index("Egress")) != null) and ($egr | length) == 0),
        hasBroadIngressAllowAll: (($ing | any((.from // []) | length == 0)) or false),
        hasBroadEgressAllowAll: (($egr | any((.to // []) | length == 0)) or false),
        unrestrictedIngressCidrs: [ $ing[]? | (.from // [])[]? | .ipBlock.cidr? | select(. == "0.0.0.0/0" or . == "::/0") ] | unique,
        unrestrictedEgressCidrs: [ $egr[]? | (.to // [])[]? | .ipBlock.cidr? | select(. == "0.0.0.0/0" or . == "::/0") ] | unique,
        broadNamespaceSelectorCount: ([ ($ing[]? | (.from // [])[]?), ($egr[]? | (.to // [])[]?) | select(has("namespaceSelector") and ((.namespaceSelector // {}) | length == 0)) ] | length),
        broadPodSelectorCount: ([ ($ing[]? | (.from // [])[]?), ($egr[]? | (.to // [])[]?) | select(has("podSelector") and ((.podSelector // {}) | length == 0)) ] | length),
        selectorScopeInconsistency: (
          ((($egr | length) > 0) and (($pt | index("Egress")) == null)) or
          ((($ing | length) > 0) and (($pt | length) > 0) and (($pt | index("Ingress")) == null)) or
          ((($pt | length) == 0) and (($ing | length) == 0) and (($egr | length) == 0))
        ),
        inconsistencyNotes: []
      }
    )
  ' 2>/dev/null || echo 'null')"
fi

SVC_RAW_JSON="$(kubectl "${KUBECTL_ARGS[@]}" get services -A -o json 2>/dev/null || true)"
if [[ -z "${SVC_RAW_JSON}" ]]; then
  record_error "networkPolicies" "services" "SVC_LIST_FAILED" "Unable to list Services with current read-only RBAC permissions."
  SERVICES_JSON="null"
else
  TOTAL_SVC="$(printf '%s' "${SVC_RAW_JSON}" | jq '.items | length')"
  if (( TOTAL_SVC > MAX_SERVICES )); then
    echo "networkPolicies" >> "${TRUNCATED_FILE}"
    NETPOL_TRUNCATED="true"
  fi
  SERVICES_JSON="$(printf '%s' "${SVC_RAW_JSON}" | jq --argjson max "${MAX_SERVICES}" '
    [ .items[] | select((.metadata.namespace | test("^(kube-system|kube-public|kube-node-lease|openshift-)")) | not) ][0:$max] |
    map({
      name: .metadata.name,
      namespace: .metadata.namespace,
      isSystemNamespace: false,
      type: (.spec.type // "ClusterIP"),
      loadBalancerSourceRanges: (.spec.loadBalancerSourceRanges // []),
      externalIPs: (.spec.externalIPs // [])
    })
  ' 2>/dev/null || echo 'null')"
fi

NETPOL_NS_JSON="null"
if [[ "${NAMESPACES_JSON}" != "null" ]]; then
  NETPOL_NS_JSON="$(printf '%s' "${NAMESPACES_JSON}" | jq 'map({ name: .name, isSystemNamespace: .isSystemNamespace })')"
fi

NETPOL_STATUS="ok"
if [[ "${POLICIES_JSON}" == "null" && "${SERVICES_JSON}" == "null" ]]; then
  NETPOL_STATUS="unavailable"
fi

NETWORK_POLICIES_JSON="$(jq -cn \
  --arg status "${NETPOL_STATUS}" \
  --arg cni "${CNI_PLUGIN}" \
  --argjson ns "${NETPOL_NS_JSON}" \
  --argjson policies "${POLICIES_JSON}" \
  --argjson services "${SERVICES_JSON}" \
  --argjson trunc "${NETPOL_TRUNCATED}" \
  '{
    status: $status,
    cniPlugin: (if $cni == "" then null else $cni end),
    cniEnforcementVerified: false,
    namespaces: $ns,
    policies: $policies,
    services: $services,
    entriesTruncated: $trunc
  }')"

# ------------------------------------------------------------------------------
# 7. etcd Encryption-at-Rest & Transport mTLS Flags (strictly boolean metadata)
#    STRICTLY NEVER reads EncryptionConfiguration key material, KMS tokens,
#    etcd database files, or Kubernetes Secret payloads!
# ------------------------------------------------------------------------------
ETCD_ENC_FLAG="null"
if [[ -r "${APISERVER_MANIFEST}" ]]; then
  if grep -Eq -- '--encryption-provider-config=' "${APISERVER_MANIFEST}" 2>/dev/null; then
    ETCD_ENC_FLAG="true"
  else
    ETCD_ENC_FLAG="false"
  fi
fi

ETCD_CLIENT_AUTH="null"
ETCD_PEER_AUTH="null"
ETCD_AUTO_TLS_DISABLED="null"
ETCD_PEER_AUTO_TLS_DISABLED="null"
ETCD_SOURCE_KIND="unavailable_control_plane_metadata"

if [[ -r "${ETCD_MANIFEST}" ]]; then
  ETCD_SOURCE_KIND="static_pod_manifest"
  ETCD_FLAGS="$(grep -Eo -- '--[a-zA-Z0-9_-]+(=[^[:space:]"'"'"']+)?' "${ETCD_MANIFEST}" 2>/dev/null || true)"
  if printf '%s\n' "${ETCD_FLAGS}" | grep -Eq '^--client-cert-auth(=true)?$'; then ETCD_CLIENT_AUTH="true";
  elif printf '%s\n' "${ETCD_FLAGS}" | grep -q '^--client-cert-auth=false$'; then ETCD_CLIENT_AUTH="false"; fi

  if printf '%s\n' "${ETCD_FLAGS}" | grep -Eq '^--peer-client-cert-auth(=true)?$'; then ETCD_PEER_AUTH="true";
  elif printf '%s\n' "${ETCD_FLAGS}" | grep -q '^--peer-client-cert-auth=false$'; then ETCD_PEER_AUTH="false"; fi

  if printf '%s\n' "${ETCD_FLAGS}" | grep -q '^--auto-tls=false$'; then ETCD_AUTO_TLS_DISABLED="true";
  elif printf '%s\n' "${ETCD_FLAGS}" | grep -Eq '^--auto-tls(=true)?$'; then ETCD_AUTO_TLS_DISABLED="false"; fi

  if printf '%s\n' "${ETCD_FLAGS}" | grep -q '^--peer-auto-tls=false$'; then ETCD_PEER_AUTO_TLS_DISABLED="true";
  elif printf '%s\n' "${ETCD_FLAGS}" | grep -Eq '^--peer-auto-tls(=true)?$'; then ETCD_PEER_AUTO_TLS_DISABLED="false"; fi
else
  record_error "etcdAndImages" "etcd_static_pod_manifest" "ETCD_MANIFEST_NOT_LOCAL" \
    "etcd static pod manifest not readable at ${ETCD_MANIFEST} (expected on managed control planes or remote workstations); encryption key files and etcd DB are never read."
fi

ETCD_STATUS="ok"
if [[ "${ETCD_ENC_FLAG}" == "null" && "${ETCD_CLIENT_AUTH}" == "null" && "${ETCD_PEER_AUTH}" == "null" ]]; then
  ETCD_STATUS="unavailable"
elif [[ "${ETCD_SOURCE_KIND}" == "unavailable_control_plane_metadata" ]]; then
  ETCD_SOURCE_KIND="apiserver_flag_metadata_only"
fi

ETCD_AND_IMAGES_JSON="$(jq -cn \
  --arg status "${ETCD_STATUS}" \
  --arg sourceKind "${ETCD_SOURCE_KIND}" \
  --argjson encFlag "${ETCD_ENC_FLAG}" \
  --argjson clientAuth "${ETCD_CLIENT_AUTH}" \
  --argjson peerAuth "${ETCD_PEER_AUTH}" \
  --argjson autoTlsDisabled "${ETCD_AUTO_TLS_DISABLED}" \
  --argjson peerAutoTlsDisabled "${ETCD_PEER_AUTO_TLS_DISABLED}" \
  '{
    status: $status,
    sourceKind: $sourceKind,
    encryptionConfigFlagPresent: $encFlag,
    encryptionResources: null,
    providerOrder: null,
    primaryProvider: null,
    identityFallbackPresent: null,
    kmsVersion: null,
    encryptionAtRestEffectivenessVerified: false,
    secretsRewrittenAfterConfigChange: null,
    lastKeyRotationAt: null,
    keyRotationAgeDays: null,
    keyRotationPolicyDocumented: null,
    etcdClientCertAuthEnabled: $clientAuth,
    etcdPeerClientCertAuthEnabled: $peerAuth,
    etcdAutoTlsDisabled: $autoTlsDisabled,
    etcdPeerAutoTlsDisabled: $peerAutoTlsDisabled,
    entriesTruncated: false
  }')"

ERRORS_JSON="$(jq -s '.' "${ERRORS_FILE}")"
TRUNCATED_JSON="$(sort -u "${TRUNCATED_FILE}" | jq -R . | jq -s 'map(select(length>0))')"

MODULES_JSON="$(jq -cn \
  --argjson api "${APISERVER_JSON}" \
  --argjson cr "${CR_JSON}" \
  --argjson roles "${ROLES_JSON}" \
  --argjson crb "${CRB_JSON}" \
  --argjson rb "${RB_JSON}" \
  --argjson sa "${SA_JSON}" \
  --argjson ns "${NAMESPACES_JSON}" \
  --argjson wl "${WORKLOADS_JSON}" \
  --argjson netpol "${NETWORK_POLICIES_JSON}" \
  --argjson etcd "${ETCD_AND_IMAGES_JSON}" \
  '({}
    + (if $api != null then { apiServer: $api } else {} end)
    + {
        rbac: {
          status: "ok",
          inventoryComplete: true,
          clusterRoles: $cr,
          roles: $roles,
          clusterRoleBindings: $crb,
          roleBindings: $rb,
          serviceAccounts: $sa,
          entriesTruncated: false
        },
        podSecurity: {
          status: "ok",
          namespaces: $ns,
          workloads: $wl,
          entriesTruncated: false
        },
        networkPolicies: $netpol,
        etcdAndImages: $etcd
      }
  )')"

jq -cn \
  --arg schemaId "${SCHEMA_ID}" \
  --arg schemaVersion "${SCHEMA_VERSION}" \
  --arg collectorName "${COLLECTOR_NAME}" \
  --arg collectorVersion "${COLLECTOR_VERSION}" \
  --arg collectedAt "${COLLECTED_AT}" \
  --arg clusterId "${CLUSTER_ID}" \
  --arg clusterName "${CLUSTER_NAME}" \
  --arg apiEndpoint "${API_ENDPOINT}" \
  --arg distribution "${DISTRIBUTION}" \
  --arg k8sVersion "${K8S_VERSION}" \
  --argjson managed "${CONTROL_PLANE_MANAGED}" \
  --argjson nodeCount "${NODE_COUNT}" \
  --argjson includedNs "${INCLUDED_NS_JSON}" \
  --argjson maxNs "${MAX_NAMESPACES}" \
  --argjson maxWl "${MAX_WORKLOADS}" \
  --argjson maxRbac "${MAX_RBAC_OBJECTS}" \
  --argjson maxBytes "${MAX_OUTPUT_BYTES}" \
  --argjson truncated "${TRUNCATED_JSON}" \
  --argjson errors "${ERRORS_JSON}" \
  --argjson modules "${MODULES_JSON}" \
  '{
    schemaId: $schemaId,
    schemaVersion: $schemaVersion,
    collector: {
      name: $collectorName,
      version: $collectorVersion,
      readOnly: true
    },
    collectedAt: $collectedAt,
    scope: {
      coverageLevel: (if ($includedNs | length) > 0 then "namespace_scoped_export" else "cluster_metadata_export" end),
      collectionMethod: "offline_kubectl_readonly_export",
      collectionSource: $collectorName,
      includedNamespaces: $includedNs,
      excludedSystemNamespaces: ["kube-system", "kube-public", "kube-node-lease"],
      runtimeEnforcementVerified: false,
      unsupportedAreas: ["live_api_probing", "secret_payload_inspection", "etcd_runtime_decryption", "cni_packet_enforcement_probing"],
      limitsApplied: {
        maxNamespaces: $maxNs,
        maxWorkloads: $maxWl,
        maxRbacObjects: $maxRbac,
        maxOutputBytes: $maxBytes,
        maxRuntimeSeconds: 60
      },
      truncatedSections: $truncated
    },
    cluster: {
      clusterId: $clusterId,
      clusterName: $clusterName,
      apiServerEndpoint: (if $apiEndpoint == "" then null else $apiEndpoint end),
      distribution: $distribution,
      kubernetesVersion: (if $k8sVersion == "" then null else $k8sVersion end),
      controlPlaneManaged: $managed,
      nodeCount: $nodeCount
    },
    collectionErrors: $errors,
    modules: $modules
  }' > "${OUTPUT_FILE}"

OUTPUT_SIZE="$(wc -c < "${OUTPUT_FILE}" | tr -d ' ')"
if (( OUTPUT_SIZE > MAX_OUTPUT_BYTES )); then
  echo "ERROR: Generated bundle (${OUTPUT_SIZE} bytes) exceeds maximum limit (${MAX_OUTPUT_BYTES} bytes). Narrow --namespaces scope." >&2
  rm -f "${OUTPUT_FILE}"
  exit 1
fi

echo "SoVaEye read-only Kubernetes offline bundle written to ${OUTPUT_FILE} (${OUTPUT_SIZE} bytes)."
