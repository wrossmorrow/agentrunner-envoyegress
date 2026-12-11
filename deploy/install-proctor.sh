#!/usr/bin/env bash
# Idempotent installer/upgrader for the central proctor control plane.
#
# Applies CRD, RBAC, NetworkPolicy (with cluster API CIDR/port injected),
# cert-manager PKI, Service, and Deployment (with IMAGE_TAG injected) in
# settled install order, then waits for the deployment rollout. TLS on the
# :8443 escalation listener and --auth-mode=required are MANDATORY as of
# issue #93 (docs/PROCTOR-AUTH.md §4 Stage 6): deploy/cert-manager.yaml is
# always applied, the installer waits for Certificate/proctor-tls Ready,
# and the Deployment's TLS args + Secret/proctor-tls mount ride the
# reference manifest. There is no plaintext fallback left — do not install
# this proctor without cert-manager in the cluster.
#
# Usage:
#   ./deploy/install-proctor.sh [IMAGE_TAG]
#   just deploy-proctor [IMAGE_TAG]
#
# Tip: for upgrades, run `git fetch origin main` first so the default
# origin/main SHA resolves to the latest commit, or pass `sha-<commit>`
# explicitly.
#
# Optional env vars:
#   IMAGE_TAG         Image tag to inject (default: sha-<7-char origin/main>, else latest)
#   API_SERVER_CIDR   Cluster API server CIDR (default: auto-discovered from svc/kubernetes endpoints)
#   API_SERVER_PORT   Cluster API server port (default: auto-discovered, else 443)
#   KUBE_CONTEXT      kubectl context override (default: current context)
#   ROLLOUT_TIMEOUT   kubectl rollout status timeout (default: 180s)
#   TLS_DISTRIBUTION_NAMESPACES
#                     Space-separated namespaces that receive the proctor-ca
#                     ConfigMap (ca.crt) for callers, e.g. the runner
#                     namespaces (optional; with trust-manager installed a
#                     Bundle can replace this — see deploy/cert-manager.yaml)
#   TLS_READY_TIMEOUT kubectl wait timeout for Certificate/proctor-tls (default: 120s)
#
# NOTE: deploy/networkpolicy.yaml deliberately ships NO :8080 ingress rule
# (issue #95), so kubelet probes (and Prometheus scrapes) on :8080 only
# work if your CNI exempts host-originated (kubelet) traffic from pod
# ingress policies — verify that, or add a narrowed :8080 ingress rule,
# or liveness/readiness will fail and stall the rollout.
#
# NOTE: callers must be on an image/manifest that dials the proctor with
# --proctor-ca + --proctor-token (mandatory since issue #93): proctor-ca
# (ca.crt) must exist in every caller namespace BEFORE decision-point pods
# roll onto this proctor (distribute via TLS_DISTRIBUTION_NAMESPACES or
# trust-manager, docs/PROCTOR-AUTH.md §5). A caller dialing without the
# pair is refused at startup (fail loud); a stale plaintext caller fails
# the TLS handshake and degrades to fail-closed denials (an escalation
# outage, not a security bypass).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

IMAGE_TAG="${1:-${IMAGE_TAG:-}}"
if [ -z "${IMAGE_TAG}" ]; then
  if sha="$(git rev-parse --short=7 origin/main 2>/dev/null)"; then
    IMAGE_TAG="sha-${sha}"
  else
    IMAGE_TAG="latest"
  fi
fi
if [[ ! "${IMAGE_TAG}" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "error: invalid IMAGE_TAG '${IMAGE_TAG}'" >&2
  exit 1
fi

if [ "${IMAGE_TAG}" = "latest" ]; then
  echo "note: deploy/proctor-deployment.yaml uses imagePullPolicy: IfNotPresent; prefer an explicit sha-<commit> tag for upgrades" >&2
fi

kctl() {
  if [ -n "${KUBE_CONTEXT:-}" ]; then
    kubectl --context "${KUBE_CONTEXT}" "$@"
  else
    kubectl "$@"
  fi
}

if [ -z "${API_SERVER_CIDR:-}" ]; then
  api_ip="$(kctl -n default get endpoints kubernetes -o jsonpath='{.subsets[0].addresses[0].ip}')"
  if [ -z "${api_ip}" ]; then
    echo "error: could not auto-discover Kubernetes API IP; set API_SERVER_CIDR=<ip/32>" >&2
    exit 1
  fi
  API_SERVER_CIDR="${api_ip}/32"
fi
if [[ ! "${API_SERVER_CIDR}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; then
  echo "error: invalid API_SERVER_CIDR '${API_SERVER_CIDR}'" >&2
  exit 1
fi

if [ -z "${API_SERVER_PORT:-}" ]; then
  API_SERVER_PORT="$(kctl -n default get endpoints kubernetes -o jsonpath='{.subsets[0].ports[0].port}' || true)"
  API_SERVER_PORT="${API_SERVER_PORT:-443}"
fi
if [[ ! "${API_SERVER_PORT}" =~ ^[0-9]+$ ]]; then
  echo "error: invalid API_SERVER_PORT '${API_SERVER_PORT}'" >&2
  exit 1
fi

echo "==> Installing/upgrading proctor control plane (IMAGE_TAG=${IMAGE_TAG}, API_SERVER=${API_SERVER_CIDR}:${API_SERVER_PORT})"

kctl apply -f config/crd/egress.agentrunner.dev_egressgrants.yaml
kctl apply -f deploy/rbac.yaml

python3 - "${API_SERVER_CIDR}" "${API_SERVER_PORT}" deploy/networkpolicy.yaml <<'PY' | kctl apply -f -
import sys
cidr, port, path = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path, "r", encoding="utf-8").read()
assert "cidr: 192.0.2.1/32" in text, "expected 192.0.2.1/32 placeholder in deploy/networkpolicy.yaml"
text = text.replace("cidr: 192.0.2.1/32", f"cidr: {cidr}", 1)
if port != "443":
    assert "          port: 443\n" in text, "expected port: 443 in deploy/networkpolicy.yaml"
    text = text.replace("          port: 443\n", f"          port: {port}\n", 1)
sys.stdout.write(text)
PY

kctl apply -f deploy/proctor-service.yaml

# Mandatory TLS PKI (issue #93; docs/PROCTOR-AUTH.md §3.1): bootstrap
# Issuer -> proctor-ca -> proctor-ca-issuer -> proctor-tls. Requires
# cert-manager in the cluster; the Deployment references Secret/proctor-tls
# unconditionally, so a missing/NotReady certificate stops the install here
# (fail loud) instead of CrashLooping the proctor later.
echo "==> Applying cert-manager PKI (deploy/cert-manager.yaml)"
kctl apply -f deploy/cert-manager.yaml
kctl -n agentrunner-egress wait \
  --for=jsonpath='{.status.conditions[?(@.type=="Ready")].status}'=True \
  certificate/proctor-tls --timeout="${TLS_READY_TIMEOUT:-120s}"
for ns in ${TLS_DISTRIBUTION_NAMESPACES:-}; do
  echo "==> Distributing proctor-ca ConfigMap to namespace ${ns}"
  ca_file="$(mktemp)"
  trap 'rm -f "${ca_file}"' EXIT
  kctl -n agentrunner-egress get secret proctor-ca -o jsonpath='{.data.tls\.crt}' | base64 -d > "${ca_file}"
  kctl -n "${ns}" create configmap proctor-ca --from-file=ca.crt="${ca_file}" --dry-run=client -o yaml | kctl apply -f -
  rm -f "${ca_file}"
  trap - EXIT
done

# The reference Deployment carries the TLS args (--tls-cert/--tls-key,
# --auth-mode=required), the Secret/proctor-tls mount, and probes on the
# :8080 health port directly (issue #93) — only the image tag is injected.
sed -E "s|ghcr\.io/wrossmorrow/agentrunner-envoyegress-proctor:[A-Za-z0-9._-]+|ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor:${IMAGE_TAG}|g" \
  deploy/proctor-deployment.yaml | kctl apply -f -

kctl -n agentrunner-egress rollout status deployment/agentrunner-envoyegress --timeout="${ROLLOUT_TIMEOUT:-180s}"
