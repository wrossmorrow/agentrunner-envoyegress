#!/usr/bin/env bash
# Idempotent installer/upgrader for the central proctor control plane.
#
# Applies CRD, RBAC, NetworkPolicy (with cluster API CIDR/port injected),
# Service, and Deployment (with IMAGE_TAG injected) in settled install order,
# then waits for the deployment rollout.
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

sed -E "s|ghcr\.io/wrossmorrow/agentrunner-envoyegress-proctor:[A-Za-z0-9._-]+|ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor:${IMAGE_TAG}|g" \
  deploy/proctor-deployment.yaml | kctl apply -f -

kctl -n agentrunner-egress rollout status deployment/agentrunner-envoyegress --timeout="${ROLLOUT_TIMEOUT:-180s}"
