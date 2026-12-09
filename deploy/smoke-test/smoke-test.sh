#!/usr/bin/env bash
# End-to-end GKE Autopilot smoke test for agentrunner-envoyegress.
#
# Usage:
#   ./deploy/smoke-test/smoke-test.sh [IMAGE_TAG]
#
# Optional env vars:
#   IMAGE_TAG         Image tag to inject (default: sha-<7-char origin/main>, else latest)
#   API_SERVER_CIDR   Cluster API server CIDR (default: auto-discovered from svc/kubernetes endpoints)
#   API_SERVER_PORT   Cluster API server port (default: auto-discovered, else 443)
#   APPROVED_BY       Operator recorded in spec.approvedBy (default: $USER)
#   KUBE_CONTEXT      kubectl context override (default: current context)
#   KEEP_NAMESPACE=1  Skip deleting namespace egress-smoke-test on exit
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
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

kctl() {
  if [ -n "${KUBE_CONTEXT:-}" ]; then
    kubectl --context "${KUBE_CONTEXT}" "$@"
  else
    kubectl "$@"
  fi
}

TMP_KUBECONFIG=""

cleanup() {
  if [ -n "${TMP_KUBECONFIG}" ]; then
    rm -f "${TMP_KUBECONFIG}"
  fi
  if [ "${KEEP_NAMESPACE:-0}" = "1" ]; then
    echo "KEEP_NAMESPACE=1: leaving namespace egress-smoke-test intact"
    return
  fi
  kctl delete namespace egress-smoke-test --ignore-not-found >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> Installing/upgrading central proctor control plane (IMAGE_TAG=${IMAGE_TAG})"
bash "${REPO_ROOT}/deploy/install-proctor.sh" "${IMAGE_TAG}"

# 2. Deploy the smoke-test pod (namespace + bootstrap first, recreate immutable pod).
if [ "$(kctl get namespace egress-smoke-test -o jsonpath='{.status.phase}' 2>/dev/null || true)" = "Terminating" ]; then
  echo "==> Waiting for previous egress-smoke-test namespace to finish terminating"
  kctl wait --for=delete namespace/egress-smoke-test --timeout=120s
fi
kctl create namespace egress-smoke-test --dry-run=client -o yaml | kctl apply -f -
kctl -n egress-smoke-test apply -f deploy/envoy/proctor-bootstrap.yaml
kctl -n egress-smoke-test delete pod egress-smoke-test --ignore-not-found --wait=true

sed -E "s|ghcr\.io/wrossmorrow/agentrunner-envoyegress-decision-point:[A-Za-z0-9._-]+|ghcr.io/wrossmorrow/agentrunner-envoyegress-decision-point:${IMAGE_TAG}|g" \
  deploy/smoke-test/gke-smoke-test.yaml | kctl apply -f -

kctl -n egress-smoke-test wait --for=condition=Ready pod/egress-smoke-test --timeout=180s

# 3. Exercise static allow, plain HTTP escalation deny, and HTTPS CONNECT deny.
echo "==> Checking static allow (https://pypi.org)"
kctl -n egress-smoke-test exec pod/egress-smoke-test -c client -- curl -fsS -I https://pypi.org

echo "==> Checking plain HTTP escalation deny (http://example.com)"
http_deny="$(kctl -n egress-smoke-test exec pod/egress-smoke-test -c client -- curl -sS -i http://example.com || true)"
printf '%s\n' "${http_deny}"
if [[ "${http_deny}" != *"403"* ]] || [[ "${http_deny}" != *"EGRESS_GRANT_REQUIRED"* ]]; then
  echo "error: expected 403 + EGRESS_GRANT_REQUIRED on http://example.com" >&2
  exit 1
fi

echo "==> Checking HTTPS CONNECT escalation deny (https://example.com)"
https_deny="$(kctl -n egress-smoke-test exec pod/egress-smoke-test -c client -- curl -v https://example.com 2>&1 || true)"
printf '%s\n' "${https_deny}"
if [[ "${https_deny}" != *"403"* ]]; then
  echo "error: expected 403 on https://example.com CONNECT" >&2
  exit 1
fi

# 4. Inspect the pending escalation CR, approve it from your laptop, and re-test.
echo "==> Discovering pending EgressGrant CR for example.com"
kctl -n egress-smoke-test get egressgrants
pending_cr="$(kctl -n egress-smoke-test get egressgrants -o json | python3 -c '
import json, sys
data = json.load(sys.stdin)
for item in data.get("items", []):
    spec = item.get("spec", {})
    hosts = spec.get("hosts", {}).get("agentJustifiable", [])
    if spec.get("state", "pending") == "pending" and "example.com" in hosts:
        print(item["metadata"]["name"])
        break
')"
if [ -z "${pending_cr}" ]; then
  echo "error: no pending EgressGrant CR found for example.com in egress-smoke-test" >&2
  exit 1
fi

echo "==> Approving egress-smoke-test/${pending_cr}"
if [ -n "${KUBE_CONTEXT:-}" ]; then
  TMP_KUBECONFIG="$(mktemp "${TMPDIR:-/tmp}/egress-smoke-kubeconfig.XXXXXX")"
  chmod 600 "${TMP_KUBECONFIG}"
  kubectl config view --raw --flatten --minify --context "${KUBE_CONTEXT}" > "${TMP_KUBECONFIG}"
  if [ ! -s "${TMP_KUBECONFIG}" ]; then
    echo "error: failed to render kubeconfig for context '${KUBE_CONTEXT}'" >&2
    exit 1
  fi
  go run ./cmd/proctor approve \
    --kubeconfig "${TMP_KUBECONFIG}" \
    --escalation "egress-smoke-test/${pending_cr}" \
    --ttl 15m \
    --approved-by "${APPROVED_BY:-$USER}"
else
  go run ./cmd/proctor approve \
    --escalation "egress-smoke-test/${pending_cr}" \
    --ttl 15m \
    --approved-by "${APPROVED_BY:-$USER}"
fi

echo "==> Waiting for decision-point informer to pick up approved grant"
allowed=0
for _ in $(seq 1 15); do
  if kctl -n egress-smoke-test exec pod/egress-smoke-test -c client -- curl -fsS -I https://example.com; then
    allowed=1
    break
  fi
  sleep 1
done
if [ "${allowed}" != "1" ]; then
  echo "error: https://example.com was still denied after grant approval" >&2
  exit 1
fi

echo "==> Smoke test PASSED"
