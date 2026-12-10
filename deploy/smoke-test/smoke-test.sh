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

# 3. Exercise static allow, plain HTTP escalation deny, HTTPS CONNECT deny,
#    and the issue #76 fail-closed cases: a domain-fronted SNI over an
#    allowed CONNECT must be denied, and a non-TLS payload tunneled over an
#    allowed CONNECT must be closed, not delivered.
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

echo "==> Checking domain-fronted SNI denial (CONNECT pypi.org allowed, TLS SNI attacker.com)"
# curl --connect-to maps the URL host (attacker.com, used for TLS SNI) onto
# the connect target (pypi.org, the CONNECT :authority that passes the
# static allow). Post-issue-#76 the tunnel hops through the tls_inspect
# SNI re-check: the inner ext_proc denies attacker.com and closes the
# tunnel, so curl must fail mid-handshake instead of completing.
front="$(kctl -n egress-smoke-test exec pod/egress-smoke-test -c client -- sh -c '
  timeout 90 curl -skv -x http://127.0.0.1:10000 \
    --connect-to attacker.com:443:pypi.org:443 https://attacker.com/ 2>&1
  echo "CURL_RC=$?"
' || true)"
printf '%s\n' "${front}"
# Envoy answers CONNECT with "HTTP/1.1 200 OK"; curl's verbose trace logs
# "CONNECT tunnel established, response 200" (Squid's "200 Connection
# established" wording never appears here).
if [[ "${front}" != *"CONNECT tunnel established, response 200"* ]]; then
  echo "error: expected the CONNECT pypi.org:443 tunnel to be established (static allow) before the fronted-SNI check" >&2
  exit 1
fi
# Guard against a failed kubectl exec producing empty output: the trailing
# CURL_RC marker must be present at all before reading it.
if [[ "${front}" != *"CURL_RC="* ]]; then
  echo "error: fronted-SNI check produced no output (missing CURL_RC marker)" >&2
  exit 1
fi
if [[ "${front}" == *"CURL_RC=0"* ]]; then
  echo "error: domain-fronted tunnel (CONNECT pypi.org, SNI attacker.com) was not denied" >&2
  exit 1
fi

echo "==> Checking non-TLS payload tunneled over an allowed CONNECT is closed"
# CONNECT to the allowed pypi.org, then tunnel a raw non-TLS payload:
# tls_inspect sniffs it as non-tls, matches no filter chain, and the proxy
# must close the connection with no payload delivered. Drain the CONNECT
# response headers (through the blank line) *before* sending the payload —
# otherwise a pre-#79 proxy passing the tunnel straight to pypi.org would
# still look closed here, because Fastly answers non-TLS with a 14-byte
# TLS fatal alert and exits 0. So: post-header payload must be empty.
# Run from the envoy container (shares the pod network namespace; bash
# /dev/tcp is already the startupProbe idiom).
# shellcheck disable=SC2016 # single quotes: the script runs in the remote container
if ! kctl -n egress-smoke-test exec pod/egress-smoke-test -c envoy -- /usr/bin/bash -c '
  set -o pipefail
  exec 3<>/dev/tcp/127.0.0.1/10000 || exit 1
  printf "CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n" >&3 || exit 1
  # Drain the CONNECT response headers through the blank terminating line.
  status=""
  while IFS= read -r -t 10 line <&3; do
    line="${line%$'\''\r'\''}"
    [ -z "${status}" ] && status="${line}"
    [ -z "${line}" ] && break
  done
  [[ "${status}" == *"200"* ]] || exit 1
  printf "SSH-2.0-egress-smoke\r\n" >&3 || true
  # tls_inspect must close the tunnel with zero payload bytes delivered.
  payload_bytes="$(timeout 30 cat <&3 | wc -c)" || exit 1
  [ "${payload_bytes}" -eq 0 ] || exit 1
'; then
  echo "error: non-TLS CONNECT tunnel was not closed by the proxy (fail-closed expected)" >&2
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
