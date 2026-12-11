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
#   TLS_ENABLED       "true" to opt in to TLS on the :8443 escalation listener
#                     (issue #87): applies deploy/cert-manager.yaml (requires
#                     cert-manager in the cluster), waits for
#                     Certificate/proctor-tls Ready, and injects the
#                     --tls-cert/--tls-key args + Secret/proctor-tls mount
#                     into the Deployment (kubelet probes move to the :8080
#                     health port, since kubelet httpGet is plain HTTP and
#                     would fail against the now TLS-only :8443). Default:
#                     unset — plaintext h2c.
#
#                     NOTE: deploy/networkpolicy.yaml deliberately ships NO
#                     :8080 ingress rule (issue #95), so in TLS mode kubelet
#                     probes (and Prometheus scrapes) on :8080 only work if
#                     your CNI exempts host-originated (kubelet) traffic from
#                     pod ingress policies — verify that, or add a narrowed
#                     :8080 ingress rule, or liveness/readiness will fail and
#                     stall the rollout (the installer warns about this).
#
#                     NOTE: the caller side has landed (issue #89):
#                     decision-point grew opt-in --proctor-ca/--proctor-token
#                     flags and the reference renders wire them. Before
#                     enabling, move decision-point pods onto an image with
#                     the flags and distribute proctor-ca into every caller
#                     namespace (docs/PROCTOR-AUTH.md §5): plaintext dials
#                     would fail the TLS handshake and degrade to fail-closed
#                     denials (an escalation outage, not a security bypass).
#   TLS_DISTRIBUTION_NAMESPACES
#                     Space-separated namespaces that receive the proctor-ca
#                     ConfigMap (ca.crt) for callers, e.g. the runner
#                     namespaces (optional; with trust-manager installed a
#                     Bundle can replace this — see deploy/cert-manager.yaml)
#   TLS_READY_TIMEOUT kubectl wait timeout for Certificate/proctor-tls (default: 120s)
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

if [ "${TLS_ENABLED:-false}" = "true" ]; then
  # Opt-in PKI (issue #87, docs/PROCTOR-AUTH.md §3.1): bootstrap Issuer ->
  # proctor-ca -> proctor-ca-issuer -> proctor-tls. Requires cert-manager in
  # the cluster; nothing here runs unless TLS_ENABLED=true, so default
  # installs stay on plaintext h2c.
  echo "WARNING: TLS_ENABLED=true cuts off all in-cluster Resolve traffic until caller-side TLS support lands: the in-tree decision-point dials the proctor with plaintext credentials (no --proctor-ca yet, docs/PROCTOR-AUTH.md). Expect a fail-closed escalation outage, not a security bypass." >&2
  echo "WARNING: TLS_ENABLED=true moves the kubelet probes (and the documented Prometheus scrape path) onto :8080, but deploy/networkpolicy.yaml deliberately ships NO :8080 ingress rule (issue #95). Verify your CNI exempts host-originated (kubelet) probe traffic from pod ingress policies, or apply a narrowed :8080 ingress rule (e.g. the monitoring namespace per issue #95) — otherwise liveness/readiness will fail and stall the rollout, and scrapes will not land." >&2
  echo "==> TLS_ENABLED: applying cert-manager PKI (deploy/cert-manager.yaml)"
  kctl apply -f deploy/cert-manager.yaml
  kctl -n agentrunner-egress wait \
    --for=jsonpath='{.status.conditions[?(@.type=="Ready")].status}'=True \
    certificate/proctor-tls --timeout="${TLS_READY_TIMEOUT:-120s}"
  for ns in ${TLS_DISTRIBUTION_NAMESPACES:-}; do
    echo "==> TLS_ENABLED: distributing proctor-ca ConfigMap to namespace ${ns}"
    ca_file="$(mktemp)"
    trap 'rm -f "${ca_file}"' EXIT
    kctl -n agentrunner-egress get secret proctor-ca -o jsonpath='{.data.tls\.crt}' | base64 -d > "${ca_file}"
    kctl -n "${ns}" create configmap proctor-ca --from-file=ca.crt="${ca_file}" --dry-run=client -o yaml | kctl apply -f -
    rm -f "${ca_file}"
    trap - EXIT
  done
fi

# When TLS is enabled, wire the cert paths into the Deployment as opt-in
# args plus the Secret/proctor-tls mount (issue #87). The reference
# manifest stays h2c (TLS flags unset) so default installs are unaffected.
if [ "${TLS_ENABLED:-false}" = "true" ]; then
  IMAGE_TAG="${IMAGE_TAG}" python3 - deploy/proctor-deployment.yaml <<'PY' | kctl apply -f -
import os
import re
import sys

tag = os.environ["IMAGE_TAG"]
text = open(sys.argv[1], encoding="utf-8").read()

# Same image-tag injection as the default (non-TLS) path below.
text = re.sub(
    r"ghcr\.io/wrossmorrow/agentrunner-envoyegress-proctor:[A-Za-z0-9._-]+",
    f"ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor:{tag}",
    text,
)

# Opt-in TLS args (issue #87): --tls-cert/--tls-key reference the
# Secret/proctor-tls mount injected below; cmd/proctor reloads the pair live
# (GetCertificate), so cert-manager's 90-day leaf rotation needs no restarts.
args_anchor = "            - --addr=:8443\n"
tls_args = (
    "            - --tls-cert=/etc/proctor/tls/tls.crt\n"
    "            - --tls-key=/etc/proctor/tls/tls.key\n"
)
assert text.count(args_anchor) == 1, "unexpected Deployment shape: --addr anchor missing or duplicated"
text = text.replace(args_anchor, args_anchor + tls_args, 1)

# kubelet httpGet probes are plain HTTP and fail against the now TLS-only
# :8443; move both probes to the plain-HTTP :8080 health port
# (docs/PROCTOR-AUTH.md §3.2 / Stage 1). Prometheus scraping in TLS mode
# must target :8080/metrics for the same reason.
assert text.count("              port: escalation\n") == 2, "unexpected Deployment shape: expected exactly two probes on port escalation"
text = text.replace("              port: escalation\n", "              port: health\n")

mount_anchor = (
    "            - name: kube-api-token\n"
    "              mountPath: /var/run/secrets/kubernetes.io/serviceaccount\n"
    "              readOnly: true\n"
)
tls_mount = (
    "            - name: proctor-tls\n"
    "              mountPath: /etc/proctor/tls\n"
    "              readOnly: true\n"
)
assert text.count(mount_anchor) == 1, "unexpected Deployment shape: kube-api-token mount missing or duplicated"
text = text.replace(mount_anchor, mount_anchor + tls_mount, 1)

# The volumes list is the last section of the manifest; append the serving
# secret there (fail loudly if the manifest shape moved).
end_anchor = "                      fieldPath: metadata.namespace"
assert text.rstrip("\n").endswith(end_anchor), "unexpected Deployment shape: expected the projected volume to end the manifest"
if not text.endswith("\n"):
    text += "\n"
text += (
    "        - name: proctor-tls\n"
    "          secret:\n"
    "            secretName: proctor-tls\n"
)

sys.stdout.write(text)
PY
else
  sed -E "s|ghcr\.io/wrossmorrow/agentrunner-envoyegress-proctor:[A-Za-z0-9._-]+|ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor:${IMAGE_TAG}|g" \
    deploy/proctor-deployment.yaml | kctl apply -f -
fi

kctl -n agentrunner-egress rollout status deployment/agentrunner-envoyegress --timeout="${ROLLOUT_TIMEOUT:-180s}"
