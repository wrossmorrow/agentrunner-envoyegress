# Deployment runbook — agentrunner-envoyegress

Kubernetes-facing manifests for the two-role egress system: the `EgressGrant`
CRD, RBAC for the three trust domains, a restrictive NetworkPolicy for the
central proctor, the central-proctor Deployment/Service, the
Envoy bootstrap template, and the decision-point reference manifest. See
`../docs/ARCHITECTURE.md` for the settled topology (central `cmd/proctor` +
per-runner `cmd/decision-point` sidecar) and the settled contract: escalation
port **8443**, ext_proc on a pod-private Unix domain socket (issue #78), no
sidecar-audience flag (identity comes from the
pod's own ServiceAccount), `/healthz` served by both binaries on a dedicated
`:8080` `--health-addr` listener. The `:8443` escalation listener is TLS
gRPC only with `--auth-mode=required` caller auth (issue #93, closing #33 —
the issue #86 `:8443` `/healthz` + `/metrics` migration bridge is removed).

> These paths (`config/crd/**`, `deploy/**`, `images/**`) are
> automerge-blocked per `.github/automerge-policy.json`; changes here require
> human review (`needs-human`).

## Components

| File | Purpose |
| --- | --- |
| `../config/crd/egress.agentrunner.dev_egressgrants.yaml` | `EgressGrant` CRD (`egress.agentrunner.dev/v1alpha1`) |
| `rbac.yaml` | Namespace + ServiceAccounts + RBAC (decision-point read-only, proctor grant writer, admin write path) |
| `cert-manager.yaml` | **Required since issue #93** (applied by `install-proctor.sh` on every install): cert-manager PKI for the `:8443` escalation listener — bootstrap `Issuer` → `proctor-ca` CA → serving `Certificate/proctor-tls` (90d leaf, live-reloaded by `cmd/proctor`) |
| `networkpolicy.yaml` | Central-proctor policy: ingress 8443 (escalation gRPC, gated by TLS + `--auth-mode=required` + TokenReview — issue #93, closing #33); :8080 health/debug ingress closed by default until the scrape path is settled (issue #95), egress DNS + API server |
| `proctor-deployment.yaml` | Central proctor Deployment (TLS escalation intake gRPC + `--auth-mode=required` on `:8443` + dedicated `:8080` health/debug listener; `Secret/proctor-tls` mount; projected SA token, hardened securityContext) |
| `proctor-service.yaml` | ClusterIP Service on 8443 — escalation-gRPC surface (`EgressService/Resolve`) |
| `decision-point.yaml` | **Reference only, not installed**: the decision-point sidecar shape agentrunner's envoyEgress render emits (session C) |
| `envoy/proctor-bootstrap.yaml` | Envoy bootstrap template: ext_proc → local decision-point sidecar over the pod-private Unix domain socket `/var/run/decision-point/extproc.sock`, explicit HTTP_PROXY/HTTPS_PROXY forward proxy (CONNECT via dynamic_forward_proxy) |
| `smoke-test/gke-smoke-test.yaml`, `smoke-test/smoke-test.sh` | GKE Autopilot end-to-end smoke-test manifest and runner script |
| `../images/proctor/Dockerfile` | Central proctor image (`./cmd/proctor`), multi-stage, distroless, non-root |
| `../images/decision-point/Dockerfile` | Decision-point image (`./cmd/decision-point`), same shape |

## Trust domains

- **Decision-point enforcement plane** (SA `decision-point`, sidecar in
  runner pods): namespaced `get/list/watch` on `egressgrants` — nothing else,
  no CR write verbs. It watches EgressGrant CRs in its own namespace only
  (the grant scope key is the pod's own downward-API identity); its local
  decision cache is fed by watching grants; an unsynced cache denies (fail
  closed) and expiry is re-checked at decision time, but revocation lags
  until the watch observes it. RBAC in `rbac.yaml` ships the reference
  Role/RoleBinding in `agentrunner-egress`; the agentrunner render must
  replicate the SA + Role + RoleBinding into each runner namespace.
  No `tokenreviews`: caller identity is the pod's own ServiceAccount, not a
  TokenReview of a sidecar-audience token.
- **Central proctor / grant writer** (SA `agentrunner-egress/proctor`):
  full CRUD + `status` writes on `egressgrants`, cluster-scoped (grants are
  written in runner namespaces). The admin write path below validates
  invariants before these writes; there is no private grant store.
- **Admin write path** (SA `agentrunner-egress/egress-admin`): `get/list` +
  `create/update/patch` on `egressgrants` only. No `watch`, no `delete`, no
  runtime config or pod access. `get` is the approval flow's mandatory pre-read
  (`proctor approve` reads the pending CR before validating and writing it), and
  `list` supports `proctor approve`'s cross-door covering-denial scan (issue
  #48). Bind only to human/automation identities holding admin credentials;
  never to `proctor` or `decision-point`.
  The admin role is a **ClusterRole** on purpose: an `EgressGrant` authorizes
  the namespace its object lives in (the core compares the grant's namespace
  selector to the caller's namespace; empty = wildcard, and the CRD `spec`
  has no namespace field), so a namespaced Role in `agentrunner-egress` could
  only ever create grants for callers in `agentrunner-egress` — which contains
  no agent workloads. Runner namespaces are unknown at manifest time, so the
  shipped binding shape must be cluster-scoped. If your policy requires
  tighter scoping, replace the admin `ClusterRole`/`ClusterRoleBinding` in
  `rbac.yaml` with a per-runner-namespace `Role`/`RoleBinding` (same
  get/list + create/update/patch verbs) — that per-namespace binding step is then
  mandatory for each runner namespace, otherwise grants created in
  `agentrunner-egress` will silently never match a caller there. The failure
  mode is fail-closed (no matching grant = deny), never a bypass.
  (The decision-point Role is deliberately namespaced and read-only — that
  split does not apply to write paths.)

## Admin write-path rules (binding)

These rules govern the admin service code as it lands (they should appear as
doc comments on the admin service package):

1. **Validate, then write the CR — only the CR.** The admin path validates
   invariants (TTL within bounds, host membership in the correct list —
   agent-justifiable vs. admin-only — provenance present) and then writes the
   `EgressGrant` CR. **The Kubernetes API is the single source of truth for
   grants. No private grant store, no cache-as-authority.** A successful `apply`
   of the CR *is* the commit.
2. **Grant-commit-then-notify ordering.** No network calls (Slack/email/webhook
   notification, audit shipping) inside the same transaction as the CR write.
   Notification and audit are separately recorded outcomes that may fail
   independently of the grant; they are never a precondition for the grant
   existing. Handle process death between commit and notify: the audit record
   is written after a successful commit and its failure does not roll back or
   withhold the grant. Audit shipping stays **fail-open** (repo invariant);
   enforcement stays **fail-closed**.
3. **Host list discipline.** Hosts an agent may justify come only from
   `spec.hosts.agentJustifiable` (via the `/egress-request` flow). Hosts in
   `spec.hosts.adminOnly` require admin provenance (`requestedBy`,
   `approvedBy`) and admin credentials — the admin path must reject
   admin-only hosts on a non-admin write, and the CRD keeps the two lists
   separate so this is auditable from the CR alone.

## Escalation intake and admin approval (issue #16)

The central proctor hosts the `EgressService/Resolve` gRPC server on its
`:8443` listener — TLS-only with `--auth-mode=required` caller auth since
issue #93 — and serves `GET /healthz` + `GET /metrics` on the dedicated
`--health-addr=:8080` listener (the pre-#93 `:8443` copies from the issue
#86 migration bridge are removed from the binary). Its initial answer policy
is **always DENY**: a decision point that cannot decide escalates, and the
proctor's job is to record the escalation, not to allow it.

The escalation record is a **pending `EgressGrant` CR** — there is no private
proctor-side record store and no second CRD (the Kubernetes API is the single
source of truth). Pending state is carried on the existing `EgressGrant` as an
**empty/absent `spec.approvedBy`**; an `EgressGrant` with no `approvedBy` is a
pending escalation / unapproved draft and is *never* enforced (the decision
point's grant conversion refuses it, fail closed).

The flow is **commit-then-record** on both paths:

1. **Intake (Resolve).** The proctor commits a pending `EgressGrant` CR
   (deterministic name derived from `{host, namespace, serviceAccount}` so
   duplicate/rapid-fire escalations upsert instead of fanning out unbounded
   CRs), then records the outcome as a separate structured log line +
   counter metric. A CR-write failure still answers **deny** (fail closed on
   enforcement) and logs the failure, but emits **no** notification (fail open
   on recording). Pending CRs carry an expiry-bounded TTL and are reaped on a
   timer so unanswered escalations lapse.
2. **Approval (`proctor approve`).** An operator transitions a pending CR to
   an approved grant through the same validated write path:

   ```sh
   proctor approve \
     --escalation <namespace>/<name> \
     --approved-by <operator> \
     --ttl <duration>            # positive, <= 168h (the CRD CEL cap)
     [--host <host> ...]         # agent-justifiable hosts (default: the escalation's)
     [--admin-host <host> ...]   # admin-only hosts
     [--source <ref>]            # approval reference (ticket/comment URL)
     [--kubeconfig <path>]
   ```

   Approval validates the result against the CRD/enforcement invariants
   (positive TTL within the 168h cap, provenance populated — `requestedBy` =
   the escalation requester, `approvedBy` = the operator, `source` = the
   approval reference — and the agent-justifiable/admin-only host split), then
   commits the spec update and records the notification as a separately
   recorded outcome. As with intake, the commit is the source of truth: a
   notification failure does not roll back or error the approval, and a commit
   failure emits no notification.

## Install order

```sh
kubectl apply -f ../config/crd/egress.agentrunner.dev_egressgrants.yaml
kubectl apply -f rbac.yaml
# REQUIRED GATE: edit networkpolicy.yaml first — the API server egress
# ipBlock ships as the unroutable documentation placeholder 192.0.2.1/32
# (RFC 5737 TEST-NET-1). Applied unedited it fails closed (the proctor
# reaches no API server, grant writes fail). Set it to your cluster's actual
# control-plane/API load-balancer CIDR before applying.
kubectl apply -f networkpolicy.yaml
kubectl apply -f proctor-service.yaml -f proctor-deployment.yaml
# decision-point.yaml is a reference manifest (the agentrunner render's
# sidecar shape, session C) — do NOT apply it to agentrunner-egress; runner
# namespaces get their own SA/Role/RoleBinding replicas + the sidecar.
```

## Mandatory TLS + `--auth-mode=required` on the escalation listener (issue #93, closing #33)

The `:8443` escalation listener serves TLS-only with
`--auth-mode=required` (TokenReview, audience `agentrunner-egress-proctor`),
and the `decision-point → proctor` dial is mandatorily authenticated
(`--proctor-ca` + `--proctor-token` are required alongside
`--proctor-address`; plaintext dials are refused). The reference
`proctor-deployment.yaml` carries the TLS args, the `Secret/proctor-tls`
mount, and probes on the `:8080` health port; `install-proctor.sh` always
applies the PKI and waits for the certificate before the Deployment.

### Operator runbook (rollout order, `../docs/PROCTOR-AUTH.md` §5)

Upgrading an existing install across the #93 cutover (PKI → brief
`optional` bridge → runner templates → `required` → approver migration):

1. **Install cert-manager in the cluster**, then install/upgrade the proctor
   with the reference installer. It applies `cert-manager.yaml` (requires
   cert-manager CRDs), waits for `Certificate/proctor-tls` `Ready=True`,
   and applies the TLS-enabled Deployment — no separate opt-in:

   ```sh
   # distribute the CA to every caller (runner) namespace as part of this step:
   TLS_DISTRIBUTION_NAMESPACES="<runner-ns> ..." ./deploy/install-proctor.sh <tag>
   ```

   During the first cutover roll, run the proctor with `--auth-mode=optional`
   (override the arg for one roll) so already-rolling plaintext callers
   keep serving escalations: they fail the TLS handshake against the new
   listener and degrade to fail-closed denials (an escalation outage, not a
   security bypass) until their templates catch up. With every caller
   already on TLS dials, install straight at `--auth-mode=required`.
2. **Distribute the trust anchor** before rolling caller namespaces:
   `TLS_DISTRIBUTION_NAMESPACES` copies `Secret/proctor-ca`'s `ca.crt` into
   a `proctor-ca` ConfigMap in each listed namespace (what step 1 does), or
   a trust-manager `Bundle` (ships commented out in `cert-manager.yaml` —
   this repo does not assume trust-manager is installed) can replace the
   per-namespace copies.
3. **Roll the runner/decision-point templates** onto an image + manifest
   that pass `--proctor-ca`/`--proctor-token` (the reference shape is
   `decision-point.yaml`; the agentrunner envoyEgress render emits it).
   A decision-point pod missing the pair while `--proctor-address` is set
   fails at startup (fail loud, by design — do not "fix" it by dropping
   `--proctor-address`).
4. **Verify, then confirm `--auth-mode=required`.** Check a decision-point
   logs `escalation hold enabled` and that escalations reach the proctor;
   then make sure the proctor Deployment is at
   `--auth-mode=required` (the reference manifest default) and NOT an
   `optional` override — required rejects unauthenticated calls, which is
   the point of the #33 cutover.
5. **Approver migration.** `Approve`/`Deny` RPCs hard-gate on a TLS
   transport + `--auth-mode=required` (otherwise `FailedPrecondition`):
   approver tooling must dial with the TLS pair and the
   `agentrunner-egress-proctor` audience token, and the approver's RBAC
   verbs (`patch`/`update` on `egressgrants` + `create` on `tokenreviews`)
   must be granted to its ServiceAccount (`../docs/PROCTOR-AUTH.md` §4).

`cmd/proctor` loads the cert pair through `tls.Config.GetCertificate`
with live reload, so cert-manager's 90-day leaf rotation needs no restarts.
Callers verify the leaf against the `proctor-ca` CA (the Service DNS SANs
in `cert-manager.yaml` are the contract).

> **Network-policy caveat (issue #95).** `networkpolicy.yaml`
> deliberately ships **no** ingress rule for the `:8080` health listener
> (see the file header). The kubelet probes — and any Prometheus scrapes —
> therefore target a port with no ingress rule: that only works if your
> CNI exempts host-originated (kubelet) probe traffic from pod ingress
> policies (CNIs differ here). Verify the CNI exemption or apply a
> narrowed `:8080` ingress rule (e.g. the monitoring namespace, per issue
> #95) — otherwise liveness/readiness will fail and stall the rollout, and
> scrapes will not land. The installer prints a note about this.

## Smoke tests

A valid grant (expect accepted):

```sh
kubectl create -f - <<'EOF'
apiVersion: egress.agentrunner.dev/v1alpha1
kind: EgressGrant
metadata:
  name: smoke-test
  namespace: default
spec:
  ttl: "15m"
  requestedBy: "octocat"
  reason: "smoke test"
  hosts:
    agentJustifiable:
      - "registry.npmjs.org"
EOF
```

Negative checks (documented expected results):

```sh
# 1. Missing TTL is rejected by the API server (schema-level required).
kubectl create -f - <<'EOF' 2>&1 | grep -q 'spec.ttl' && echo PASS || echo FAIL
apiVersion: egress.agentrunner.dev/v1alpha1
kind: EgressGrant
metadata:
  name: no-ttl
  namespace: default
spec:
  requestedBy: "octocat"
  reason: "no ttl"
  hosts:
    agentJustifiable:
      - "registry.npmjs.org"
EOF

# 2. Zero or >168h TTL is rejected (CEL: positive, capped).
kubectl create -f - <<'EOF' 2>&1 | grep -q 'spec.ttl' && echo PASS || echo FAIL
apiVersion: egress.agentrunner.dev/v1alpha1
kind: EgressGrant
metadata:
  name: no-expiry
  namespace: default
spec:
  ttl: "0s"
  requestedBy: "octocat"
  reason: "no expiry"
  hosts:
    agentJustifiable:
      - "registry.npmjs.org"
EOF

# 3. Decision-point SA: read grants, cannot write.
kubectl auth can-i watch egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:decision-point   # expect: yes
kubectl auth can-i create egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:decision-point   # expect: no
kubectl auth can-i update egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:decision-point   # expect: no

# 4. Proctor SA (grant writer): can write (cluster-scoped).
kubectl auth can-i create egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:proctor          # expect: yes
kubectl auth can-i delete egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:proctor          # expect: yes

# 5. Admin SA: can get/list + write (cluster-scoped), cannot watch/delete.
kubectl auth can-i get egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:egress-admin   # expect: yes
kubectl auth can-i list egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:egress-admin   # expect: yes
kubectl auth can-i create egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:egress-admin   # expect: yes
kubectl auth can-i watch egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:egress-admin   # expect: no
kubectl auth can-i delete egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:egress-admin   # expect: no
```

## Caller identity

The decision point **is** the runner pod's sidecar, so the
`{namespace, ServiceAccount}` grant-scope key comes from the pod's own
ServiceAccount (downward API / config) — no TokenReview on the hot path.
TokenReview is dropped from RBAC entirely until a future threat model needs
per-request identity proof. The NetworkPolicy in the runner namespace (the
agentrunner render's job) is the outer layer; unresolved identity always
denies (fail closed).

## Notes

- The proctor's own ServiceAccount token (for API grant writes) is projected
  without a custom audience so the kube-apiserver accepts it; there is no
  sidecar-audience token story on the deployment side. See comments in
  `proctor-deployment.yaml`.
- `deploy/proctor-deployment.yaml` runs `./cmd/proctor` (TLS escalation
  intake gRPC + `--auth-mode=required` on `:8443` + `/healthz` +
  `/metrics` on the dedicated `:8080` health/debug listener) as
  `ghcr.io/wrossmorrow/agentrunner-envoyegress-proctor:0.0.0`; grant writes
  and escalation intake are wired (issue #16). `images/proctor/Dockerfile`
  builds `./cmd/proctor`; the ext_proc server is
  `images/decision-point/Dockerfile` building `./cmd/decision-point`.
- Manifests are validated in review with `kubeconform -strict -summary
  config/crd/ deploy/` when available; CEL rules are skipped by
  `kubectl apply --dry-run=client`.

## GKE Autopilot smoke test

End-to-end check on GKE Autopilot using `deploy/smoke-test/gke-smoke-test.yaml`
and the published GHCR images (`:latest` or a pinned `:sha-<commit>`):

```sh
# Scripted end-to-end run (defaults IMAGE_TAG to sha-<7-char origin/main> and
# auto-discovers the cluster API CIDR):
./deploy/smoke-test/smoke-test.sh [IMAGE_TAG]
```

Or run the steps manually:

```sh
# 1. Install the control plane (use your cluster's API server CIDR in networkpolicy.yaml
#    via `kubectl get endpoints kubernetes -o wide`, and swap :0.0.0 in
#    proctor-deployment.yaml for :latest or a published :sha-<commit> tag).
kubectl apply -f config/crd/egress.agentrunner.dev_egressgrants.yaml
kubectl apply -f deploy/rbac.yaml
# apply your edited copy of deploy/networkpolicy.yaml (with real API CIDR)
kubectl apply -f deploy/proctor-service.yaml
# apply deploy/proctor-deployment.yaml with a published image tag

kubectl -n agentrunner-egress rollout status deployment/agentrunner-envoyegress

# 2. Deploy the smoke-test pod (decision-point + envoy sidecars + curl client).
kubectl apply -f deploy/smoke-test/gke-smoke-test.yaml
kubectl -n egress-smoke-test apply -f deploy/envoy/proctor-bootstrap.yaml
kubectl -n egress-smoke-test wait --for=condition=Ready pod/egress-smoke-test --timeout=180s

# 3. Exercise static allow, plain HTTP escalation deny, and HTTPS CONNECT deny.
kubectl -n egress-smoke-test exec pod/egress-smoke-test -c client -- curl -sS -I https://pypi.org
kubectl -n egress-smoke-test exec pod/egress-smoke-test -c client -- curl -sS -i http://example.com
kubectl -n egress-smoke-test exec pod/egress-smoke-test -c client -- curl -v https://example.com || true

# 4. Inspect the pending escalation CR, approve it from your laptop, and re-test.
kubectl -n egress-smoke-test get egressgrants
go run ./cmd/proctor approve \
  --escalation egress-smoke-test/<pending-cr-name> \
  --ttl 15m \
  --approved-by "$USER"
kubectl -n egress-smoke-test exec pod/egress-smoke-test -c client -- curl -sS -I https://example.com

# 5. Clean up the smoke-test namespace.
kubectl delete namespace egress-smoke-test
```
