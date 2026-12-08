# Deployment runbook — agentrunner-envoyegress (proctor)

Kubernetes-facing manifests for the egress proctor: the `EgressGrant` CRD,
RBAC for the two trust domains, a restrictive NetworkPolicy, and the
Deployment/Service for the proctor itself.

> These paths (`config/crd/**`, `deploy/**`, `images/**`) are
> automerge-blocked per `.github/automerge-policy.json`; changes here require
> human review (`needs-human`).

## Components

| File | Purpose |
| --- | --- |
| `../config/crd/egress.agentrunner.dev_egressgrants.yaml` | `EgressGrant` CRD (`egress.agentrunner.dev/v1alpha1`) |
| `rbac.yaml` | Namespace + ServiceAccounts + RBAC (enforcement vs. admin) |
| `networkpolicy.yaml` | Proctor ingress (Envoy sidecars only) + egress (DNS, API server) |
| `proctor-deployment.yaml` | Proctor Deployment (projected SA token, hardened securityContext) |
| `proctor-service.yaml` | ClusterIP Service, ext_proc port 50051 |
| `../images/proctor/Dockerfile` | Multi-stage, distroless final stage, non-root |

## Trust domains

- **Enforcement plane** (SA `agentrunner-egress/proctor`): `get/list/watch` on
  `egressgrants`, `create` on `tokenreviews`. Nothing else — no CR write
  verbs. The proctor's decision cache is fed by watching grants; a stale cache
  can only produce denials (fail closed).
- **Admin write path** (SA `agentrunner-egress/egress-admin`): `create/update/patch`
  on `egressgrants` only. No watch on runtime config, no pod access. Bind only
  to human/automation identities holding admin credentials; never to `proctor`.
  The admin role is a **ClusterRole** on purpose: an `EgressGrant` authorizes
  the namespace its object lives in (the core compares the grant's namespace
  selector to the caller's namespace; empty = wildcard, and the CRD `spec`
  has no namespace field), so a namespaced Role in `agentrunner-egress` could
  only ever create grants for callers in `agentrunner-egress` — which contains
  no agent workloads. Runner namespaces are unknown at manifest time, so the
  shipped binding shape must be cluster-scoped. If your policy requires
  tighter scoping, replace the admin `ClusterRole`/`ClusterRoleBinding` in
  `rbac.yaml` with a per-runner-namespace `Role`/`RoleBinding` (same
  create/update/patch verbs) — that per-namespace binding step is then
  mandatory for each runner namespace, otherwise grants created in
  `agentrunner-egress` will silently never match a caller there. The failure
  mode is fail-closed (no matching grant = deny), never a bypass.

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

## Install order

```sh
kubectl apply -f ../config/crd/egress.agentrunner.dev_egressgrants.yaml
kubectl apply -f rbac.yaml
# REQUIRED GATE: edit networkpolicy.yaml first — the API server egress
# ipBlock ships as the unroutable documentation placeholder 192.0.2.1/32
# (RFC 5737 TEST-NET-1). Applied unedited it fails closed (proctor reaches no
# API server, everything is denied). Set it to your cluster's actual
# control-plane/API load-balancer CIDR before applying.
kubectl apply -f networkpolicy.yaml
kubectl apply -f proctor-service.yaml -f proctor-deployment.yaml
```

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

# 3. Enforcement SA: read grants, cannot write.
kubectl auth can-i watch egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:proctor   # expect: yes
kubectl auth can-i create egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:proctor   # expect: no
kubectl auth can-i update egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:proctor   # expect: no

# 4. Admin SA: can write (cluster-scoped), cannot watch/list.
kubectl auth can-i create egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:egress-admin   # expect: yes
kubectl auth can-i watch egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:egress-admin   # expect: no
kubectl auth can-i list egressgrants.egress.agentrunner.dev \
  --as system:serviceaccount:agentrunner-egress:egress-admin   # expect: no

# 5. TokenReview audience check: a sidecar-style token must carry
#    audience "agentrunner-envoyegress"; the proctor verifies via TokenReview
#    and denies when verification errors (fail closed). Spot-check with:
kubectl create -f - <<'EOF'
apiVersion: authentication.k8s.io/v1
kind: TokenReview
spec:
  audience: agentrunner-envoyegress
  token: "<projected-sidecar-token>"
EOF
```

## Caller identity

Envoy sidecars in runner namespaces present projected ServiceAccount tokens
with `audience: agentrunner-envoyegress`; the proctor maps token → `{namespace,
serviceAccount}` via cached TokenReview, which is the grant scope key. The
NetworkPolicy is the outer layer; authentication failure always denies.

## Notes

- The proctor's own ServiceAccount token (for API watch + TokenReview) is
  projected without a custom audience so the kube-apiserver accepts it;
  `agentrunner-envoyegress` is the audience used for *incoming* sidecar
  tokens. See comments in `proctor-deployment.yaml`.
- `deploy/proctor-deployment.yaml` references
  `ghcr.io/wrossmorrow/agentrunner-envoyegress:v0.0.0` and launches
  `cmd/decision-point` with the flags it implements. The
  `images/proctor/Dockerfile` builds `./cmd/decision-point`; wiring the image
  build into CI lands with a later work item.
- Manifests are validated in review with `kubeconform -strict -summary
  config/crd/ deploy/` when available; CEL rules are skipped by
  `kubectl apply --dry-run=client`.