# agentrunner-envoyegress

Network egress controls for running agent pods: an Envoy ext_proc proctor that
enforces a static, fail-closed allowlist for egress traffic from agent pods.

- `internal/policy` — decision core (static allowlist, `Evaluate`, `DenyBody`).
- `internal/proctor` — pure decision core (static allowlist plus time-bounded EgressGrants; no gRPC imports).
- `internal/proctorsrv` — `extproc.RequestProcessor` implementation over the policy.
- `cmd/decision-point` — the ext_proc server binary, the decision-point role
  per `docs/ARCHITECTURE.md` (`--allow` repeatable, `--server-options`,
  `--namespace`/`--service-account` caller stub). Empty allowlist ⇒ deny-all.
- `deploy/envoy/proctor-bootstrap.yaml` — Envoy bootstrap ConfigMap template.
- `docs/CONFORMANCE.md` — SDK/Envoy version pins (by reference to the SDK's
  `CONFORMANCE.md`).

## Envoy configuration emitted by agentrunner

An agentrunner render emits exactly this ext_proc filter block (from
`deploy/envoy/proctor-bootstrap.yaml`, verbatim):

```yaml
- name: envoy.filters.http.ext_proc
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProc
    grpc_service:
      envoy_grpc:
        cluster_name: proctor
      timeout: 5s
    # request-headers enforcement only (this milestone);
    # body/trailer modes are NONE.
    message_timeout: 2s
    processing_mode:
      request_header_mode: SEND
      response_header_mode: NONE
      request_body_mode: NONE
      response_body_mode: NONE
      request_trailer_mode: NONE
      response_trailer_mode: NONE
    # failure_mode_allow: false == failure_mode_deny:
    # true: a proctor outage fails the request closed
    # (504), never silently allows it.
    failure_mode_allow: false
```

## Denial contract

Denials are 403s whose body is `policy.Decision.DenyBody()` —
`REASON: host. guidance.` — with the reason code also in the
`x-agentrunner-egress-reason` response header. The ratified reason-code table (ten
codes across `internal/policy` and `internal/proctor`, e.g.
`EGRESS_HOST_NOT_ALLOWED`, `EGRESS_GRANT_EXPIRED`) and the wire contract are
defined in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) § "Egress denial
convention", which also specifies the body shape and the `/egress-request`
comment contract. Enforcement is fail-closed: missing or invalid
hosts are denied, and a proctor outage fails the request closed
(`failure_mode_allow: false` / `AbortOnProcessorFailure: true`).

## Verification

- `just check` — fmt-check, vet, build, `go test -race -shuffle=on -count=1 ./...`
- `just lint-workflows` — actionlint over `.github/workflows/*.yml`

## License

Apache License 2.0 — see [LICENSE](LICENSE), matching the sibling
`github-agent-runner` repository.