# AGENTS.md — agentrunner-envoyegress

Network egress controls for running agent pods (Go 1.26).

## Verification

- `just check` — fmt-check, vet, build, `go test -race -shuffle=on -count=1 ./...`.
  This is what CI and every agent workflow verify with.
- `just lint-workflows` — runs `actionlint` against `.github/workflows/*.yml`.
- CI bot PRs cannot push `.github/workflows/**` or `CODEOWNERS`.

## Invariants (do not regress)

- **Fail-closed egress enforcement.** Deny by default on missing, expired, or
  invalid policy/grant state; never silently allow on parse or lookup error.
  Audit log shipping stays fail-open so sink outages do not stall or bypass
  enforcement.
- **Authz/infra-sensitive files are automerge-blocked** (`.github/automerge-policy.json`
  `blockedPaths`): `.github/**`, `**/CODEOWNERS`, `config/crd/**`, `charts/**`,
  `deploy/**`, `images/**`, `go.mod`, `go.sum`. Prefer changes that avoid these;
  if a task requires them, flag it for human review — the PR cannot automerge.

## Working style

- Small, single-concern diffs (automerge caps: 10 files / 500 lines).
- Conventional Commits (`type: subject`).
- Every PR description: "How to verify" with the exact `just` command(s).
