image_repository := "ghcr.io/wrossmorrow"
image_name_prefix := "agentrunner-envoyegress"

# list targets and exit
default:
    @just --list

# format all Go files
fmt:
    gofmt -w .

# fail if any Go files are not formatted
fmt-check:
    test -z "$(gofmt -l .)"

# run go vet across all packages
vet:
    go vet ./...

# build all packages and binaries
build:
    go build ./...

# run all tests with race detection and shuffling
test:
    go test -race -shuffle=on -count=1 ./...

# run all tests verbosely
test-v:
    go test -race -shuffle=on -count=1 -v ./...

# lint GitHub Actions workflows with actionlint
lint-workflows:
    actionlint

# lint proto files (requires buf)
proto-lint:
    buf lint

# check proto formatting (diff only, fails on drift)
proto-fmt-check:
    buf format -d --exit-code

# regenerate gRPC/protobuf Go code into gen/ (requires buf, protoc-gen-go,
# protoc-gen-go-grpc on PATH)
proto-gen:
    buf generate

# check proto API compatibility against the base branch
proto-breaking BASE="main":
    buf breaking --against '.git#branch={{BASE}}'

alias validate := check

# run all formatting, static, build, and test validations
check: fmt-check proto-lint proto-fmt-check vet build test

# lint Dockerfiles with hadolint
lint-docker:
    hadolint images/proctor/Dockerfile images/decision-point/Dockerfile

# validate the rendered Envoy bootstrap with a real envoy binary (issue #34).
# Uses $ENVOY_BIN or envoy on PATH; otherwise falls back to Docker
# ($ENVOY_IMAGE, default envoyproxy/envoy:v1.40-latest per docs/CONFORMANCE.md).
# Without either it prints a notice and exits 0 — the offline protojson check
# in `go test ./deploy` covers sandboxed environments.
validate-envoy:
    #!/usr/bin/env bash
    set -euo pipefail
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    awk '{if ($0 ~ /^  envoy\.yaml: \|$/) {f=1; next} if (f) {if ($0 ~ /^    /) {sub(/^    /, ""); print} else if ($0 == "") {print ""} else {exit}}}' deploy/envoy/proctor-bootstrap.yaml > "$tmp/envoy.yaml"
    [ -s "$tmp/envoy.yaml" ] || { echo "error: extracted envoy.yaml is empty (bootstrap ConfigMap changed?)" >&2; exit 1; }
    envoy_bin="${ENVOY_BIN:-$(command -v envoy || true)}"
    if [ -n "$envoy_bin" ]; then
        echo "validating with: $envoy_bin --mode validate -c $tmp/envoy.yaml"
        "$envoy_bin" --mode validate -c "$tmp/envoy.yaml"
    elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        envoy_image="${ENVOY_IMAGE:-envoyproxy/envoy:v1.40-latest}"
        echo "validating with: docker run --rm ... $envoy_image --mode validate"
        docker run --rm -v "$tmp/envoy.yaml:/etc/envoy/envoy.yaml:ro" "$envoy_image" --mode validate -c /etc/envoy/envoy.yaml
    else
        echo "note: no envoy binary or docker daemon found (set ENVOY_BIN or install envoy/docker); schema-level validation runs via go test ./deploy"
    fi

# build the central proctor image
containerize-proctor tag="latest" *args="":
    docker build -f images/proctor/Dockerfile {{ args }} -t "{{ image_repository }}/{{ image_name_prefix }}-proctor:{{ tag }}" .

# build the Envoy ext_proc decision-point sidecar image
containerize-decision-point tag="latest" *args="":
    docker build -f images/decision-point/Dockerfile {{ args }} -t "{{ image_repository }}/{{ image_name_prefix }}-decision-point:{{ tag }}" .

# build both proctor and decision-point images
containerize tag="latest" *args="": (containerize-proctor tag args) (containerize-decision-point tag args)

# install or upgrade the central proctor control plane (e.g. just deploy-proctor sha-<commit>)
deploy-proctor tag="":
    bash deploy/install-proctor.sh "{{ tag }}"
