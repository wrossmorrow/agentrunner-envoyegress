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

# build the central proctor image
containerize-proctor tag="latest" *args="":
    docker build -f images/proctor/Dockerfile {{ args }} -t "{{ image_repository }}/{{ image_name_prefix }}-proctor:{{ tag }}" .

# build the Envoy ext_proc decision-point sidecar image
containerize-decision-point tag="latest" *args="":
    docker build -f images/decision-point/Dockerfile {{ args }} -t "{{ image_repository }}/{{ image_name_prefix }}-decision-point:{{ tag }}" .

# build both proctor and decision-point images
containerize tag="latest" *args="": (containerize-proctor tag args) (containerize-decision-point tag args)
