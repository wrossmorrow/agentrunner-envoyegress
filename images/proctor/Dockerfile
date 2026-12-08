# Multi-stage build for the central proctor image (cmd/proctor): the grant
# writer / escalation-intake skeleton. The ext_proc server is a separate
# binary — see ../decision-point/Dockerfile. Pinned base images, non-root
# final user, no package manager in the final stage.
FROM golang:1.26-bookworm AS build

WORKDIR /src
COPY go.mod go.sum ./
COPY internal/ internal/
COPY cmd/ cmd/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/proctor ./cmd/proctor

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/proctor /proctor
USER nonroot:nonroot
ENTRYPOINT ["/proctor"]