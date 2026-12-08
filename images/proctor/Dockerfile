# Multi-stage build for the proctor image. Pinned base images, non-root final
# user, no package manager in the final stage.
#
# NOTE: ./cmd/proctor lands with the ext_proc server work item; this Dockerfile
# is reviewable scaffolding until then and does not build yet.
FROM golang:1.26-bookworm AS build

WORKDIR /src
COPY go.mod doc.go ./
COPY internal/ internal/
COPY cmd/ cmd/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/proctor ./cmd/proctor

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/proctor /proctor
USER nonroot:nonroot
ENTRYPOINT ["/proctor"]