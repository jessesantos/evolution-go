FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY pkg ./pkg
COPY tests/local/webhook_test.go ./tests/local/
RUN CGO_ENABLED=0 go test -mod=readonly -tags=integration -c -o /out/webhook-test ./tests/local

FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
COPY --from=build /out/webhook-test /usr/local/bin/webhook-test
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/webhook-test", "-test.v", "-test.timeout=55s"]
