FROM golang:1.26.10-alpine@sha256:87c65a688975c0b1d4585d204874c45ca78354670e3a5f11368c5a492303d696 AS build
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
