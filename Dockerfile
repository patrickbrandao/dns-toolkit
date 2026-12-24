# One target per program plus "bundle", which carries all of them:
#
#   docker build --target dns-compliance -t tmsoftbrasil/dns-compliance .
#   docker build --target bundle -t tmsoftbrasil/dns-toolkit .
#
# "make docker" builds every target. A new program in cmd/ needs its own stage.

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY . .
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w" -o /out/ ./cmd/...

# Common base of the single-program images: the licence and CA certificates.
FROM scratch AS base
LABEL org.opencontainers.image.source="https://github.com/patrickbrandao/dns-toolkit" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY LICENSE NOTICE /
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
USER 65532:65532

FROM base AS dns-bench
COPY --from=build /out/dns-bench /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dns-bench"]

FROM base AS dns-compare
COPY --from=build /out/dns-compare /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dns-compare"]

FROM base AS dns-compliance
COPY --from=build /out/dns-compliance /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dns-compliance"]

FROM base AS dns-delegation
COPY --from=build /out/dns-delegation /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dns-delegation"]

FROM base AS dns-mock
COPY --from=build /out/dns-mock /usr/local/bin/
EXPOSE 5533/udp 5533/tcp 8853/tcp 8443/tcp
ENTRYPOINT ["/usr/local/bin/dns-mock"]
CMD ["-host", "0.0.0.0", "-port", "5533", "-tls-port", "8853", "-doh-port", "8443"]

FROM base AS dns-monitor
COPY --from=build /out/dns-monitor /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dns-monitor"]
CMD ["-config", "/etc/dns-monitor.json"]

FROM base AS dns-propagation
COPY --from=build /out/dns-propagation /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dns-propagation"]

# All programs, with a shell to call them by name.
FROM alpine:3 AS bundle
LABEL org.opencontainers.image.source="https://github.com/patrickbrandao/dns-toolkit" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY LICENSE NOTICE /
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/ /usr/local/bin/
USER 65532:65532
CMD ["/bin/sh"]
