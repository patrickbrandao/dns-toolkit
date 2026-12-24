# One target per program plus "bundle", which carries all of them:
#
#   docker build --target dnscompliance -t tmsoftbrasil/dnscompliance .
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

FROM base AS dnsbench
COPY --from=build /out/dnsbench /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dnsbench"]

FROM base AS dnscompare
COPY --from=build /out/dnscompare /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dnscompare"]

FROM base AS dnscompliance
COPY --from=build /out/dnscompliance /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dnscompliance"]

FROM base AS dnsdelegation
COPY --from=build /out/dnsdelegation /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dnsdelegation"]

FROM base AS dnsmock
COPY --from=build /out/dnsmock /usr/local/bin/
EXPOSE 5533/udp 5533/tcp 8853/tcp 8443/tcp
ENTRYPOINT ["/usr/local/bin/dnsmock"]
CMD ["-host", "0.0.0.0", "-port", "5533", "-tls-port", "8853", "-doh-port", "8443"]

FROM base AS dnsmonitor
COPY --from=build /out/dnsmonitor /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dnsmonitor"]
CMD ["-config", "/etc/dnsmonitor.json"]

FROM base AS dnspropagation
COPY --from=build /out/dnspropagation /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/dnspropagation"]

# All programs, with a shell to call them by name.
FROM alpine:3 AS bundle
LABEL org.opencontainers.image.source="https://github.com/patrickbrandao/dns-toolkit" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY LICENSE NOTICE /
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/ /usr/local/bin/
USER 65532:65532
CMD ["/bin/sh"]
