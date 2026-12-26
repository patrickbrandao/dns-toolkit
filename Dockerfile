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
# A module of its own, the only one with a library: SQLite.
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go -C cmd/dns-mcp build -trimpath -ldflags "-s -w" -o /out/ . && mkdir /data

# Common base of every image: a shell, the licence and CA certificates.
#
# The images of one program run it by default and open the shell when the
# command is /bin/sh; see docker/entrypoint.
FROM alpine:3 AS base
LABEL org.opencontainers.image.source="https://github.com/patrickbrandao/dns-toolkit" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY LICENSE NOTICE /
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --chmod=755 docker/entrypoint /usr/local/bin/
COPY --chmod=644 docker/shrc /etc/dns-toolkit.shrc
RUN adduser -D -u 65532 dns
ENV ENV=/etc/dns-toolkit.shrc HOME=/home/dns
USER 65532:65532

FROM base AS dns-amp-scan
COPY --from=build /out/dns-amp-scan /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-amp-scan"]

FROM base AS dns-bench
COPY --from=build /out/dns-bench /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-bench"]

# Listening to an interface needs "--network host --cap-add NET_RAW -u 0".
FROM base AS dns-capture
COPY --from=build /out/dns-capture /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-capture"]

FROM base AS dns-compare
COPY --from=build /out/dns-compare /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-compare"]

FROM base AS dns-compliance
COPY --from=build /out/dns-compliance /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-compliance"]

FROM base AS dns-delegation
COPY --from=build /out/dns-delegation /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-delegation"]

FROM base AS dns-keys
COPY --from=build /out/dns-keys /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-keys"]

# It serves the network, and so it does not start without a key: give DNS_MCP_TOKEN or
# DNS_MCP_TOKEN_FILE. As a server of one client, use "docker run -i ... -stdio".
FROM base AS dns-mcp
COPY --from=build /out/dns-mcp /usr/local/bin/
COPY cmd/dns-mcp/THIRD_PARTY.md /
COPY --from=build --chown=65532:65532 /data /data
ENV DNS_MCP_LISTEN=:8053
EXPOSE 8053/tcp
ENTRYPOINT ["entrypoint", "dns-mcp"]

# Multicast only reaches the local network with "--network host".
FROM base AS dns-mdns
COPY --from=build /out/dns-mdns /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-mdns"]

FROM base AS dns-mock
COPY --from=build /out/dns-mock /usr/local/bin/
EXPOSE 5533/udp 5533/tcp 8853/tcp 8443/tcp
ENTRYPOINT ["entrypoint", "dns-mock"]
CMD ["-host", "0.0.0.0", "-port", "5533", "-tls-port", "8853", "-doh-port", "8443"]

FROM base AS dns-monitor
COPY --from=build /out/dns-monitor /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-monitor"]
CMD ["-config", "/etc/dns-monitor.json"]

FROM base AS dns-propagation
COPY --from=build /out/dns-propagation /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-propagation"]

FROM base AS dns-query
COPY --from=build /out/dns-query /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-query"]

FROM base AS dns-resolver-burn
COPY --from=build /out/dns-resolver-burn /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-resolver-burn"]

FROM base AS dns-trace
COPY --from=build /out/dns-trace /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-trace"]

FROM base AS dns-update
COPY --from=build /out/dns-update /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-update"]

FROM base AS dns-validate
COPY --from=build /out/dns-validate /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-validate"]

FROM base AS dns-zonecheck
COPY --from=build /out/dns-zonecheck /usr/local/bin/
ENTRYPOINT ["entrypoint", "dns-zonecheck"]

# All programs, called by name. It opens the shell by default.
FROM base AS bundle
COPY --from=build /out/ /usr/local/bin/
COPY cmd/dns-mcp/THIRD_PARTY.md /
CMD ["/bin/sh"]
