#!/usr/bin/env bash
# One-shot development setup and verification for Debian/Ubuntu.
# Installs the toolchain via apt, formats, vets, builds and tests the project.
set -euxo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y golang-go make ca-certificates bind9-dnsutils openssl git jq

# Debian 12 and Ubuntu 22.04 have an older Go, which fails with a confusing error.
if ! go version | grep -qE 'go(1\.(2[2-9]|[3-9][0-9])|[2-9])'; then
  echo "Go 1.22 or newer is needed, and this system has: $(go version). On Debian 12, install golang-go from bookworm-backports." >&2
  exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

gofmt -w .
go vet ./...
go build ./...
go test -count=1 ./...
make build

./bin/dns-mock -port 5533 -tls-port 8853 -doh-port 8443 >/tmp/dns-mock.log 2>&1 &
MOCK_PID=$!
trap 'kill "$MOCK_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do
  if grep -q "UDP:" /tmp/dns-mock.log 2>/dev/null; then break; fi
  sleep 0.1
done

./bin/dns-compliance -insecure -no-color -port 5533 -tls-port 8853 \
  -doh-url https://127.0.0.1:8443/dns-query 127.0.0.1 example.test
