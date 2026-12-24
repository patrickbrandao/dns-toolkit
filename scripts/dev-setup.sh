#!/usr/bin/env bash
# One-shot development setup and verification for Debian/Ubuntu.
# Installs the toolchain via apt, formats, vets, builds and tests the project.
set -euxo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y golang-go make ca-certificates bind9-dnsutils openssl git jq

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

gofmt -w .
go vet ./...
go build ./...
go test -count=1 ./...
make build

./bin/dns-toolkit mock -port 5533 -tls-port 8853 -doh-port 8443 >/tmp/dnsmock.log 2>&1 &
MOCK_PID=$!
trap 'kill "$MOCK_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do
  if grep -q "UDP:" /tmp/dnsmock.log 2>/dev/null; then break; fi
  sleep 0.1
done

./bin/dns-toolkit check -insecure -no-color -port 5533 -tls-port 8853 \
  -doh-url https://127.0.0.1:8443/dns-query 127.0.0.1 example.test
