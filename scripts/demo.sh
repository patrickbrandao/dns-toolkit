#!/usr/bin/env bash
# Starts the mock DNS server, runs the compliance checker against it and
# stops the server. Requires bin/dnscompliance and bin/dnsmock (make build).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/bin"

if [[ ! -x "$BIN/dnscompliance" || ! -x "$BIN/dnsmock" ]]; then
  echo "binary not found; run 'make build' first" >&2
  exit 1
fi

LOG="$(mktemp)"
"$BIN/dnsmock" -port 5533 -tls-port 8853 -doh-port 8443 >"$LOG" 2>&1 &
MOCK_PID=$!
cleanup() {
  kill "$MOCK_PID" 2>/dev/null || true
  wait "$MOCK_PID" 2>/dev/null || true
  rm -f "$LOG"
}
trap cleanup EXIT

for _ in $(seq 1 50); do
  if grep -q "UDP:" "$LOG" 2>/dev/null; then
    break
  fi
  if ! kill -0 "$MOCK_PID" 2>/dev/null; then
    echo "mock server failed to start:" >&2
    cat "$LOG" >&2
    exit 1
  fi
  sleep 0.1
done

"$BIN/dnscompliance" -insecure -color \
  -port 5533 -tls-port 8853 \
  -doh-url https://127.0.0.1:8443/dns-query \
  127.0.0.1 example.test
