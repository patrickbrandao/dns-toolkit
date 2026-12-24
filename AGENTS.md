# AGENTS.md

Instructions for agentic contributors (Claude Code, Codex, Cursor, etc.).

## Project

`dnscompliance` is a Go CLI that tests a DNS server for RFC compliance across
UDP, TCP, DoT and DoH and prints a colored report with latency and findings.
Everything is implemented with the Go standard library — **do not add external
Go modules**. The DNS wire codec lives in `internal/dnsmsg`; do not replace it
with miekg/dns.

## Quick commands

```bash
make build        # bin/dnscompliance, bin/dnsmock
make test         # go test ./... (unit + mock integration, fully offline)
make vet
make fmt          # gofmt -w
make check        # fmt + vet + test
make demo         # build, start mock, run a full report against it
```

Install toolchain (Debian/Ubuntu): `sudo apt install -y golang-go make`.

Run against the built-in mock (offline):

```bash
./bin/dnsmock -port 5533 -tls-port 8853 -doh-port 8443 &
./bin/dnscompliance -insecure -port 5533 -tls-port 8853 \
  -doh-url https://127.0.0.1:8443/dns-query 127.0.0.1 example.test
```

## Layout

- `cmd/dnscompliance/main.go` — flag parsing, input validation, exit codes.
- `cmd/dnsmock/main.go` — standalone fixture server.
- `internal/dnsmsg/` — DNS message pack/unpack, name compression, RDATA
  formatting, EDNS OPT helpers. No I/O.
- `internal/checker/` — `Run(Config) *Report`; transports, protocol, EDNS,
  record sweep, negative answers, DNSSEC, security.
- `internal/ui/` — ANSI report renderer (respects `NO_COLOR`, TTY detection,
  `-color`/`-no-color`).
- `internal/mockdns/` — mock zone `example.test` and UDP/TCP/DoT/DoH servers
  used by tests and demos.

## Invariants and conventions

1. **No network in unit tests.** Integration tests use `internal/mockdns` on
   ephemeral ports. Never rely on public resolvers in `go test`.
2. **Every check is a `Result`** with `Group`, `Check`, `Status`, `Required`,
   `Detail`, `RFC`. Statuses: PASS, FAIL, WARN, INFO, SKIP.
3. **Required vs optional:** only hard RFC 1035/7766 basics (UDP, TCP, response
   header) are `Required: true`. Optional transports (DoT/DoH), DNSSEC and
   informational probes must not fail the exit code. `--strict` escalates.
4. **Never block forever.** Every query uses `Config.Timeout`. Latency sampling
   skips a transport after its first failure.
5. **No panics on malformed packets.** `internal/dnsmsg` validates lengths,
   pointer loops (max 64 jumps) and section counts. Fuzz or table-test new
   parsing code.
6. **Colors go through `internal/ui`.** Do not print ANSI codes elsewhere.
7. **Human output on stdout, progress on stderr; `-json` is pure JSON stdout.**
8. **Keep the report honest:** distinguish "unsupported" (WARN/FAIL) from
   "NODATA but valid" (PASS) from "not exercised" (INFO/SKIP).

## Adding a check

1. Decide group and RFC. Required? Add a `Result` via `add(...)` (or
   `Report.Add`) with a concise `Detail` and the RFC section string.
2. Build queries with `querySpec`/`buildQuery`; use `exchangeUDP/TCP/TLS/DoH`
   so ID validation and parsing stay centralized.
3. Cover the feature in `internal/mockdns` so `internal/checker/checker_test.go`
   can assert PASS/FAIL offline.
4. Update `docs/RFC-CHECKLIST.md` and `README.md` if user-visible.

## Testing notes

- `internal/checker/checker_test.go` starts the mock and asserts specific
  group/check results plus latency stats and JSON output. Keep assertions
  stable; use `findResult`.
- The mock implements EDNS (NSID, cookie, BADVERS), TC at 512 B with TCP
  fallback, minimal ANY, NXDOMAIN+SOA, NODATA+SOA, REFUSED for AXFR and CHAOS,
  and self-signed DoT/DoH. `-insecure` is required for its TLS.
- Before finishing work: `make check` must pass, and run the CLI against the
  mock at least once to eyeball the ANSI report.

## Release

- Version lives in `checker.Version`. Update it for user-visible changes.
- Do not commit `bin/` or coverage files (see `.gitignore`).
