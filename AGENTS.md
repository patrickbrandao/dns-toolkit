# AGENTS.md

Instructions for agentic contributors (Claude Code, Codex, Cursor, etc.).

## Project

`dns-toolkit` is a set of independent Go programs that share the libraries in
`internal/`. `dnscompliance` tests a server for RFC compliance across UDP, TCP,
DoT and DoH and prints a colored report with latency and findings; `dnsmonitor`
watches servers and reports failures; `dnsmock` runs a local fixture server. Goals, architecture rules and planned programs are
in `docs/ROADMAP.md`.
Everything is implemented with the Go standard library — **do not add external
Go modules**. The DNS wire codec lives in `internal/dnsmsg`; do not replace it
with miekg/dns.

## Quick commands

```bash
make build        # every program in cmd/, into bin/
make dnsmock      # a single program (any directory name in cmd/)
make docker       # one image per program + bundle (make docker-<program>)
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

- `cmd/<program>/` — one independent program per directory: flag parsing, input
  validation, exit codes. Logic belongs in `internal/`; programs never import
  each other.
- `Dockerfile` — one target per program plus `bundle`.
- `internal/version/` — the version shared by every program.
- `internal/dnsmsg/` — DNS message pack/unpack, name compression, RDATA
  formatting, EDNS OPT helpers. No I/O.
- `internal/client/` — DNS exchanges over UDP/TCP/DoT/DoH (`Client`,
  `QuerySpec`, `BuildQuery`, `Exchange*`). Knows nothing about checks.
- `internal/report/` — result model, summary, latency statistics, JSON. Knows
  nothing about specific checks.
- `internal/checker/` — `Run(Config) *report.Report`; `registry.go` holds the
  group order (`suite`) and every check definition.
- `internal/sensor/` — what is monitored: sensor model, defaults, validation.
- `internal/monitor/` — `Probe`, `Monitor.RunOnce`/`Run`, failure and recovery
  events. `internal/notify/` — event delivery (stdout, JSONL, syslog, webhook).
  Neither depends on flags or files. `Manager` applies sensor edits while
  running, for programs where the user changes sensors.
- `internal/monitorconf/` — the monitoring configuration file, shared by
  `dnsmonitor` and the graphical apps.
- `internal/monitorapi/` — read-only HTTP status API served by
  `dnsmonitor -api`, and its client. The path is versioned: only add fields.
- `apps/` — the graphical programs, one Go module apart so that the root module
  stays stdlib only. They use Fyne and CGO. `make apps-check` tests both
  without a display; `make check` does not cover them.
  - `dnsmonitor-desktop`: `engine.go` has no interface code.
  - `dnsmonitor-mobile`: never probes; it polls the API while in front. Run it
    on a computer with `go run -tags mobile .` in its folder.
  - `internal/statusui`: texts and widgets that both use.
  - Widgets are only touched on Fyne's main goroutine (`fyne.Do`). Refresh what
    was hidden when showing it, or it keeps the previous theme. Do not use
    `test.LaidOutObjects` on a live window: it recreates renderers and leaves
    labels blank.
- `internal/ui/` — ANSI report renderer (respects `NO_COLOR`, TTY detection,
  `-color`/`-no-color`).
- `internal/mockdns/` — mock zone `example.test` and UDP/TCP/DoT/DoH servers
  used by tests and demos.

## Invariants and conventions

1. **No network in unit tests.** Integration tests use `internal/mockdns` on
   ephemeral ports. Never rely on public resolvers in `go test`.
2. **Every check is a `Result`** with `ID`, `Group`, `Check`, `Status`,
   `Required`, `Detail`, `RFC`. IDs are public: never rename or reuse one.
   Statuses: PASS, FAIL, WARN, INFO, SKIP.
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

1. Decide group, RFC and whether it is required. `define(...)` it in
   `internal/checker/registry.go` with a stable `<group>.<slug>` ID, then report
   with `add(r, chkX, ...)`, a concise `Detail` and the RFC section string.
2. Build queries with `client.QuerySpec`; use `ExchangeUDP/TCP/TLS/DoH`
   so ID validation and parsing stay centralized.
3. Cover the feature in `internal/mockdns` so `internal/checker/checker_test.go`
   can assert PASS/FAIL offline.
4. Update `docs/RFC-CHECKLIST.md` and `README.md` if user-visible.

## Adding a program

1. Create `cmd/<name>/main.go` with a testable `run` function returning the
   exit code, and put the logic in its own `internal/` package on top of
   `internal/client`. The Makefile finds the program by its directory.
2. Add a stage named `<name>` to the `Dockerfile`; `make docker` (also run in
   CI) fails without it. The bundle picks the program up by itself.
3. Update the program tables in `README.md` and `docs/ROADMAP.md`.

## Testing notes

- `internal/checker/golden_test.go` pins the whole report for several mock
  behaviours. After an intentional change, run
  `go test ./internal/checker -run TestGolden -update` and review the diff.
- `internal/checker/checker_test.go` starts the mock and asserts specific
  group/check results plus latency stats and JSON output. Keep assertions
  stable; use `findResult`.
- The mock implements EDNS (NSID, cookie, BADVERS), TC at 512 B with TCP
  fallback, minimal ANY, NXDOMAIN+SOA, NODATA+SOA, REFUSED for AXFR and CHAOS,
  and self-signed DoT/DoH. `-insecure` is required for its TLS.
- Before finishing work: `make check` must pass, and run the CLI against the
  mock at least once to eyeball the ANSI report.

## Release

- Version lives in `internal/version`. Update it for user-visible changes.
- Do not commit `bin/` or coverage files (see `.gitignore`).
