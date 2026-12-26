# AGENTS.md

Instructions for agentic contributors (Claude Code, Codex, Cursor, etc.).

## Project

`dns-toolkit` is a set of independent Go programs that share the libraries in
`internal/`. `dns-compliance` tests a server for RFC compliance across UDP, TCP,
DoT and DoH and prints a colored report with latency and findings; `dns-monitor`
watches servers and reports failures; `dns-mock` runs a local fixture server; `dns-mcp`
gives everything to AI agents as an MCP server. Goals, architecture rules and planned programs are
in `docs/ROADMAP.md`.
Everything is implemented with the Go standard library — **do not add external
Go modules**. The only exception is SQLite in `dns-mcp`, which for that reason is a module
of its own in `cmd/dns-mcp` (Go 1.26, `docs/DECISIONS.md` DEC-010): keep there only what needs it,
and build or test it with `go -C cmd/dns-mcp ...` (the Makefile does). The DNS wire codec lives in `internal/dnsmsg`; do not replace it
with miekg/dns.

## Quick commands

```bash
make build        # every program in cmd/, into bin/
make dns-mock      # a single program (any directory name in cmd/)
make docker       # one image per program + bundle (make docker-<program>)
make test         # go test ./... (unit + mock integration, fully offline)
make vet
make fmt          # gofmt -w
make check        # fmt + vet + test
make demo         # build, start mock, run a full report against it
```

Install toolchain (Debian 13, Ubuntu 24.04 or newer: Go 1.22 is needed): `sudo apt install -y golang-go make`.

Run against the built-in mock (offline):

```bash
./bin/dns-mock -port 5533 -tls-port 8853 -doh-port 8443 &
./bin/dns-compliance -insecure -port 5533 -tls-port 8853 \
  -doh-url https://127.0.0.1:8443/dns-query 127.0.0.1 example.test
```

## Layout

- `cmd/dns-<name>/` — every program name starts with `dns-`, a requirement of the
  project owner. One independent program per directory: flag parsing, input
  validation, exit codes. Logic belongs in `internal/`; programs never import
  each other.
- `internal/programs/` — the body of each program, so that `dns-mcp` has them all inside;
  `cmd/<name>/main.go` only calls it.
- `internal/dnsmcp/` — the server `dns-mcp`: tools by group (`catalog.go`), configuration, jobs,
  history, what the agent is told (`advice.go`, `knowledge/`). Tools run the programs in child
  processes (`program.go`) or call the libraries. Keep: no key only on loopback, load only on
  private networks without `allow_public_load`, `Config.denied` on every address, bounded memory
  and history. A tool needs its row in `docs/DNS-MCP.md` (a test compares them).
- `internal/mcp/` — the protocol: HTTP, SSE, stdio, revisions, tasks and skills. Knows nothing
  about DNS. `internal/realip/` — address of the client behind a trusted proxy.
  `internal/store/` — history (in memory; SQLite in `cmd/dns-mcp`). `internal/valkey/` — client.
- `internal/diagnose/`, `internal/maildns/` — diagnoses that only `dns-mcp` has, over
  `internal/lookup/`. `internal/netinfo/` — RDAP, WHOIS, RIPEstat, certificate logs, Globalping:
  only public addresses, checked when connecting, and nothing about the user in the requests.
- `Dockerfile` — one target per program plus `bundle`. Every image has a shell:
  `docker/entrypoint` opens it for `/bin/sh` (not for `sh`, which is also a zone) and
  `docker/shrc` greets interactive use.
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
  Neither depends on flags or files.
- `internal/iterate/` — follows delegations from the root (`Walker`), with no
  resolver. `internal/delegation/` — the checks of `dns-delegation`, defined in
  `checks.go`.
- `internal/answer/` — asks a server and normalizes the response so that it can
  be compared. `internal/compare/` — differences and snapshots of `dns-compare`.
  `internal/external/` — installed tools of other projects (`-external`): no shell, limited time and
  output, never by default, never in our images, and no effect on the exit code.
  `internal/replay/` — queries of a capture sent again (`dns-compare -replay`): only opcode QUERY,
  never to an address of the capture, and with its own limits, which must be kept.
- `internal/propagation/` — the current answer of a name and the state of each
  resolver, for `dns-propagation`. `internal/atlas/` — probes of RIPE Atlas (`-atlas`): never
  without `-yes`, one measurement a run, at most 50 probes, and the key is never an argument nor
  shown. Its tests use a local HTTP server. `internal/pool/` — bounded concurrency.
- `internal/profile/` — the `-profile` rules: which checks run and what each problem is worth.
  They are inspired by other suites and never claim to be them; the table in
  `docs/PERFIS.md` is compared with the rules by a test.
- `internal/query/` — queries with every option, for `dns-query`; `internal/transfer/` —
  AXFR and IXFR; `internal/tsig/` — TSIG; `internal/update/` — RFC 2136 updates.
- `internal/zonefile/` — master file parser; `internal/zonecheck/` — checks of
  `dns-zonecheck`, with IDs in `zonecheck.go`. `internal/rrcheck/` — what the content of each record
  type must say, one rule set for every program, no I/O: every rule cites its RFC, and `Refused` is
  only for what makes BIND refuse the zone (DEC-016). `judge.go` serves live answers and zones alike;
  `score.go` has the weights of the score of a record (DEC-017).
- `internal/dnssec/` — signatures and denial proofs, no I/O; its `testdata` was signed by
  BIND. `internal/validate/` — chain of trust, DANE and `dns-validate`; `internal/keys/` —
  `dns-keys`. `internal/trace/` — `dns-trace`.
- `internal/capture/` — pcap, pcapng, dnstap and live capture on Linux, for `dns-capture`.
  `tlds.txt` is IANA's list; refresh it now and then. `internal/mdns/` — `dns-mdns`.
- `internal/cli/` — common flags, and `Output` (`output.go`): text, JSON and JSON Lines for
  every program, documented in `docs/SAIDA.md`. `programs_test.go` runs every program in
  every format, with and without colours; add an invocation for a new program.
- `docs/EQUIVALENCIAS.md` — which command does what other DNS tools do; keep it current.
- `internal/bench/` — fixed-rate load for `dns-bench`. Its limits (`MaxQPS`,
  `MaxDuration`, `MaxInFlight`) and the `-yes` confirmation outside private
  networks are requirements of the project owner: do not relax them. Tests must
  only load servers on 127.0.0.1.
- `internal/burn/` — low-CPU, low-memory, zero-alloc high-throughput stress engine for
  `dns-resolver-burn` (profiles, waves, persistent multi-socket UDP, fire-and-forget +
  canary, container sharding). Keep `-yes` outside private networks, pinned target IP,
  no source-IP spoofing, and tests only against 127.0.0.1.
- `internal/exposure/` — open resolvers, measured amplification and exposed mDNS, for
  `dns-amp-scan` and `dns-compliance`. It is for auditing one's own networks: keep its limits
  (`MaxTargets`, `MaxRate`, `MaxParallel`), the `-yes` confirmation and targets given only as
  addresses, and never forge source addresses. Tests must only scan 127.0.0.1.
- `scripts/homologation/` — `make homologation`: the same cases on the binaries and
  on the images, checked against BIND and dig. Needs Docker and the Internet, so it is
  not part of `make check`. Add a case for every new feature.
- `internal/ui/` — ANSI report renderer (respects `NO_COLOR`, TTY detection,
  `-color`/`-no-color`).
- `internal/mockdns/` — mock zone `example.test` and UDP/TCP/DoT/DoH servers
  used by tests and demos. `zones.go` serves any zones given as text; `lab.go`
  is a tree of correct and broken delegations. Tests use it in memory, because
  macOS lacks the loopback addresses it needs; `dns-mock -lab` serves it on Linux.
  `faults.go` has the faults of `Options.Faults` and `dns-mock -fault`; add one, with its
  row in `docs/DNS-MOCK.md`, when a check needs a server that misbehaves in a new way.
- `docs/report.schema.json` — the JSON of every `report.Report`. A test fails when the
  output and the schema differ: add new members to it, and raise `report.SchemaVersion`
  only for changes that break readers.

## Publishing: every change goes out at once

The project owner requires every local change to be published immediately: pushed to
`main` on GitHub (`patrickbrandao/dns-toolkit`), released as **latest**, and its images
pushed to Docker Hub under `tmsoftbrasil/`. This is a standing order; do not ask again.
For each finished change:

1. Raise the version in `internal/version/version.go` (patch for fixes and documents,
   minor for features).
2. Run `make check`, and `make homologation` when a program changed.
3. Commit on `main` with the repository's configured noreply e-mail.
4. Run `make release NOTES="what changed, in Portuguese"`.

`scripts/release.sh` needs `gh` and `docker` signed in on this computer; no secret is kept
in GitHub. Everything published is public: never commit credentials, personal data or a
file the owner left out of git. `tmp/` (reports) and `tasks/` are local only: read them
when useful, never add them to git. `tasks/open/` has the problems still to solve,
`tasks/closed/` the finished ones and `tasks/notes/` one short note per audit round: move a
task to `tasks/closed/` as soon as it is finished. Search them by explicit path, because
searches from the root skip ignored folders. Record decisions that must last, with their
reason, in `docs/DECISIONS.md` (create it with the first one); it is public, like the rest.

## Out of scope for now

Do not design, write or prepare code for desktop or mobile apps. They start only
after every Linux (Docker) and Mac (terminal) tool is finished and approved, when
the project owner says so and gives their specifications. See `docs/ROADMAP.md`.

## Invariants and conventions

1. **No network in unit tests.** Integration tests use `internal/mockdns` on
   ephemeral ports. Never rely on public resolvers in `go test`.
2. **Every check is a `Result`** with `ID`, `Group`, `Check`, `Status`,
   `Required`, `Detail`, `RFC`, `Level`. IDs are public: never rename or reuse one.
   `Level` is MUST, SHOULD, MAY or NONE, read in the text of the cited section and not taken
   from the status or from `Required`. Citations are `report.Must("RFC 7766 §5")`,
   `report.Should`, `report.May` or `report.None`, so that none lacks a level.
   Statuses: PASS, FAIL, WARN, INFO, SKIP.
3. **Required vs optional:** only hard RFC 1035/7766 basics (UDP, TCP, response
   header) are `Required: true`. Optional transports (DoT/DoH), DNSSEC and
   informational probes must not fail the exit code. `--strict` escalates.
4. **Never block forever.** Every query uses `Config.Timeout`. Latency sampling
   skips a transport after its first failure.
5. **No panics on malformed packets.** `internal/dnsmsg` validates lengths,
   pointer loops (max 64 jumps) and section counts. Fuzz or table-test new
   parsing code.
6. **Colors go through `internal/ui`,** also in JSON. Do not print ANSI codes elsewhere.
7. **Human output on stdout, progress on stderr; `-json` and
   `-jsonl` are pure JSON on stdout.** Write them with `cli.Output`, never with an encoder of
   your own. In `dns-monitor`, `-json` is JSON Lines and `-jsonl` is a file, for compatibility.
8. **Keep the report honest:** distinguish "unsupported" (WARN/FAIL) from
   "NODATA but valid" (PASS) from "not exercised" (INFO/SKIP).

## Adding a check

1. Decide group, RFC and whether it is required. `define(...)` it in
   `internal/checker/registry.go` with a stable `<group>.<slug>` ID, then report
   with `add(r, chkX, ...)`, a concise `Detail` and the RFC section with its level.
2. Build queries with `client.QuerySpec`; use `ExchangeUDP/TCP/TLS/DoH`
   so ID validation and parsing stay centralized.
3. Cover the feature in `internal/mockdns` so `internal/checker/checker_test.go`
   can assert PASS/FAIL offline.
4. Add the ID to the table of levels in `docs/RFC-CHECKLIST.md`, with the text it is based on:
   the tests compare it with the results (`internal/report/reporttest`). Update `README.md`
   if user-visible.

## Adding a program

1. Create `internal/programs/<name>` with a testable function returning the exit code, register
   it in `programs.go`, call it from `cmd/<name>/main.go`, and put the logic in its own `internal/`
   package on top of `internal/client`. Consider a tool for it in `internal/dnsmcp`.
   `coverage_test.go` there fails until each flag of every program is in a tool or in the list of those
   left out, with the reason. The Makefile finds the program by its directory.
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
- `internal/checker/faults_test.go` runs the checks against each fault of the mock.
- The mock implements EDNS (NSID, cookie, BADVERS), TC at 512 B with TCP
  fallback, minimal ANY, NXDOMAIN+SOA, NODATA+SOA, REFUSED for AXFR and CHAOS,
  and self-signed DoT/DoH. `-insecure` is required for its TLS.
- `FuzzUnpack`, `FuzzRead`, `FuzzParse` and `FuzzUnpunycode` cover what reads data from others: run
  `make fuzz` after changing one of them, and see `docs/FUZZING.md`. An input that fails
  stays in `testdata/fuzz/` as a test case.
- Before finishing work: `make check` must pass, and run the CLI against the
  mock at least once to eyeball the ANSI report.

## Release

- Version lives in `internal/version`. Update it for user-visible changes.
- Do not commit `bin/` or coverage files (see `.gitignore`).
