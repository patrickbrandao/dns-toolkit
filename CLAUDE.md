# CLAUDE.md

Project instructions for Claude Code live in **[AGENTS.md](AGENTS.md)** — read it
first. Summary:

- Independent Go programs in `cmd/` (`dns-bench`, `dns-compare`, `dns-compliance`,
  `dns-delegation`, `dns-monitor`, `dns-propagation`, `dns-query`, `dns-trace`,
  `dns-validate`, `dns-keys`, `dns-amp-scan`, `dns-zonecheck`, `dns-update`, `dns-capture`, `dns-mdns`,
  `dns-mock`, `dns-resolver-burn`, `dns-mcp`) over shared
  libraries in `internal/`; **stdlib only, no new modules** (only `cmd/dns-mcp`, a module of
  its own, has SQLite). Roadmap:
  `docs/ROADMAP.md`.
- Verify with `make check` (offline); demo with `make demo` or the two-terminal
  commands in AGENTS.md.
- **Publish every finished change at once**: raise the version, commit on `main`, then
  `make release NOTES="..."` (GitHub release latest + Docker Hub `tmsoftbrasil/`). See
  AGENTS.md.
- **No desktop or mobile work** until the project owner asks for it and gives the
  specifications (see `docs/ROADMAP.md`).
- DNS wire codec: `internal/dnsmsg` (no I/O). Transports: `internal/client`.
  Checks: `internal/checker` (`Run(Config) *report.Report`, IDs in `registry.go`).
  Results: `internal/report`. UI: `internal/ui`. Mock: `internal/mockdns`.
  Monitoring: `internal/sensor`, `internal/monitor`, `internal/notify`.
  Delegation: `internal/iterate`, `internal/delegation`. Profiles: `internal/profile`. Comparable answers: `internal/answer`,
  `internal/compare`, `internal/propagation`, `internal/atlas` (spends credits: keep its limits).
  DNSSEC: `internal/dnssec`, `internal/validate`, `internal/keys`. Zones: `internal/zonefile`,
  `internal/zonecheck`; content of each record type: `internal/rrcheck`. Captures: `internal/capture`; sent again: `internal/replay` (keep its limits). Tools of others: `internal/external`. Common flags: `internal/cli`.
  Load: `internal/bench`, `internal/burn` (keep their limits). Amplification: `internal/exposure` (keep its limits).
- MCP server: `internal/dnsmcp` (tools, limits to keep: see AGENTS.md) over `internal/mcp`, `internal/store`,
  `internal/valkey`, `internal/realip`; diagnoses in `internal/diagnose`, `internal/maildns`, `internal/netinfo`.
  Bodies of the programs: `internal/programs`.
- Each program has its own Docker target, plus `bundle` (`make docker`).
- Mandatory checks are only UDP/TCP/header; optional transports, DNSSEC and
  probes must not affect the default exit code.
- Every result carries a stable ID, group, status (PASS/FAIL/WARN/INFO/SKIP), `Required`,
  detail and an RFC reference. Add mock coverage for new checks.

When in doubt about a requirement, cite the RFC section in the result and keep
the check honest about what was actually exercised.
