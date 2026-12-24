# CLAUDE.md

Project instructions for Claude Code live in **[AGENTS.md](AGENTS.md)** — read it
first. Summary:

- Independent Go programs in `cmd/` (`dnscompliance`, `dnsmonitor`, `dnsmock`) over shared
  libraries in `internal/`; **stdlib only, no new modules**. Roadmap:
  `docs/ROADMAP.md`.
- Verify with `make check` (offline); demo with `make demo` or the two-terminal
  commands in AGENTS.md.
- DNS wire codec: `internal/dnsmsg` (no I/O). Transports: `internal/client`.
  Checks: `internal/checker` (`Run(Config) *report.Report`, IDs in `registry.go`).
  Results: `internal/report`. UI: `internal/ui`. Mock: `internal/mockdns`.
  Monitoring: `internal/sensor`, `internal/monitor`, `internal/notify`,
  `internal/monitorconf` (config file).
- Graphical apps: `apps/` is one separate module (Fyne, CGO) with
  `dnsmonitor-desktop` and `dnsmonitor-mobile`; verify with `make apps-check`.
  The mobile app only reads the API in `internal/monitorapi`.
- Each program has its own Docker target, plus `bundle` (`make docker`).
- Mandatory checks are only UDP/TCP/header; optional transports, DNSSEC and
  probes must not affect the default exit code.
- Every result carries a stable ID, group, status (PASS/FAIL/WARN/INFO/SKIP), `Required`,
  detail and an RFC reference. Add mock coverage for new checks.

When in doubt about a requirement, cite the RFC section in the result and keep
the check honest about what was actually exercised.
