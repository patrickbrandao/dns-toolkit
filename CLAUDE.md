# CLAUDE.md

Project instructions for Claude Code live in **[AGENTS.md](AGENTS.md)** — read it
first. Summary:

- Go CLI `dns-toolkit` with subcommands `check` and `mock` (aliases
  `dnscompliance`, `dnsmock`); **stdlib only, no new modules**.
- Verify with `make check` (offline); demo with `make demo` or the two-terminal
  commands in AGENTS.md.
- DNS wire codec: `internal/dnsmsg` (no I/O). Transports: `internal/client`.
  Checks: `internal/checker` (`Run(Config) *report.Report`, IDs in `registry.go`).
  Results: `internal/report`. CLI: `internal/cli`. UI: `internal/ui`. Mock:
  `internal/mockdns`.
- Mandatory checks are only UDP/TCP/header; optional transports, DNSSEC and
  probes must not affect the default exit code.
- Every result carries a stable ID, group, status (PASS/FAIL/WARN/INFO/SKIP), `Required`,
  detail and an RFC reference. Add mock coverage for new checks.

When in doubt about a requirement, cite the RFC section in the result and keep
the check honest about what was actually exercised.
