# CLAUDE.md

Project instructions for Claude Code live in **[AGENTS.md](AGENTS.md)** — read it
first. Summary:

- Go CLI `dnscompliance` + mock server `dnsmock`; **stdlib only, no new modules**.
- Verify with `make check` (offline); demo with `make demo` or the two-terminal
  commands in AGENTS.md.
- DNS wire codec: `internal/dnsmsg` (no I/O). Checks: `internal/checker`
  (`Run(Config) *Report`). UI: `internal/ui`. Mock: `internal/mockdns`.
- Mandatory checks are only UDP/TCP/header; optional transports, DNSSEC and
  probes must not affect the default exit code.
- Every result carries group, status (PASS/FAIL/WARN/INFO/SKIP), `Required`,
  detail and an RFC reference. Add mock coverage for new checks.

When in doubt about a requirement, cite the RFC section in the result and keep
the check honest about what was actually exercised.
