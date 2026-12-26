// Package diagnose has the diagnoses that dns-mcp adds to those of the other
// programs: what a resolver does to its clients, what is in a cache, how large an
// answer may be, names that point nowhere, what a change of a zone would do.
package diagnose

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/version"
)

const (
	pass = report.StatusPass
	fail = report.StatusFail
	warn = report.StatusWarn
	info = report.StatusInfo
	skip = report.StatusSkip
)

// Exchange sends one query over udp, tcp, dot or doh.
type Exchange func(transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error)

type builder struct {
	*report.Report
	group string
}

func begin(mode, group string, names ...string) *builder {
	return &builder{&report.Report{Names: names, StartedAt: time.Now().UTC(), Mode: mode, ToolVersion: version.Version}, group}
}

func (b *builder) add(id, check, name string, status report.Status, required bool, ref report.Ref, format string, a ...any) {
	b.Add(report.Result{ID: id, Group: b.group, Check: check, Name: name, Status: status, Required: required,
		Detail: fmt.Sprintf(format, a...), RFC: ref.RFC, Level: ref.Level})
}

func (b *builder) end() *report.Report {
	b.Duration = time.Since(b.StartedAt)
	b.Compute()
	return b.Report
}

// random is a label that nobody has.
func random() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "dt-" + hex.EncodeToString(b)
}

func list(s []string, max int) string {
	if len(s) > max {
		return strings.Join(s[:max], ", ") + fmt.Sprintf(" and %d more", len(s)-max)
	}
	return strings.Join(s, ", ")
}
