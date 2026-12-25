package external

import (
	"fmt"
	"io"
	"strings"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/ui"
)

// Print writes the results as text, after the ones of the program.
func Print(p *ui.Printer, w io.Writer, results []Result) {
	fmt.Fprintf(w, "\n%s\n  %s\n", p.Title("THIRD-PARTY TOOLS"), p.Dim(Notice))
	for _, r := range results {
		name := r.Tool
		if r.Version != "" {
			name += " " + client.Clean(r.Version)
		}
		fmt.Fprintln(w, p.Mark(r.Status, fmt.Sprintf("%s: %s", name, client.Clean(r.Detail))))
		for _, f := range r.Findings {
			fmt.Fprintf(w, "    %s\n", strings.TrimSpace(fmt.Sprintf("%-8s %s %s", f.Severity, f.Text, p.Dim(f.Code))))
		}
		if r.More > 0 {
			fmt.Fprintf(w, "    %s\n", p.Dim(fmt.Sprintf("and %d more, in the JSON output of the tool", r.More)))
		}
	}
}
