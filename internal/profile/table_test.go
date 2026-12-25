package profile

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

// The table of docs/PERFIS.md is written from the rules.
func TestDocumentedTable(t *testing.T) {
	keys := map[string]bool{}
	for _, p := range All() {
		for key := range p.rules {
			keys[key] = true
		}
	}
	var sorted []string
	for key := range keys {
		sorted = append(sorted, key)
	}
	sort.Strings(sorted)
	var sb strings.Builder
	sb.WriteString("| Verificação | `zonemaster` | `icann-rst` |\n|---|---|---|\n")
	for _, key := range sorted {
		fmt.Fprintf(&sb, "| `%s` |", key)
		for _, p := range All() {
			rule, ok := p.rules[key]
			switch {
			case !ok:
				sb.WriteString(" — |")
				continue
			case rule.All != "":
				fmt.Fprintf(&sb, " %s; %s se nenhum passa;", rule.Status, rule.All)
			default:
				fmt.Fprintf(&sb, " %s;", rule.Status)
			}
			if rule.Case == "" {
				sb.WriteString(" sem caso |")
			} else {
				sb.WriteString(" " + rule.Case + " |")
			}
		}
		sb.WriteString("\n")
	}
	doc, err := os.ReadFile("../../docs/PERFIS.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), sb.String()) {
		t.Errorf("docs/PERFIS.md does not have this table:\n%s", sb.String())
	}
}
