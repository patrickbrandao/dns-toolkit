package main

import (
	"fmt"
	"sort"
	"strings"
)

func formatHeaders(h map[string]string) string {
	var lines []string
	for k, v := range h {
		lines = append(lines, k+": "+v)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func parseHeaders(text string) (map[string]string, error) {
	var h map[string]string
	for i, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			// The line may hold a secret: do not repeat it.
			return nil, fmt.Errorf("cabeçalho da linha %d: use o formato Nome: valor", i+1)
		}
		if h == nil {
			h = map[string]string{}
		}
		h[name] = strings.TrimSpace(value)
	}
	return h, nil
}
