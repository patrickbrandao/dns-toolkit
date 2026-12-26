package mcp

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
)

func equalFold(a, b string) bool { return strings.EqualFold(a, b) }

func (k *Skill) uri(path string) string { return "skill://" + k.Name + "/" + path }

// file returns the text of the file with the URI. SKILL.md starts with the front
// matter that the listing repeats.
func (k *Skill) file(uri string) (string, bool) {
	path, ok := strings.CutPrefix(uri, k.uri(""))
	if !ok {
		return "", false
	}
	text, ok := k.Files[path]
	if path == "SKILL.md" && ok {
		text = "---\nname: " + k.Name + "\ndescription: " + quote(k.Description) + "\n---\n\n" + text
	}
	return text, ok
}

// quote writes a text between quotes, so that YAML reads it as it is.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", " ").Replace(s) + `"`
}

func (k *Skill) entry() map[string]any {
	paths := make([]string, 0, len(k.Files))
	for p := range k.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	files := []map[string]any{}
	for _, p := range paths {
		text, _ := k.file(k.uri(p))
		sum := sha256.Sum256([]byte(text))
		files = append(files, map[string]any{"uri": k.uri(p), "digest": "sha256:" + hex.EncodeToString(sum[:]), "size": len(text)})
	}
	return map[string]any{"uri": k.uri("SKILL.md"), "frontmatter": map[string]any{"name": k.Name, "description": strings.ReplaceAll(k.Description, "\n", " ")}, "resources": files}
}
