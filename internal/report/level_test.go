package report_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Every result says how strongly the RFC states what it checked. A new check, or
// a new program, that forgets it fails here, even when no test runs it.
func TestEveryResultDeclaresItsLevel(t *testing.T) {
	results := 0
	for _, dir := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				sel, ok := lit.Type.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "report" {
					return true
				}
				switch sel.Sel.Name {
				case "Ref":
					t.Errorf("%s: use report.Must, Should, May or None instead of report.Ref{}", fset.Position(lit.Pos()))
				case "Result":
					results++
					level := false
					for _, e := range lit.Elts {
						kv, ok := e.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Level" {
							level = true
						}
					}
					if !level {
						t.Errorf("%s: the result does not declare its Level", fset.Position(lit.Pos()))
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if results < 6 { // one per package with a report
		t.Errorf("only %d places make results; does the test still find them?", results)
	}
}
