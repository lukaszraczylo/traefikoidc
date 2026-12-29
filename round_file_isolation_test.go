package traefikoidc

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Helpers declared in review_r* files must not be used by other test files, since those files get
// renamed or deleted. Shared helpers go in *_test_helpers_test.go.
func TestRoundFilesDependOnlyOnSharedHelpers(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}

	fset := token.NewFileSet()
	files := make(map[string]*ast.File)
	var testFiles []string

	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files[name] = f
		testFiles = append(testFiles, name)
	}

	// Helpers declared in round files, by name.
	declaredIn := map[string]string{}
	for _, name := range testFiles {
		if !strings.HasPrefix(name, "review_r") {
			continue
		}
		for _, decl := range files[name].Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			fname := fn.Name.Name
			if strings.HasPrefix(fname, "Test") || strings.HasPrefix(fname, "Benchmark") || strings.HasPrefix(fname, "Fuzz") {
				continue
			}
			declaredIn[fname] = name
		}
	}

	// Flag any use from another file.
	for _, name := range testFiles {
		ast.Inspect(files[name], func(n ast.Node) bool {
			ident, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			declFile, isRoundHelper := declaredIn[ident.Name]
			if isRoundHelper && declFile != name {
				t.Errorf("%s uses %s, a helper declared in round file %s — move %s into a shared *_test_helpers_test.go file (FIX-41)", name, ident.Name, declFile, ident.Name)
			}
			return true
		})
	}
}
