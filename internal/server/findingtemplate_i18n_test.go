package server

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// TestFindingTemplatesHaveRussianText keeps the Review & Apply findings translated. The panel shows a
// finding's title, detail and remedy through its dictionary (web/dist/app.js findingRow -> hcText),
// keyed by the English exactly as findingTemplate writes it; a finding added or reworded without a
// Russian text reached the Russian panel in English (UI review cycle 2, H-01 / B-A5; wave 7). The
// texts are read from the source, so every case is covered without building a finding for each.
func TestFindingTemplatesHaveRussianText(t *testing.T) {
	dict := filepath.Join("..", "..", "web", "i18n", "ru.json")
	raw, err := os.ReadFile(dict)
	if os.IsNotExist(err) {
		t.Skipf("%s is not in this tree", dict)
	}
	if err != nil {
		t.Fatalf("read %s: %v", dict, err)
	}
	var ru map[string]string
	if err := json.Unmarshal(raw, &ru); err != nil {
		t.Fatalf("parse %s: %v", dict, err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "applyplan.go", nil, 0)
	if err != nil {
		t.Fatalf("parse applyplan.go: %v", err)
	}
	var fn *ast.FuncDecl
	for _, d := range file.Decls {
		if f, ok := d.(*ast.FuncDecl); ok && f.Name.Name == "findingTemplate" {
			fn = f
		}
	}
	if fn == nil {
		t.Fatal("findingTemplate is gone from applyplan.go; point this test at its new home")
	}
	checked := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 4 {
			return true
		}
		// Result 0 is the code; 1..3 are the title, detail and remedy the panel shows.
		for _, expr := range ret.Results[1:] {
			text, ok := constString(expr)
			if !ok || text == "" {
				continue
			}
			checked++
			if v, found := ru[text]; !found || v == "" {
				t.Errorf("findingTemplate text has no Russian text in web/i18n/ru.json: %q", text)
			}
		}
		return true
	})
	if checked < 100 {
		t.Fatalf("read only %d texts from findingTemplate; the parser no longer sees its returns", checked)
	}
}

// constString folds a string literal or a "+" chain of them.
func constString(expr ast.Expr) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(e.Value)
		return s, err == nil
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		a, okA := constString(e.X)
		b, okB := constString(e.Y)
		return a + b, okA && okB
	case *ast.ParenExpr:
		return constString(e.X)
	}
	return "", false
}
