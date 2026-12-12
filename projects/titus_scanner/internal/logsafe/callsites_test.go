package logsafe

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Log keys that would hold sensitive data: file names and paths, project names, content, secrets, error text.
var bannedKeys = map[string]bool{
	"path": true, "original_path": true, "file": true, "file_path": true, "filename": true, "file_name": true,
	"entry": true, "git_dir": true, "dir": true, "project": true, "project_name": true, "error": true, "err": true,
	"snippet": true, "match": true, "matched_content": true, "content": true, "secret": true, "panic": true,
}

var slogMethods = map[string]bool{"Debug": true, "Info": true, "Warn": true, "Error": true}

// TestLogCallSitesNameIdsOnly fails when a slog call in the service passes a banned key or an error value (log
// logsafe.ErrorClass(err) instead).
func TestLogCallSitesNameIdsOnly(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	var problems []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !slogMethods[sel.Sel.Name] {
				return true
			}
			if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "slog" {
				return true
			}
			args := call.Args[1:] // after the message: key, value pairs
			for i := 0; i+1 < len(args); i += 2 {
				if lit, ok := args[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					key, _ := strconv.Unquote(lit.Value)
					if bannedKeys[key] {
						problems = append(problems, fset.Position(call.Pos()).String()+": key "+key)
					}
				}
				if id, ok := args[i+1].(*ast.Ident); ok && (id.Name == "err" || strings.HasSuffix(id.Name, "Err")) {
					problems = append(problems, fset.Position(call.Pos()).String()+": error value "+id.Name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) > 0 {
		t.Fatalf("log calls that may write sensitive data:\n%s", strings.Join(problems, "\n"))
	}
}
