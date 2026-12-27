package fpe

// White-box static analysis of the production source files. These tests parse
// every non-test .go file in the package directory with go/parser and enforce
// structural invariants of the v1 design: no floating point, forward AES only,
// the exact exported API surface, standard-library-only imports, and no direct
// panic statements in exported functions.

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type v3SourceFile struct {
	name string
	file *ast.File
}

// v3ParseProduction parses all non-test .go files in the current (package)
// directory and returns them sorted by file name.
func v3ParseProduction(t *testing.T) ([]v3SourceFile, *token.FileSet) {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir(.): %v", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		n := e.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatalf("no production .go files found in package directory")
	}
	fset := token.NewFileSet()
	out := make([]v3SourceFile, 0, len(names))
	for _, n := range names {
		src, err := os.ReadFile(n)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", n, err)
		}
		f, err := parser.ParseFile(fset, n, src, parser.AllErrors)
		if err != nil {
			t.Fatalf("parse %s: %v", n, err)
		}
		if f.Name.Name != "fpe" {
			t.Fatalf("%s: package %q, want fpe", n, f.Name.Name)
		}
		out = append(out, v3SourceFile{name: n, file: f})
	}
	return out, fset
}

func v3ImportPath(spec *ast.ImportSpec) string {
	p, err := strconv.Unquote(spec.Path.Value)
	if err != nil {
		return spec.Path.Value
	}
	return p
}

func v3RecvTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StarExpr:
		return v3RecvTypeName(t.X)
	case *ast.Ident:
		return t.Name
	case *ast.IndexExpr:
		return v3RecvTypeName(t.X)
	case *ast.IndexListExpr:
		return v3RecvTypeName(t.X)
	case *ast.ParenExpr:
		return v3RecvTypeName(t.X)
	default:
		return fmt.Sprintf("%T", expr)
	}
}

// TestV3NoFloatingPoint rejects all floating-point or complex types, literals,
// conversions, and math package imports in production files. Integer-only
// math/big is permitted.
func TestV3NoFloatingPoint(t *testing.T) {
	files, fset := v3ParseProduction(t)
	bannedImports := map[string]bool{
		"math":         true,
		"math/cmplx":   true,
		"math/rand":    true,
		"math/rand/v2": true,
	}
	floatTypeNames := map[string]bool{
		"float32":    true,
		"float64":    true,
		"complex64":  true,
		"complex128": true,
	}
	// Selectors that indicate big.Float/big.Rat use or math float functions.
	floatSelectors := map[string]bool{
		"Float":      true,
		"SetFloat64": true,
		"Float64":    true,
		"Float32":    true,
		"SetFloat32": true,
		"Rat":        true,
		"SetRat":     true,
		"Log":        true,
		"Ceil":       true,
		"Floor":      true,
		"Pow":        true,
	}
	for _, sf := range files {
		for _, imp := range sf.file.Imports {
			path := v3ImportPath(imp)
			if bannedImports[path] || strings.HasPrefix(path, "math/rand") {
				t.Errorf("%s: imports floating-point/random package %q", sf.name, path)
			}
		}
		ast.Inspect(sf.file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BasicLit:
				if x.Kind == token.FLOAT || x.Kind == token.IMAG {
					pos := fset.Position(x.Pos())
					t.Errorf("%s: %s literal %s", pos, x.Kind, x.Value)
				}
			case *ast.Ident:
				if floatTypeNames[x.Name] {
					pos := fset.Position(x.Pos())
					t.Errorf("%s: floating/complex type or identifier %q", pos, x.Name)
				}
			case *ast.SelectorExpr:
				if x.Sel != nil && floatSelectors[x.Sel.Name] {
					pos := fset.Position(x.Pos())
					t.Errorf("%s: selector %q looks like floating-point/big.Float/math use", pos, x.Sel.Name)
				}
			}
			return true
		})
	}
}

// TestV3ForwardAESOnly asserts that crypto/aes is imported only by cipher.go,
// that crypto/cipher is used solely for the Block interface in the expected
// files, and that no decryption-mode constructors or .Decrypt calls appear in
// production code.
func TestV3ForwardAESOnly(t *testing.T) {
	files, fset := v3ParseProduction(t)
	allowedCipherFiles := map[string]bool{
		"cipher.go": true,
		"ff1.go":    true,
		"prf.go":    true,
		"round.go":  true,
	}
	bannedSelectors := map[string]bool{
		"Decrypt":             true,
		"NewDecrypter":        true,
		"NewCBCDecrypter":     true,
		"NewCFBDecrypter":     true,
		"NewOFBDecrypter":     true,
		"NewCTR":              true,
		"NewCBCEncrypter":     true,
		"NewCFBEncrypter":     true,
		"NewOFBEncrypter":     true,
		"NewGCM":              true,
		"NewGCMWithNonceSize": true,
		"NewGCMWithTagSize":   true,
	}
	var aesFiles, cipherFiles []string
	for _, sf := range files {
		for _, imp := range sf.file.Imports {
			switch v3ImportPath(imp) {
			case "crypto/aes":
				aesFiles = append(aesFiles, sf.name)
				if sf.name != "cipher.go" {
					t.Errorf("%s: only cipher.go may import crypto/aes", sf.name)
				}
			case "crypto/cipher":
				cipherFiles = append(cipherFiles, sf.name)
				if !allowedCipherFiles[sf.name] {
					t.Errorf("%s: unexpected crypto/cipher import", sf.name)
				}
			}
		}
		ast.Inspect(sf.file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			name := sel.Sel.Name
			pos := fset.Position(sel.Pos())
			if bannedSelectors[name] {
				t.Errorf("%s: banned selector %q (forward AES only; no inverse or block modes)", pos, name)
			}
			if id, ok := sel.X.(*ast.Ident); ok {
				switch id.Name {
				case "cipher":
					if name != "Block" {
						t.Errorf("%s: crypto/cipher used for %q; only the Block interface is allowed", pos, name)
					}
				case "aes":
					if name != "NewCipher" {
						t.Errorf("%s: crypto/aes used for %q; only NewCipher is allowed", pos, name)
					}
				}
			}
			return true
		})
	}
	sort.Strings(aesFiles)
	sort.Strings(cipherFiles)
	if len(aesFiles) != 1 || aesFiles[0] != "cipher.go" {
		t.Errorf("crypto/aes importers = %v, want [cipher.go]", aesFiles)
	}
	wantCipher := []string{"cipher.go", "ff1.go", "prf.go", "round.go"}
	if strings.Join(cipherFiles, ",") != strings.Join(wantCipher, ",") {
		t.Errorf("crypto/cipher importers = %v, want %v", cipherFiles, wantCipher)
	}
}

// TestV3ExportedSurface asserts that production code exports exactly the
// documented v1 API: three struct types, three constructors, six methods, and
// eleven sentinel error variables. No exported constants, struct fields, or
// other identifiers may appear.
func TestV3ExportedSurface(t *testing.T) {
	files, fset := v3ParseProduction(t)
	var got []string
	seen := make(map[string]string)
	add := func(name, pos string) {
		if prev, ok := seen[name]; ok {
			t.Errorf("duplicate exported declaration %q at %s and %s", name, prev, pos)
			return
		}
		seen[name] = pos
		got = append(got, name)
	}
	exportedStructs := map[string]bool{}
	for _, sf := range files {
		for _, decl := range sf.file.Decls {
			pos := fset.Position(decl.Pos()).String()
			switch d := decl.(type) {
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if !ast.IsExported(s.Name.Name) {
							continue
						}
						add("type "+s.Name.Name, pos)
						st, ok := s.Type.(*ast.StructType)
						if !ok {
							t.Errorf("%s: exported type %s is %T, want struct", pos, s.Name.Name, s.Type)
							continue
						}
						exportedStructs[s.Name.Name] = true
						if st.Fields != nil {
							for _, fld := range st.Fields.List {
								if len(fld.Names) == 0 {
									// Embedded field: flag exported embedded type names.
									et := fld.Type
									if star, ok := et.(*ast.StarExpr); ok {
										et = star.X
									}
									if id, ok := et.(*ast.Ident); ok && ast.IsExported(id.Name) {
										t.Errorf("%s: %s has exported embedded field %s", pos, s.Name.Name, id.Name)
									}
									if sel, ok := et.(*ast.SelectorExpr); ok && ast.IsExported(sel.Sel.Name) {
										t.Errorf("%s: %s has exported embedded field %s", pos, s.Name.Name, sel.Sel.Name)
									}
									continue
								}
								for _, fname := range fld.Names {
									if ast.IsExported(fname.Name) {
										t.Errorf("%s: exported struct field %s.%s", pos, s.Name.Name, fname.Name)
									}
								}
							}
						}
					case *ast.ValueSpec:
						kind := "var"
						if d.Tok == token.CONST {
							kind = "const"
						}
						for _, name := range s.Names {
							if ast.IsExported(name.Name) {
								add(kind+" "+name.Name, pos)
							}
						}
					}
				}
			case *ast.FuncDecl:
				if !ast.IsExported(d.Name.Name) {
					continue
				}
				if d.Recv == nil {
					add("func "+d.Name.Name, pos)
				} else {
					if len(d.Recv.List) == 0 {
						t.Errorf("%s: method %s has empty receiver list", pos, d.Name.Name)
						continue
					}
					recv := v3RecvTypeName(d.Recv.List[0].Type)
					add("method "+recv+"."+d.Name.Name, pos)
				}
			}
		}
	}

	want := []string{
		"func NewByteCipher",
		"func NewCipher",
		"func NewStringCipher",
		"method ByteCipher.Decrypt",
		"method ByteCipher.Encrypt",
		"method Cipher.Decrypt",
		"method Cipher.Encrypt",
		"method StringCipher.Decrypt",
		"method StringCipher.Encrypt",
		"type ByteCipher",
		"type Cipher",
		"type StringCipher",
		"var ErrDomainTooSmall",
		"var ErrInputTooLong",
		"var ErrInputTooShort",
		"var ErrInvalidAlphabet",
		"var ErrInvalidKeySize",
		"var ErrInvalidRadix",
		"var ErrInvalidUTF8",
		"var ErrSymbolNotInAlphabet",
		"var ErrSymbolOutOfRange",
		"var ErrTweakTooLong",
		"var ErrUninitializedCipher",
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		gotSet := make(map[string]bool, len(got))
		for _, g := range got {
			gotSet[g] = true
		}
		wantSet := make(map[string]bool, len(want))
		for _, w := range want {
			wantSet[w] = true
		}
		var missing, extra []string
		for _, w := range want {
			if !gotSet[w] {
				missing = append(missing, w)
			}
		}
		for _, g := range got {
			if !wantSet[g] {
				extra = append(extra, g)
			}
		}
		t.Errorf("exported surface mismatch\nmissing: %q\nextra: %q\ngot: %q", missing, extra, got)
	}
	for _, g := range got {
		if strings.HasPrefix(g, "const ") {
			t.Errorf("unexpected exported constant: %s", g)
		}
	}
	sentinelCount := 0
	for _, g := range got {
		if strings.HasPrefix(g, "var Err") {
			sentinelCount++
		}
	}
	if sentinelCount != 11 {
		t.Errorf("exported sentinel var count = %d, want 11", sentinelCount)
	}
	for _, name := range []string{"Cipher", "StringCipher", "ByteCipher"} {
		if !exportedStructs[name] {
			t.Errorf("expected exported struct type %s", name)
		}
	}
}

// TestV3ImportsStdlibOnly asserts every production import is a standard-library
// package from the permitted set and that go.mod has no dependencies, no
// toolchain directive, and declares go 1.26.0.
func TestV3ImportsStdlibOnly(t *testing.T) {
	files, _ := v3ParseProduction(t)
	allowed := map[string]bool{
		"crypto/aes":      true,
		"crypto/cipher":   true,
		"encoding/binary": true,
		"errors":          true,
		"fmt":             true,
		"math/big":        true,
		"strings":         true,
		"unicode/utf8":    true,
	}
	used := make(map[string][]string)
	for _, sf := range files {
		for _, imp := range sf.file.Imports {
			path := v3ImportPath(imp)
			first := strings.SplitN(path, "/", 2)[0]
			if strings.Contains(first, ".") {
				t.Errorf("%s: non-stdlib import path %q", sf.name, path)
			}
			if !allowed[path] {
				t.Errorf("%s: import %q is not in the permitted stdlib set", sf.name, path)
			}
			used[path] = append(used[path], sf.name)
		}
	}
	for _, want := range []string{"crypto/aes", "crypto/cipher", "encoding/binary", "errors", "fmt", "math/big", "strings", "unicode/utf8"} {
		if len(used[want]) == 0 {
			t.Errorf("expected production code to import %q", want)
		}
	}

	data, err := os.ReadFile(filepath.Join("..", "go.mod"))
	if err != nil {
		t.Fatalf("ReadFile(../go.mod): %v", err)
	}
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		lines = append(lines, line)
	}
	wantLines := []string{
		"module github.com/FachengG/fpe",
		"go 1.26.0",
	}
	if strings.Join(lines, "\n") != strings.Join(wantLines, "\n") {
		t.Errorf("go.mod directives = %q, want exactly %q (no require/toolchain/replace)", lines, wantLines)
	}
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "require", "toolchain", "replace", "exclude", "retract", "godebug":
			t.Errorf("go.mod must not contain %q directive: %q", fields[0], line)
		}
	}
}

// TestV3NoPanicStatementsInProduction reports internal invariant panic guards
// and fails if any panic call appears directly in an exported function or
// method.
func TestV3NoPanicStatementsInProduction(t *testing.T) {
	files, fset := v3ParseProduction(t)
	type site struct {
		file, fn string
		line     int
	}
	var sites []site
	for _, sf := range files {
		for _, decl := range sf.file.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := call.Fun.(*ast.Ident)
				if !ok || id.Name != "panic" {
					return true
				}
				pos := fset.Position(call.Pos())
				sites = append(sites, site{file: sf.name, fn: fd.Name.Name, line: pos.Line})
				if fd.Recv == nil && ast.IsExported(fd.Name.Name) {
					t.Errorf("%s:%d: panic call inside exported function %s", sf.name, pos.Line, fd.Name.Name)
				}
				if fd.Recv != nil && ast.IsExported(fd.Name.Name) {
					t.Errorf("%s:%d: panic call inside exported method %s", sf.name, pos.Line, fd.Name.Name)
				}
				return true
			})
		}
	}
	if len(sites) == 0 {
		t.Logf("no panic statements found in production files")
		return
	}
	for _, s := range sites {
		t.Logf("panic guard at %s:%d in unexported helper %s", s.file, s.line, s.fn)
	}
}
