// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const root = "../.."

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// sources returns the files under dirs that end in ext and are not Go tests.
func sources(t *testing.T, ext string, dirs ...string) []string {
	t.Helper()
	var out []string
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testenv" {
				return filepath.SkipDir
			}
			if !d.IsDir() && strings.HasSuffix(path, ext) && !strings.HasSuffix(path, "_test.go") {
				rel, err := filepath.Rel(root, path)
				out = append(out, rel)
				return err
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

type set map[string]bool

// add collects the first group of each match, or the whole match without a group.
func (s set) add(text, pattern string) set {
	for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1) {
		s[m[len(m)-1]] = true
	}
	return s
}

func same(t *testing.T, what string, code, page set) {
	t.Helper()
	var missing, extra []string
	for k := range code {
		if !page[k] {
			missing = append(missing, k)
		}
	}
	for k := range page {
		if !code[k] {
			extra = append(extra, k)
		}
	}
	slices.Sort(missing)
	slices.Sort(extra)
	if len(missing) > 0 {
		t.Errorf("%s: in the code, not on the page: %v", what, missing)
	}
	if len(extra) > 0 {
		t.Errorf("%s: on the page, not in the code: %v", what, extra)
	}
}

func stringLit(e ast.Expr) (string, bool) {
	l, ok := e.(*ast.BasicLit)
	if !ok || l.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(l.Value)
	return s, err == nil
}

func TestConditions(t *testing.T) {
	// The argument of each function that holds a condition reason.
	reasonArg := map[string]int{"fail": 0, "unsupported": 0, "unknown": 0, "notResolved": 0, "set": 1, "cond": 4, "setProgressing": 4}
	reasons, types := set{}, set{}
	for _, path := range sources(t, ".go", "internal/rollout", "internal/breaker") {
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, path), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				name, ok := n.Fun.(*ast.Ident)
				if !ok {
					break
				}
				i, ok := reasonArg[name.Name]
				if !ok || i >= len(n.Args) {
					break
				}
				arg := n.Args[i]
				// "TripIn"+stage: the prefix stands for all stages.
				if b, ok := arg.(*ast.BinaryExpr); ok {
					arg = b.X
				}
				if s, ok := stringLit(arg); ok {
					reasons[s] = true
				}
			case *ast.KeyValueExpr:
				if k, ok := n.Key.(*ast.Ident); ok && strings.EqualFold(k.Name, "reason") {
					if s, ok := stringLit(n.Value); ok {
						reasons[s] = true
					}
				}
			case *ast.ValueSpec:
				for i, id := range n.Names {
					if i >= len(n.Values) {
						continue
					}
					if s, ok := stringLit(n.Values[i]); ok {
						if strings.HasPrefix(id.Name, "Reason") || strings.HasPrefix(id.Name, "reason") {
							reasons[s] = true
						}
						if strings.HasPrefix(id.Name, "Cond") {
							types[s] = true
						}
					}
					if list, ok := n.Values[i].(*ast.CompositeLit); ok && id.Name == "preflightChecks" {
						for _, e := range list.Elts {
							if s, ok := stringLit(e); ok {
								types["PreFlight"+s] = true
							}
						}
					}
				}
			}
			return true
		})
	}
	page := read(t, "docs/reference/conditions.md")
	got := set{}.add(page, "(?m)^\\| `([A-Za-z]+)` \\|")
	for r := range got {
		if strings.HasPrefix(r, "TripIn") {
			delete(got, r)
			got["TripIn"] = true
		}
	}
	same(t, "reasons", reasons, got)
	same(t, "condition types", types, set{}.add(page, "(?m)^## `([A-Za-z]+)`$"))
}

func TestMetrics(t *testing.T) {
	page := read(t, "docs/reference/metrics.md")
	// section returns the metric names and the labels in the table of a component.
	section := func(component string) (names, labels set) {
		_, body, ok := strings.Cut(page, "\n## "+component+"\n")
		if !ok {
			t.Fatalf("no section %s", component)
		}
		body, _, _ = strings.Cut(body, "\n## ")
		names, labels = set{}, set{}
		for _, line := range strings.Split(body, "\n") {
			cells := strings.Split(line, "|")
			if len(cells) < 5 || !strings.Contains(cells[1], "`epitaxy") {
				continue
			}
			names.add(cells[1], "`([a-z_.]+)`")
			labels.add(cells[3], "`([a-z_]+)`")
		}
		return names, labels
	}
	source := func(paths ...string) string {
		var b strings.Builder
		for _, p := range paths {
			code, _, _ := strings.Cut(read(t, p), "\n#[cfg(test)]\nmod tests")
			b.WriteString(code)
		}
		return b.String()
	}

	for component, files := range map[string][]string{
		"epitaxy-probe":            {"crates/probe/src/metrics.rs"},
		"epitaxy-cbom-engine":      {"crates/cbom/src/metrics.rs", "crates/cbom/src/engine.rs"},
		"epitaxy-credential-agent": {"crates/credential-agent/src/metrics.rs"},
	} {
		code := source(files...)
		names, labels := section(component)
		want := set{}.add(source(files[0]), `"(epitaxy\.[a-z_.]+)"`)
		delete(want, "epitaxy.security.quantum_downgrade") // a log event
		same(t, component+" names", want, names)
		// KeyValue::new("key", ...) or a ("key", value) pair of a label set.
		keys := set{}.add(code, `KeyValue::new\(\s*"([a-z_]+)"`).
			add(code, `\("([a-z_]+)", (?:ns\.clone\(\)|[a-z.]+\.(?:into|clone|to_owned)\(\)|String::new\(\))`).
			add(code, `\("(ring|reason)", "`)
		for k := range labels {
			if !strings.Contains(code, `"`+k+`"`) {
				t.Errorf("%s: label %s is on the page, not in the code", component, k)
			}
		}
		for k := range keys {
			if !labels[k] {
				t.Errorf("%s: label %s is in the code, not on the page", component, k)
			}
		}
	}

	var operator strings.Builder
	for _, p := range sources(t, ".go", "internal/admission", "internal/rollout") {
		operator.WriteString(read(t, p))
	}
	names, labels := section("epitaxy-operator")
	same(t, "operator names", set{}.add(operator.String(), `Meter\("epitaxy-operator"\)\.[A-Za-z0-9]+\("(epitaxy\.[a-z_.]+)"`), names)
	same(t, "operator labels", set{}.add(operator.String(), `attribute\.[A-Za-z0-9]+\("([a-z_]+)"`), labels)

	cache := read(t, "internal/apiserver/cache.go")
	names, labels = section("epitaxy-apiserver")
	want := set{}
	for n := range (set{}).add(cache, `Name:\s+"([a-z_]+)"`) {
		want["epitaxy_apiserver_"+n] = true
	}
	same(t, "apiserver names", want, names)
	same(t, "apiserver labels", set{}.add(cache, `\[\]string\{"([a-z_]+)"\}`), labels)
}

func TestLabelsAndAnnotations(t *testing.T) {
	code := set{}
	for _, path := range append(sources(t, ".go", "cmd", "internal", "api"), sources(t, ".rs", "crates")...) {
		code.add(read(t, path), `["']epitaxy\.isochore\.github\.io/([a-zA-Z0-9-]+)`)
	}
	delete(code, "v1alpha1")
	same(t, "epitaxy.isochore.github.io keys", code, set{}.add(read(t, "docs/reference/labels-and-annotations.md"), "`epitaxy\\.isochore\\.github\\.io/([a-zA-Z0-9-]+)`"))
}

func TestFeatureGates(t *testing.T) {
	same(t, "feature gates",
		set{}.add(read(t, "internal/featuregate/featuregate.go"), `(?m)^\t[A-Za-z]+\s+= "([A-Za-z]+)"$`),
		set{}.add(read(t, "docs/reference/feature-gates.md"), "(?m)^\\| `([A-Za-z]+)` \\|"))
}
