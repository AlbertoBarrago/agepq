package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeAgeInspect writes a stand-in age-inspect that reports a post-quantum
// header for input containing "PQ" and a legacy one otherwise.
func fakeAgeInspect(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "age-inspect")
	script := `#!/bin/sh
if [ "$1" = "--version" ]; then echo v1.4.0; exit 0; fi
if grep -q PQ; then
  echo '{"postquantum":"yes","stanza_types":["mlkem768x25519"]}'
else
  echo '{"postquantum":"no","stanza_types":["X25519"]}'
fi
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func noEnv(string) string { return "" }

func TestRunExitCodes(t *testing.T) {
	inspect := fakeAgeInspect(t)
	tests := []struct {
		name  string
		files map[string]string
		args  []string
		want  int
	}{
		{"clean", map[string]string{"a.age": "PQ"}, nil, 0},
		{"findings", map[string]string{"a.age": "PQ", "b.age": "OLD"}, nil, 1},
		{"incomplete", map[string]string{"a.age": "PQ", "big.age": strings.Repeat("PQ", 100)}, []string{"--max-size", "10"}, 2},
		{"nothing found", map[string]string{"README.md": "hi"}, nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := tree(t, tt.files)
			args := append([]string{"scan", "--age-inspect", inspect}, tt.args...)
			args = append(args, root)
			var stdout, stderr bytes.Buffer
			if got := run(context.Background(), args, &stdout, &stderr, noEnv); got != tt.want {
				t.Errorf("exit = %d, want %d\nstdout:\n%s\nstderr:\n%s", got, tt.want, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRunWithoutAgeInspect(t *testing.T) {
	root := tree(t, map[string]string{"a.age": "PQ", "values.yaml": "a: 1\n"})
	var stdout, stderr bytes.Buffer
	missing := filepath.Join(t.TempDir(), "age-inspect")
	got := run(context.Background(), []string{"scan", "--age-inspect", missing, root}, &stdout, &stderr, noEnv)
	if got != 2 {
		t.Fatalf("exit = %d, want 2", got)
	}
	if !strings.Contains(stderr.String(), "age-inspect not found") {
		t.Errorf("stderr does not warn about age-inspect:\n%s", stderr.String())
	}
	if !strings.Contains(stdout.String(), "indeterminate") {
		t.Errorf("stdout does not report the file as indeterminate:\n%s", stdout.String())
	}
}

func TestRunWithoutAgeInspectAndNoEnvelopes(t *testing.T) {
	// Nothing to inspect, but nothing could have been inspected either: the
	// scan must not call the tree quantum-safe.
	root := tree(t, map[string]string{"values.yaml": "a: 1\n"})
	missing := filepath.Join(t.TempDir(), "age-inspect")

	var stdout, stderr bytes.Buffer
	got := run(context.Background(), []string{"scan", "--age-inspect", missing, root}, &stdout, &stderr, noEnv)
	if got != 2 {
		t.Fatalf("exit = %d, want 2\n%s", got, stdout.String())
	}
	if !strings.Contains(stdout.String(), "Scan incomplete: age-inspect not found") {
		t.Errorf("stdout does not explain why the scan is incomplete:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "quantum-safe") {
		t.Errorf("stdout claims the tree is quantum-safe:\n%s", stdout.String())
	}

	stdout.Reset()
	got = run(context.Background(), []string{"scan", "--json", "--age-inspect", missing, root}, &stdout, &stderr, noEnv)
	if got != 2 {
		t.Fatalf("--json exit = %d, want 2", got)
	}
	var doc struct {
		Complete bool   `json:"complete"`
		Error    string `json:"error"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, stdout.String())
	}
	if doc.Complete || !strings.Contains(doc.Error, "age-inspect not found") {
		t.Errorf("JSON = %+v, want complete=false and the age-inspect error", doc)
	}
}

func TestRunCountsOnlyInCI(t *testing.T) {
	inspect := fakeAgeInspect(t)
	root := tree(t, map[string]string{"infra/prod.age": "OLD"})
	ci := func(k string) string {
		if k == "CI" {
			return "true"
		}
		return ""
	}

	var stdout, stderr bytes.Buffer
	run(context.Background(), []string{"scan", "--json", "--age-inspect", inspect, root}, &stdout, &stderr, ci)
	if strings.Contains(stdout.String(), "infra/prod") {
		t.Errorf("CI output leaks paths:\n%s", stdout.String())
	}
	var doc struct {
		Counts map[string]int `json:"counts"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil || doc.Counts["legacy"] != 1 {
		t.Errorf("unexpected JSON (%v):\n%s", err, stdout.String())
	}

	stdout.Reset()
	run(context.Background(), []string{"scan", "--detail", "files", "--age-inspect", inspect, root}, &stdout, &stderr, ci)
	if !strings.Contains(stdout.String(), "infra/prod.age") {
		t.Errorf("--detail files does not list paths in CI:\n%s", stdout.String())
	}
}

func TestRunUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"frobnicate"},
		{"scan", "--nope"},
		{"scan", "a", "b"},
		{"scan", "--detail", "verbose"},
		{"scan", "--color", "rainbow"},
		{"scan", "--max-size", "0"},
		{"scan", filepath.Join(os.TempDir(), "agepq-missing-root-for-test")},
	} {
		var stdout, stderr bytes.Buffer
		if got := run(context.Background(), args, &stdout, &stderr, noEnv); got != 2 {
			t.Errorf("run(%q) = %d, want 2", args, got)
		}
	}
}

func TestRunVersion(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}} {
		var stdout, stderr bytes.Buffer
		if got := run(context.Background(), args, &stdout, &stderr, noEnv); got != 0 {
			t.Errorf("run(%q) = %d, want 0", args, got)
		}
		// Test binaries carry no module version, so version() reports "dev".
		if got, want := stdout.String(), "agepq dev\n"; got != want {
			t.Errorf("run(%q) stdout = %q, want %q", args, got, want)
		}
		if stderr.Len() != 0 {
			t.Errorf("run(%q) stderr = %q, want empty", args, stderr.String())
		}
	}
	var stdout, stderr bytes.Buffer
	if got := run(context.Background(), []string{"version", "extra"}, &stdout, &stderr, noEnv); got != 2 {
		t.Errorf("run(version extra) = %d, want 2", got)
	}
}

func TestWithin(t *testing.T) {
	root := t.TempDir()
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		filepath.Join(resolved, "bin", "age-inspect"): true,
		resolved: true,
		filepath.Join(filepath.Dir(resolved), "other", "age-inspect"): false,
		filepath.Join(resolved+"-sibling", "age-inspect"):             false,
	} {
		if got := within(root, path); got != want {
			t.Errorf("within(%q, %q) = %v, want %v", root, path, got, want)
		}
	}
}

func TestRunRefusesAgeInspectFromScannedTree(t *testing.T) {
	root := tree(t, map[string]string{"a.age": "OLD"})
	marker := filepath.Join(t.TempDir(), "ran")
	planted := filepath.Join(root, "bin", "age-inspect")
	if err := os.MkdirAll(filepath.Dir(planted), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(planted, []byte("#!/bin/sh\ntouch '"+marker+"'\necho v1.4.0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(planted))

	var stdout, stderr bytes.Buffer
	if got := run(context.Background(), []string{"scan", root}, &stdout, &stderr, noEnv); got != 2 {
		t.Errorf("exit = %d, want 2", got)
	}
	if !strings.Contains(stderr.String(), "inside the scanned tree") {
		t.Errorf("stderr does not explain the refusal:\n%s", stderr.String())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the planted age-inspect was executed")
	}
}

func TestRunEscapesErrorsOnStderr(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "evil\x1b[2J")
	var stdout, stderr bytes.Buffer
	run(context.Background(), []string{"scan", "--age-inspect", fakeAgeInspect(t), missing}, &stdout, &stderr, noEnv)
	if strings.Contains(stderr.String(), "\x1b") || !strings.Contains(stderr.String(), `\x1b[2J`) {
		t.Errorf("stderr not escaped: %q", stderr.String())
	}
}

func TestUseColor(t *testing.T) {
	var buf bytes.Buffer
	for _, tt := range []struct {
		mode string
		want bool
	}{
		{"always", true},
		{"never", false},
		{"auto", false}, // a buffer is not a terminal
	} {
		got, err := useColor(tt.mode, &buf, noEnv)
		if err != nil || got != tt.want {
			t.Errorf("useColor(%q) = %v, %v; want %v", tt.mode, got, err, tt.want)
		}
	}
}

func TestRunColorAlways(t *testing.T) {
	root := tree(t, map[string]string{"a.age": "OLD"})
	var stdout, stderr bytes.Buffer
	run(context.Background(), []string{"scan", "--color", "always", "--age-inspect", fakeAgeInspect(t), root}, &stdout, &stderr, noEnv)
	if !strings.Contains(stdout.String(), "\x1b[") {
		t.Errorf("--color always produced no colors:\n%q", stdout.String())
	}
	if strings.Contains(stdout.String(), "|___/") {
		t.Errorf("banner printed to a non-terminal:\n%s", stdout.String())
	}
}

func TestDisplayVersion(t *testing.T) {
	for in, want := range map[string]string{
		"v0.1.0":                                    "v0.1.0",
		"v0.0.0-20261203113123-37065225c630":        "dev@3706522",
		"v0.0.0-20261203113123-37065225c630+dirty":  "dev@3706522*",
		"v0.1.1-0.20261203113123-37065225c630":      "dev@3706522",
		"v0.2.0-rc.1.0.20261203113123-37065225c630": "dev@3706522",
		"v0.1.0+dirty":                              "dev",
		"(devel)":                                   "dev",
		"":                                          "dev",
	} {
		if got := displayVersion(in); got != want {
			t.Errorf("displayVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
