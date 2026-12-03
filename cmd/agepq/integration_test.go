//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
)

// TestRealFixtures scans files produced by age v1.4.0 and sops v3.13.3 with
// throwaway keys (testdata/real), using a real age-inspect. Run with:
//
//	AGEPQ_AGE_INSPECT=/path/to/age-inspect go test -tags integration ./cmd/agepq
func TestRealFixtures(t *testing.T) {
	inspect := os.Getenv("AGEPQ_AGE_INSPECT")
	if inspect == "" {
		t.Fatal("AGEPQ_AGE_INSPECT must point to age-inspect >= 1.4")
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(),
		[]string{"scan", "--json", "--detail", "files", "--age-inspect", inspect, "testdata/real"},
		&stdout, &stderr, func(string) string { return "" })
	if code != 1 {
		t.Errorf("exit = %d, want 1\nstderr: %s", code, stderr.String())
	}

	var doc struct {
		Files []struct {
			Path   string `json:"path"`
			Status string `json:"status"`
		} `json:"files"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, stdout.String())
	}
	want := map[string]string{
		"app/groups.yaml":        "unassessed",
		"app/legacy.yaml":        "legacy",
		"app/mixed.yaml":         "mixed",
		"app/pq.yaml":            "post-quantum",
		"secrets/armored-pq.age": "post-quantum",
		"secrets/legacy.age":     "legacy",
		"secrets/pq.age":         "post-quantum",
		"secrets/ssh.age":        "legacy",
	}
	got := map[string]string{}
	for _, f := range doc.Files {
		got[f.Path] = f.Status
	}
	if len(got) != len(want) {
		t.Errorf("got %d files, want %d: %v", len(got), len(want), got)
	}
	for path, status := range want {
		if got[path] != status {
			t.Errorf("%s: status %q, want %q", path, got[path], status)
		}
	}
}
