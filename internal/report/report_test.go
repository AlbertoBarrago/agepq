package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/AlbertoBarrago/agepq/internal/scan"
)

func TestExitCode(t *testing.T) {
	pq := scan.FileResult{Path: "a.age", Status: scan.PostQuantum}
	legacy := scan.FileResult{Path: "b.age", Status: scan.Legacy}
	mixed := scan.FileResult{Path: "c.yaml", Status: scan.Mixed}
	skipped := scan.FileResult{Path: "d.age", Status: scan.Skipped}
	unassessed := scan.FileResult{Path: "e.yaml", Status: scan.Unassessed}
	indeterminate := scan.FileResult{Path: "f.age", Status: scan.Indeterminate}

	tests := []struct {
		name    string
		results []scan.FileResult
		walkErr error
		want    int
	}{
		{"nothing found", nil, nil, ExitClean},
		{"all post-quantum", []scan.FileResult{pq}, nil, ExitClean},
		{"legacy", []scan.FileResult{pq, legacy}, nil, ExitFindings},
		{"mixed", []scan.FileResult{mixed}, nil, ExitFindings},
		{"skipped", []scan.FileResult{pq, skipped}, nil, ExitIncomplete},
		{"unassessed", []scan.FileResult{unassessed}, nil, ExitIncomplete},
		{"indeterminate", []scan.FileResult{indeterminate}, nil, ExitIncomplete},
		{"walk stopped early", []scan.FileResult{pq}, errors.New("interrupted"), ExitIncomplete},
		{"findings win over incomplete", []scan.FileResult{legacy, skipped}, nil, ExitFindings},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Summarize(tt.results).ExitCode(tt.walkErr); got != tt.want {
				t.Errorf("ExitCode() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestWriteTextEscapesUntrustedValues(t *testing.T) {
	results := []scan.FileResult{{
		Path:        "evil\x1b[31m.age",
		Status:      scan.Legacy,
		StanzaTypes: []string{"X25519\x07"},
		Reason:      "bad\nline",
	}}
	var buf bytes.Buffer
	if err := WriteText(&buf, results, nil, Options{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Fatalf("output contains raw control characters: %q", out)
	}
	for _, want := range []string{`"evil\x1b[31m.age"`, `"X25519\a"`, `"bad\nline"`} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %s:\n%s", want, out)
		}
	}
}

func TestWriteTextCountsOnlyHidesPaths(t *testing.T) {
	results := []scan.FileResult{
		{Path: "infra/prod/db.age", Status: scan.Legacy, StanzaTypes: []string{"X25519"}},
		{Path: "big.age", Status: scan.Skipped, Reason: "too large"},
	}
	var buf bytes.Buffer
	if err := WriteText(&buf, results, nil, Options{CountsOnly: true}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "infra/prod") || strings.Contains(out, "big.age") {
		t.Fatalf("counts-only output leaks paths:\n%s", out)
	}
	for _, want := range []string{" 2 files scanned\n", " legacy        #####..... 1\n", " skipped       #####..... 1\n", "Scan incomplete: 1 file could not be assessed.", "rotated"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestWriteJSON(t *testing.T) {
	results := []scan.FileResult{
		{Path: "a.age", Kind: scan.KindAge, Status: scan.PostQuantum, Exposure: scan.ExposureUnknown, StanzaTypes: []string{"mlkem768x25519"}},
		{Path: "b.age", Kind: scan.KindAge, Status: scan.Skipped, Reason: "symlink not followed"},
	}
	for _, countsOnly := range []bool{false, true} {
		var buf bytes.Buffer
		if err := WriteJSON(&buf, results, nil, Options{CountsOnly: countsOnly}); err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Version  int               `json:"version"`
			Complete bool              `json:"complete"`
			Counts   map[string]int    `json:"counts"`
			Files    []scan.FileResult `json:"files"`
		}
		if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Version != 1 || doc.Complete || doc.Counts["post-quantum"] != 1 || doc.Counts["skipped"] != 1 || doc.Counts["legacy"] != 0 {
			t.Errorf("countsOnly=%v: unexpected document %+v", countsOnly, doc)
		}
		if countsOnly && len(doc.Files) != 0 {
			t.Errorf("counts-only JSON lists files: %+v", doc.Files)
		}
		if !countsOnly && len(doc.Files) != 2 {
			t.Errorf("JSON lists %d files, want 2", len(doc.Files))
		}
	}
}

func TestWriteJSONEscapesInvisibleCharacters(t *testing.T) {
	path := "a\u202egpj.age\u200b\U000E0041"
	results := []scan.FileResult{{Path: path, Kind: scan.KindAge, Status: scan.Legacy}}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, results, nil, Options{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.ContainsAny(out, "\u202e\u200b\U000E0041") {
		t.Fatalf("raw invisible characters in JSON: %q", out)
	}
	for _, want := range []string{`\u202e`, `\u200b`, `\udb40\udc41`} {
		if !strings.Contains(out, want) {
			t.Errorf("JSON missing %s: %s", want, out)
		}
	}
	var doc struct {
		Files []scan.FileResult `json:"files"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Files) != 1 || doc.Files[0].Path != path {
		t.Fatalf("decoded path %q, want %q", doc.Files[0].Path, path)
	}
}

func TestBar(t *testing.T) {
	tests := []struct {
		n, total int
		want     string
	}{
		{0, 0, ".........."},
		{0, 5, ".........."},
		{1, 100, "#........."},
		{1, 2, "#####....."},
		{3, 9, "####......"},
		{7, 7, "##########"},
	}
	for _, tt := range tests {
		if got := bar(tt.n, tt.total); got != tt.want {
			t.Errorf("bar(%d, %d) = %q, want %q", tt.n, tt.total, got, tt.want)
		}
	}
}

func TestWriteTextStyle(t *testing.T) {
	results := []scan.FileResult{
		{Path: "a.age", Status: scan.PostQuantum, StanzaTypes: []string{"mlkem768x25519"}},
		{Path: "long/path/b.age", Status: scan.Legacy, StanzaTypes: []string{"X25519"}},
		{Path: "c.yaml", Status: scan.Mixed},
		{Path: "d.age", Status: scan.Indeterminate, Reason: "r"},
		{Path: "e.yaml", Status: scan.Unassessed, Reason: "r"},
		{Path: "f.age", Status: scan.Skipped, Reason: "r"},
	}

	var plain bytes.Buffer
	if err := WriteText(&plain, results, nil, Options{Version: "v9"}); err != nil {
		t.Fatal(err)
	}
	out := plain.String()
	if strings.Contains(out, "\x1b") {
		t.Errorf("uncolored output contains escape sequences:\n%s", out)
	}
	if strings.Contains(out, "agepq") || strings.Contains(out, "v9") {
		t.Errorf("banner printed without Banner:\n%s", out)
	}
	for _, want := range []string{
		" [PQ ] a.age            mlkem768x25519\n",
		" [!! ] long/path/b.age  X25519\n",
		" [!? ] c.yaml",
		" [ ? ] d.age",
		" [-- ] e.yaml",
		" [>> ] f.age",
		" >> exit 1: pre-quantum envelopes found\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}

	var fancy bytes.Buffer
	if err := WriteText(&fancy, results, nil, Options{Color: true, Banner: true, Version: "v9"}); err != nil {
		t.Fatal(err)
	}
	out = fancy.String()
	for _, want := range []string{"scan v9", ansiBold + ansiRed + "[!! ]" + ansiReset, `\__,_|`} {
		if !strings.Contains(out, want) {
			t.Errorf("styled output missing %q:\n%s", want, out)
		}
	}
}

func TestWriteTextColorKeepsEscaping(t *testing.T) {
	results := []scan.FileResult{{Path: "evil\x1b]0;pwned\x07.age", Status: scan.Legacy}}
	var buf bytes.Buffer
	if err := WriteText(&buf, results, nil, Options{Color: true, Banner: true, Version: "v\x1b[2J"}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, `"evil\x1b]0;pwned\a.age"`) || !strings.Contains(out, `"v\x1b[2J"`) {
		t.Fatalf("untrusted values not quoted:\n%q", out)
	}
	// Every raw ESC left must start one of our own SGR sequences.
	for _, sgr := range []string{ansiReset, ansiBold, ansiDim, ansiRed, ansiGreen, ansiYellow, ansiMagenta, ansiCyan} {
		out = strings.ReplaceAll(out, sgr, "")
	}
	if strings.ContainsAny(out, "\x1b\x07") {
		t.Fatalf("raw control characters outside known SGR sequences:\n%q", out)
	}
}
