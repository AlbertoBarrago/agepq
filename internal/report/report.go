// Package report renders scan results as text or JSON and maps them to the
// process exit code.
//
// Paths, reasons and stanza types come from untrusted files: text output
// quotes any value with non-printable characters so that a crafted file name
// cannot inject terminal escape sequences. JSON escapes them by itself.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/AlbertoBarrago/agepq/internal/scan"
)

// Exit codes. Findings win over incompleteness: both make CI fail, and the
// output always says when the scan was incomplete.
const (
	ExitClean      = 0
	ExitFindings   = 1
	ExitIncomplete = 2
)

// Summary aggregates a scan.
type Summary struct {
	Counts map[scan.Status]int
	// Findings counts Legacy and Mixed files.
	Findings int
	// Incomplete counts Indeterminate, Unassessed and Skipped files.
	Incomplete int
	Total      int
}

// Summarize counts results by status.
func Summarize(results []scan.FileResult) Summary {
	s := Summary{Counts: map[scan.Status]int{}, Total: len(results)}
	for _, r := range results {
		s.Counts[r.Status]++
		switch r.Status {
		case scan.Legacy, scan.Mixed:
			s.Findings++
		case scan.Indeterminate, scan.Unassessed, scan.Skipped:
			s.Incomplete++
		}
	}
	return s
}

// ExitCode maps a summary to the process exit code. walkErr is set when the
// walk itself stopped early.
func (s Summary) ExitCode(walkErr error) int {
	switch {
	case s.Findings > 0:
		return ExitFindings
	case s.Incomplete > 0 || walkErr != nil:
		return ExitIncomplete
	default:
		return ExitClean
	}
}

// Options controls what is rendered.
type Options struct {
	// CountsOnly omits per-file lines. File paths reveal where secrets live,
	// so CI logs default to counts only.
	CountsOnly bool
}

// WriteText renders a human-readable report.
func WriteText(w io.Writer, results []scan.FileResult, walkErr error, opts Options) error {
	s := Summarize(results)
	if !opts.CountsOnly && len(results) > 0 {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, r := range results {
			detail := strings.Join(escapeAll(r.StanzaTypes), ", ")
			if r.Reason != "" {
				if detail != "" {
					detail += "; "
				}
				detail += escape(r.Reason)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\n", r.Status, escape(r.Path), detail)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		fmt.Fprintln(w)
	}

	if s.Total == 0 {
		fmt.Fprintln(w, "No age or sops YAML files found.")
	} else {
		var parts []string
		for _, st := range scan.Statuses {
			if n := s.Counts[st]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, st))
			}
		}
		fmt.Fprintf(w, "%d %s: %s.\n", s.Total, plural(s.Total, "file", "files"), strings.Join(parts, ", "))
	}
	if walkErr != nil {
		fmt.Fprintf(w, "Scan stopped early: %s\n", escape(walkErr.Error()))
	}
	if s.Incomplete > 0 {
		fmt.Fprintf(w, "Scan incomplete: %d %s could not be assessed.\n", s.Incomplete, plural(s.Incomplete, "file", "files"))
	}
	if s.Findings > 0 {
		fmt.Fprintln(w, "Legacy and mixed files can be decrypted with a pre-quantum key. Exposure is unknown:")
		fmt.Fprintln(w, "if a copy was ever public or left your control, re-encrypting is not enough and the")
		fmt.Fprintln(w, "secrets it holds must be rotated.")
	}
	return nil
}

// jsonReport is the --json document. Version is bumped on breaking changes.
type jsonReport struct {
	Version  int               `json:"version"`
	Complete bool              `json:"complete"`
	Error    string            `json:"error,omitempty"`
	Counts   map[string]int    `json:"counts"`
	Files    []scan.FileResult `json:"files,omitempty"`
}

// WriteJSON renders the machine-readable report.
func WriteJSON(w io.Writer, results []scan.FileResult, walkErr error, opts Options) error {
	s := Summarize(results)
	doc := jsonReport{
		Version:  1,
		Complete: s.Incomplete == 0 && walkErr == nil,
		Counts:   map[string]int{},
	}
	for _, st := range scan.Statuses {
		doc.Counts[string(st)] = s.Counts[st]
	}
	if walkErr != nil {
		doc.Error = walkErr.Error()
	}
	if !opts.CountsOnly {
		doc.Files = results
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	_, err := w.Write(escapeInvisible(buf.Bytes()))
	return err
}

// escapeInvisible rewrites non-printable non-ASCII characters (bidi
// overrides such as U+202E, zero-width characters) as \uXXXX escapes, so a
// JSON report shown in a terminal cannot be visually reordered. They can only
// occur inside JSON strings, where the escape decodes to the same value;
// encoding/json already escapes ASCII control characters.
func escapeInvisible(b []byte) []byte {
	var out bytes.Buffer
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r >= utf8.RuneSelf && !unicode.IsPrint(r) {
			if r > 0xFFFF {
				hi, lo := utf16.EncodeRune(r)
				fmt.Fprintf(&out, "\\u%04x\\u%04x", hi, lo)
			} else {
				fmt.Fprintf(&out, "\\u%04x", r)
			}
		} else {
			out.Write(b[:size])
		}
		b = b[size:]
	}
	return out.Bytes()
}

// Escape quotes s when it holds anything that is not a printable character.
// Use it for any untrusted text bound for a terminal.
func Escape(s string) string { return escape(s) }

func escape(s string) string {
	if !utf8.ValidString(s) {
		return strconv.Quote(s)
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return strconv.Quote(s)
		}
	}
	return s
}

func escapeAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = escape(s)
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
