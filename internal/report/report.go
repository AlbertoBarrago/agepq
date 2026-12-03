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

// ExitCode maps a summary to the process exit code. scanErr is set when the
// scan as a whole could not cover everything (the walk stopped early,
// age-inspect was unusable); it may join several errors with errors.Join.
func (s Summary) ExitCode(scanErr error) int {
	switch {
	case s.Findings > 0:
		return ExitFindings
	case s.Incomplete > 0 || scanErr != nil:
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
	// Color enables ANSI colors in text output.
	Color bool
	// Banner prints the ASCII banner, with Version, before text output.
	Banner  bool
	Version string
}

// WriteText renders the human-readable report: one tagged line per file, a
// bar per status, and a closing line with the exit code. scanErr is as in
// Summary.ExitCode; each joined error gets its own line.
func WriteText(w io.Writer, results []scan.FileResult, scanErr error, opts Options) error {
	s := Summarize(results)
	p := painter(opts.Color)
	var b strings.Builder

	if opts.Banner {
		for i, line := range banner {
			if i == len(banner)-1 {
				line += "  " + p.paint(ansiDim, "scan "+escape(opts.Version))
			}
			b.WriteString(p.paint(ansiCyan, line) + "\n")
		}
		b.WriteString("\n")
	}

	if !opts.CountsOnly && len(results) > 0 {
		paths := make([]string, len(results))
		width := 0
		for i, r := range results {
			paths[i] = escape(r.Path)
			width = max(width, utf8.RuneCountInString(paths[i]))
		}
		for i, r := range results {
			st := statusStyles[r.Status]
			detail := strings.Join(escapeAll(r.StanzaTypes), ", ")
			if r.Reason != "" {
				if detail != "" {
					detail += "; "
				}
				detail += escape(r.Reason)
			}
			pad := strings.Repeat(" ", width-utf8.RuneCountInString(paths[i]))
			fmt.Fprintf(&b, " %s %s%s  %s\n", p.paint(st.color, st.tag), paths[i], pad, p.paint(ansiDim, detail))
		}
		b.WriteString("\n")
	}

	if s.Total == 0 {
		b.WriteString(" No age or sops YAML files found.\n")
	} else {
		fmt.Fprintf(&b, " %d %s scanned\n", s.Total, plural(s.Total, "file", "files"))
		for _, st := range scan.Statuses {
			n := s.Counts[st]
			if n == 0 {
				continue
			}
			color := statusStyles[st].color
			fmt.Fprintf(&b, " %-13s %s %d\n", st, p.paint(color, bar(n, s.Total)), n)
		}
	}
	b.WriteString("\n")

	for _, e := range problems(scanErr) {
		fmt.Fprintf(&b, " >> Scan incomplete: %s\n", escape(e.Error()))
	}
	if s.Incomplete > 0 {
		fmt.Fprintf(&b, " >> Scan incomplete: %d %s could not be assessed.\n", s.Incomplete, plural(s.Incomplete, "file", "files"))
	}
	if s.Findings > 0 {
		b.WriteString(" >> Harvest now, decrypt later: legacy and mixed files open with a pre-quantum key.\n")
		b.WriteString(" >> Exposure unknown: if a copy ever left your control, re-encrypting is not enough\n")
		b.WriteString(" >> and the secrets inside must be rotated.\n")
	}
	code := s.ExitCode(scanErr)
	fmt.Fprintf(&b, " %s\n", p.paint(exitColor(code), ">> exit "+strconv.Itoa(code)+": "+exitMessage(code)))

	_, err := io.WriteString(w, b.String())
	return err
}

func exitMessage(code int) string {
	switch code {
	case ExitClean:
		return "quantum-safe, as far as this scan can see"
	case ExitFindings:
		return "pre-quantum envelopes found"
	default:
		return "scan incomplete"
	}
}

func exitColor(code int) string {
	switch code {
	case ExitClean:
		return ansiBold + ansiGreen
	case ExitFindings:
		return ansiBold + ansiRed
	default:
		return ansiBold + ansiYellow
	}
}

// jsonReport is the --json document. Version is bumped on breaking changes.
type jsonReport struct {
	Version  int               `json:"version"`
	Complete bool              `json:"complete"`
	Error    string            `json:"error,omitempty"`
	Counts   map[string]int    `json:"counts"`
	Files    []scan.FileResult `json:"files,omitempty"`
}

// WriteJSON renders the machine-readable report. scanErr is as in
// Summary.ExitCode; joined errors are listed in "error", separated by "; ".
func WriteJSON(w io.Writer, results []scan.FileResult, scanErr error, opts Options) error {
	s := Summarize(results)
	doc := jsonReport{
		Version:  1,
		Complete: s.Incomplete == 0 && scanErr == nil,
		Counts:   map[string]int{},
	}
	for _, st := range scan.Statuses {
		doc.Counts[string(st)] = s.Counts[st]
	}
	if scanErr != nil {
		msgs := make([]string, 0, 2)
		for _, e := range problems(scanErr) {
			msgs = append(msgs, e.Error())
		}
		doc.Error = strings.Join(msgs, "; ")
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

// problems splits a scan-level error into the errors it joins, so each is
// reported on its own; a plain error is returned as is.
func problems(err error) []error {
	if err == nil {
		return nil
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return joined.Unwrap()
	}
	return []error{err}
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
