// Package scan walks a working tree, finds age and sops YAML files and
// assesses their envelopes. It never decrypts anything.
//
// Every candidate file ends up in the result, including the ones that could
// not be assessed: a scan that silently drops files would give false
// confidence.
package scan

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/AlbertoBarrago/agepq/internal/envelope"
	"github.com/AlbertoBarrago/agepq/internal/sopsyaml"
)

// Status is the outcome for one file: one of the envelope statuses, or
// Unassessed / Skipped when no envelope status could be given.
type Status string

const (
	PostQuantum   = Status(envelope.PostQuantum)
	Legacy        = Status(envelope.Legacy)
	Mixed         = Status(envelope.Mixed)
	Indeterminate = Status(envelope.Indeterminate)
	// Unassessed: the file is in a format or layout outside the current scope.
	Unassessed Status = "unassessed"
	// Skipped: the file was not read (too large, symlink, unreadable).
	Skipped Status = "skipped"
)

// Statuses lists every Status in report order.
var Statuses = []Status{Legacy, Mixed, Indeterminate, Unassessed, Skipped, PostQuantum}

// Kind is the file format a candidate was recognized as.
type Kind string

const (
	KindAge      Kind = "age"
	KindSopsYAML Kind = "sops-yaml"
)

// ExposureUnknown is the only exposure value the scan can give: one copy of a
// ciphertext says nothing about where else it went (public history, forks,
// mirrors, CI caches, backups).
const ExposureUnknown = "unknown"

// FileResult is the outcome for one file.
type FileResult struct {
	// Path is relative to the scan root, with forward slashes.
	Path   string `json:"path"`
	Kind   Kind   `json:"kind"`
	Status Status `json:"status"`
	// Exposure is set on every file given an envelope status (Indeterminate
	// included), and left empty for Unassessed and Skipped.
	Exposure    string   `json:"exposure,omitempty"`
	StanzaTypes []string `json:"stanza_types,omitempty"`
	// Reason explains Indeterminate, Unassessed and Skipped results.
	Reason string `json:"reason,omitempty"`
}

// Options tunes a scan.
type Options struct {
	// MaxSize is the largest file, in bytes, that is read.
	MaxSize int64
}

// Run scans root, a directory or a single file. The returned error is set
// only when root itself cannot be scanned; problems with single files are
// reported as results.
func Run(ctx context.Context, root string, insp envelope.Inspector, opts Options) ([]FileResult, error) {
	// The root the user names is followed when it is a symlink (like find -H):
	// WalkDir would otherwise visit only the link itself and find nothing.
	// Symlinks below the root are never followed.
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	s := &scanner{root: root, single: !info.IsDir(), insp: insp, opts: opts}
	var results []FileResult
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		rel := s.rel(path)
		if walkErr != nil {
			if path == root {
				return walkErr
			}
			// Unreadable directory or entry: whatever it holds is unknown.
			results = append(results, FileResult{Path: rel, Status: Skipped, Reason: "cannot read: " + walkErr.Error()})
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" && path != root {
				return fs.SkipDir
			}
			return nil
		}
		kind, ok := candidateKind(d.Name())
		if !ok {
			return nil
		}
		if r, keep := s.file(ctx, path, rel, kind, d); keep {
			results = append(results, r)
		}
		return nil
	})
	return results, err
}

type scanner struct {
	root   string
	single bool
	insp   envelope.Inspector
	opts   Options
}

func (s *scanner) rel(path string) string {
	if s.single {
		return filepath.Base(path)
	}
	rel, err := filepath.Rel(s.root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(rel)
}

// candidateKind recognizes candidates by extension. YAML files are only
// candidates: most of them are not sops files and are dropped after parsing.
func candidateKind(name string) (Kind, bool) {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".age":
		return KindAge, true
	case ".yaml", ".yml":
		return KindSopsYAML, true
	}
	return "", false
}

// file assesses one candidate. keep is false for YAML files that turn out not
// to be sops files.
func (s *scanner) file(ctx context.Context, path, rel string, kind Kind, d fs.DirEntry) (r FileResult, keep bool) {
	r = FileResult{Path: rel, Kind: kind}
	skip := func(reason string) (FileResult, bool) {
		r.Status, r.Reason = Skipped, reason
		return r, true
	}

	if d.Type()&fs.ModeSymlink != 0 {
		return skip("symlink not followed")
	}
	if !d.Type().IsRegular() {
		return skip("not a regular file")
	}
	// The entry may have been swapped for a symlink or a FIFO since the walk
	// listed it: openNoFollow refuses symlinks and does not block on FIFOs,
	// and the opened descriptor is checked again.
	f, err := openNoFollow(path)
	if err != nil {
		return skip("cannot open: " + err.Error())
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return skip("cannot stat: " + err.Error())
	}
	if !info.Mode().IsRegular() {
		return skip("not a regular file")
	}
	if info.Size() > s.opts.MaxSize {
		return skip(fmt.Sprintf("larger than %d bytes", s.opts.MaxSize))
	}
	// The file may grow after Stat: never read past the limit.
	limited := io.LimitReader(f, s.opts.MaxSize)

	var (
		headers  []envelope.Header
		failures []string
	)
	switch kind {
	case KindAge:
		h, err := s.insp.Inspect(ctx, limited)
		if err != nil {
			r.Status, r.Exposure, r.Reason = Indeterminate, ExposureUnknown, err.Error()
			return r, true
		}
		headers = []envelope.Header{h}
	case KindSopsYAML:
		data, err := io.ReadAll(limited)
		if err != nil {
			return skip("cannot read: " + err.Error())
		}
		a, err := sopsyaml.Analyze(ctx, data, s.insp)
		if !a.IsSops {
			return r, false
		}
		if err != nil {
			r.Status, r.Exposure, r.Reason = Indeterminate, ExposureUnknown, err.Error()
			return r, true
		}
		if a.Unassessed != "" {
			r.Status, r.Reason = Unassessed, a.Unassessed
			return r, true
		}
		headers, failures = a.Headers, a.Failures
	}

	r.Status = Status(envelope.Assess(headers))
	r.Exposure = ExposureUnknown
	r.StanzaTypes = stanzaTypes(headers)
	switch {
	case len(failures) > 0:
		// A confirmed legacy wrapper stays a finding even when other
		// wrappers could not be read; anything less becomes indeterminate.
		if r.Status == PostQuantum {
			r.Status = Indeterminate
		}
		r.Reason = strings.Join(failures, "; ")
	case r.Status == Indeterminate:
		r.Reason = "age-inspect cannot tell whether every recipient type is post-quantum"
	}
	return r, true
}

// stanzaTypes lists the distinct stanza types across headers, in first-seen
// order.
func stanzaTypes(headers []envelope.Header) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range headers {
		for _, t := range h.StanzaTypes {
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}
