// Package ageinspect runs a trusted age-inspect binary (age >= 1.4) to read
// age headers without decrypting anything.
//
// The binary is resolved once, before any scan, from an explicit path or from
// PATH. exec.LookPath refuses results relative to the current directory, so a
// scanned repository cannot plant its own age-inspect. Each run gets bounded
// input, bounded output and a timeout, because the files it reads are
// untrusted.
package ageinspect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AlbertoBarrago/agepq/internal/envelope"
)

// Minimum age-inspect version: age-inspect first shipped in age v1.4.0.
const (
	minMajor = 1
	minMinor = 4
)

const (
	// maxStdout bounds the JSON read back from age-inspect. A real report is
	// a few hundred bytes; the cap only stops a runaway process.
	maxStdout = 1 << 20
	// maxStderr bounds the diagnostic text kept from a failed run.
	maxStderr = 512
	// waitDelay is how long to wait for pipes to close after a kill.
	waitDelay = 2 * time.Second
)

// Tool is a verified age-inspect binary.
type Tool struct {
	argv    []string
	timeout time.Duration
	version string
}

// Locate resolves age-inspect (path, or PATH when path is empty) to an
// absolute path with symlinks evaluated, without running it. Callers decide
// whether the result is trustworthy before passing it to New.
func Locate(path string) (string, error) {
	if path == "" {
		path = "age-inspect"
	}
	found, err := exec.LookPath(path)
	if err != nil {
		return "", fmt.Errorf("age-inspect not found (install age >= 1.4 or pass --age-inspect): %w", err)
	}
	abs, err := filepath.Abs(found)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// New checks that the age-inspect at path, as returned by Locate, is at least
// v1.4, and returns a Tool that runs each inspection under timeout.
func New(ctx context.Context, path string, timeout time.Duration) (*Tool, error) {
	return newTool(ctx, []string{path}, timeout)
}

// newTool builds a Tool from an argv prefix. Tests use it to point at a fake.
func newTool(ctx context.Context, argv []string, timeout time.Duration) (*Tool, error) {
	t := &Tool{argv: argv, timeout: timeout}
	out, err := t.run(ctx, nil, "--version")
	if err != nil {
		return nil, fmt.Errorf("cannot read age-inspect version: %w", err)
	}
	version := strings.TrimSpace(string(out))
	if err := checkVersion(version); err != nil {
		return nil, err
	}
	t.version = version
	return t, nil
}

// Version returns the version string reported by the binary.
func (t *Tool) Version() string { return t.version }

// Inspect implements envelope.Inspector.
func (t *Tool) Inspect(ctx context.Context, r io.Reader) (envelope.Header, error) {
	out, err := t.run(ctx, r, "--json")
	if err != nil {
		return envelope.Header{}, err
	}
	var report struct {
		Postquantum string   `json:"postquantum"`
		StanzaTypes []string `json:"stanza_types"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		return envelope.Header{}, fmt.Errorf("unexpected age-inspect output: %w", err)
	}
	switch report.Postquantum {
	case envelope.VerdictYes, envelope.VerdictNo, envelope.VerdictUnknown:
	default:
		return envelope.Header{}, fmt.Errorf("unexpected age-inspect postquantum value %q", report.Postquantum)
	}
	return envelope.Header{Postquantum: report.Postquantum, StanzaTypes: report.StanzaTypes}, nil
}

// run executes age-inspect with args, feeding stdin, and returns stdout.
func (t *Tool) run(ctx context.Context, stdin io.Reader, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, t.timeout)
	defer cancel()

	argv := append(append([]string{}, t.argv...), args...)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin = stdin
	stdout := &capWriter{limit: maxStdout}
	stderr := &capWriter{limit: maxStderr, truncate: true}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = waitDelay

	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("age-inspect timed out after %s", t.timeout)
	}
	if stdout.overflow {
		return nil, errors.New("age-inspect output exceeds the size limit")
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.buf.String())
		// age-inspect prints a second line pointing at its bug tracker: keep
		// only the first one, the actual error.
		msg, _, _ = strings.Cut(msg, "\n")
		if msg == "" {
			return nil, fmt.Errorf("age-inspect failed: %w", err)
		}
		return nil, fmt.Errorf("age-inspect failed: %s", msg)
	}
	return stdout.buf.Bytes(), nil
}

// checkVersion accepts "v1.4.0", "1.4.0", "v1.5.0-rc.1" and the like, as long
// as major.minor is at least minMajor.minMinor. A development build reports
// "(devel)" and is refused: its age-inspect cannot be dated.
func checkVersion(v string) error {
	s := strings.TrimPrefix(v, "v")
	majorStr, rest, ok := strings.Cut(s, ".")
	minorStr, _, _ := strings.Cut(rest, ".")
	minorStr = leadingDigits(minorStr)
	major, errMajor := strconv.Atoi(majorStr)
	minor, errMinor := strconv.Atoi(minorStr)
	if !ok || errMajor != nil || errMinor != nil {
		return fmt.Errorf("cannot parse age-inspect version %q: need a release build of age >= %d.%d", v, minMajor, minMinor)
	}
	if major < minMajor || (major == minMajor && minor < minMinor) {
		return fmt.Errorf("age-inspect %s is too old: need age >= %d.%d", v, minMajor, minMinor)
	}
	return nil
}

func leadingDigits(s string) string {
	for i, r := range s {
		if r < '0' || r > '9' {
			return s[:i]
		}
	}
	return s
}

// capWriter keeps at most limit bytes. Past the limit it either fails the
// write (stdout: a truncated JSON document must not be parsed) or silently
// drops the rest (stderr: a truncated diagnostic is still useful).
type capWriter struct {
	buf      bytes.Buffer
	limit    int
	truncate bool
	overflow bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	room := w.limit - w.buf.Len()
	if len(p) <= room {
		return w.buf.Write(p)
	}
	w.overflow = true
	if room > 0 {
		w.buf.Write(p[:room])
	}
	if w.truncate {
		return len(p), nil
	}
	return room, errors.New("output limit exceeded")
}
