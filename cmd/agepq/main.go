// Command agepq finds files still encrypted to pre-quantum age keys.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"github.com/AlbertoBarrago/agepq/internal/ageinspect"
	"github.com/AlbertoBarrago/agepq/internal/envelope"
	"github.com/AlbertoBarrago/agepq/internal/report"
	"github.com/AlbertoBarrago/agepq/internal/scan"
)

const usage = `Usage:
    agepq scan [options] [PATH]
    agepq version

Reports which age files and sops YAML files under PATH (default ".") are
encrypted to post-quantum, legacy or mixed recipients. Nothing is decrypted.

Options:
    --json              Machine-readable output.
    --detail MODE       auto, counts or files. auto lists files, or only
                        counts when the CI environment variable is set.
    --color MODE        auto, always or never. auto colors a terminal
                        unless NO_COLOR or CI is set.
    --max-size BYTES    Skip files larger than this (default 33554432).
    --timeout DURATION  Time limit for each age-inspect run (default 30s).
    --age-inspect PATH  age-inspect binary to use (default: from PATH).

Exit status:
    0  every file found is post-quantum
    1  legacy or mixed files found
    2  scan incomplete (files skipped, unassessed or indeterminate), or error`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}

// run is main without process globals, so tests can drive it.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stderr, usage)
		if len(args) == 0 {
			return report.ExitIncomplete
		}
		return report.ExitClean
	}
	if args[0] == "version" || args[0] == "--version" {
		if len(args) > 1 {
			fmt.Fprintf(stderr, "agepq: version takes no arguments\n\n%s\n", usage)
			return report.ExitIncomplete
		}
		fmt.Fprintf(stdout, "agepq %s\n", version())
		return report.ExitClean
	}
	if args[0] != "scan" {
		fmt.Fprintf(stderr, "agepq: unknown command %q\n\n%s\n", args[0], usage)
		return report.ExitIncomplete
	}

	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	jsonOut := fs.Bool("json", false, "")
	detail := fs.String("detail", "auto", "")
	colorMode := fs.String("color", "auto", "")
	maxSize := fs.Int64("max-size", 32<<20, "")
	timeout := fs.Duration("timeout", 30*time.Second, "")
	inspectPath := fs.String("age-inspect", "", "")
	if err := fs.Parse(args[1:]); err != nil {
		fmt.Fprintf(stderr, "agepq: %v\n\n%s\n", err, usage)
		return report.ExitIncomplete
	}
	if fs.NArg() > 1 {
		fmt.Fprintf(stderr, "agepq: scan takes at most one PATH\n\n%s\n", usage)
		return report.ExitIncomplete
	}
	countsOnly, err := countsOnly(*detail, getenv)
	if err != nil {
		fmt.Fprintf(stderr, "agepq: %v\n", err)
		return report.ExitIncomplete
	}
	color, err := useColor(*colorMode, stdout, getenv)
	if err != nil {
		fmt.Fprintf(stderr, "agepq: %v\n", err)
		return report.ExitIncomplete
	}
	if *maxSize <= 0 || *timeout <= 0 {
		fmt.Fprintln(stderr, "agepq: --max-size and --timeout must be positive")
		return report.ExitIncomplete
	}
	root := "."
	if fs.NArg() == 1 {
		root = fs.Arg(0)
	}

	var insp envelope.Inspector
	tool, inspErr := trustedTool(ctx, *inspectPath, root, *timeout)
	if inspErr != nil {
		// Keep scanning: every age envelope will be reported as
		// indeterminate with this reason, and the exit code will say so.
		fmt.Fprintf(stderr, "agepq: warning: %s\n", report.Escape(inspErr.Error()))
		insp = unavailable{inspErr}
	} else {
		insp = tool
	}

	results, walkErr := scan.Run(ctx, root, insp, scan.Options{MaxSize: *maxSize})
	if walkErr != nil && results == nil {
		fmt.Fprintf(stderr, "agepq: %s\n", report.Escape(walkErr.Error()))
		return report.ExitIncomplete
	}
	scanErr := scanProblems(walkErr, inspErr)

	opts := report.Options{
		CountsOnly: countsOnly,
		Color:      color,
		Banner:     interactive(stdout, getenv),
		Version:    version(),
	}
	write := report.WriteText
	if *jsonOut {
		write = report.WriteJSON
	}
	if werr := write(stdout, results, scanErr, opts); werr != nil {
		fmt.Fprintf(stderr, "agepq: %s\n", report.Escape(werr.Error()))
		return report.ExitIncomplete
	}
	return report.Summarize(results).ExitCode(scanErr)
}

// scanProblems collects what kept the scan from covering everything, beyond
// the per-file statuses. An unusable age-inspect counts even when no envelope
// was found: the scan could not have checked one, so it must not report the
// tree as quantum-safe.
func scanProblems(walkErr, inspErr error) error {
	var errs []error
	if walkErr != nil {
		errs = append(errs, fmt.Errorf("stopped early: %w", walkErr))
	}
	if inspErr != nil {
		errs = append(errs, inspErr)
	}
	return errors.Join(errs...)
}

// trustedTool locates and checks age-inspect. When it comes from PATH rather
// than --age-inspect, it must not live inside the tree being scanned: a PATH
// entry such as a direnv-managed ./bin would otherwise let the scanned
// repository run its own "age-inspect". An explicit --age-inspect is trusted
// as given.
func trustedTool(ctx context.Context, explicit, root string, timeout time.Duration) (*ageinspect.Tool, error) {
	path, err := ageinspect.Locate(explicit)
	if err != nil {
		return nil, err
	}
	if explicit == "" && within(root, path) {
		return nil, fmt.Errorf("refusing the age-inspect found in PATH at %s: it is inside the scanned tree; pass a trusted --age-inspect", path)
	}
	return ageinspect.New(ctx, path, timeout)
}

// within reports whether path (already absolute, symlinks evaluated) lies
// inside root.
func within(root, path string) bool {
	abs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	rel, err := filepath.Rel(abs, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// countsOnly resolves --detail. In auto mode, CI logs get counts only: file
// paths reveal where secrets live and logs are often widely readable.
func countsOnly(detail string, getenv func(string) string) (bool, error) {
	switch detail {
	case "counts":
		return true, nil
	case "files":
		return false, nil
	case "auto":
		ci := getenv("CI")
		return ci != "" && ci != "false" && ci != "0", nil
	}
	return false, fmt.Errorf("--detail must be auto, counts or files, not %q", detail)
}

// interactive reports whether w is a terminal a person is watching: a
// character device, outside CI, with a capable TERM.
func interactive(w io.Writer, getenv func(string) string) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	ci := getenv("CI")
	return (ci == "" || ci == "false" || ci == "0") && getenv("TERM") != "dumb"
}

// useColor resolves --color. auto follows https://no-color.org: any
// non-empty NO_COLOR disables colors.
func useColor(mode string, w io.Writer, getenv func(string) string) (bool, error) {
	switch mode {
	case "always":
		return true, nil
	case "never":
		return false, nil
	case "auto":
		return interactive(w, getenv) && getenv("NO_COLOR") == "", nil
	}
	return false, fmt.Errorf("--color must be auto, always or never, not %q", mode)
}

// pseudoVersion matches the Go pseudo-versions stamped on untagged builds,
// capturing the commit hash.
var pseudoVersion = regexp.MustCompile(`^v\d+\.\d+\.\d+-(?:[0-9A-Za-z.]+\.)?\d{14}-([0-9a-f]{12})`)

// version returns the module version stamped by the Go toolchain: a tag as
// is, a pseudo-version as "dev@<short commit>" ("*" when the tree was dirty),
// anything else as "dev".
func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	return displayVersion(info.Main.Version)
}

func displayVersion(v string) string {
	base, dirty := strings.CutSuffix(v, "+dirty")
	if m := pseudoVersion.FindStringSubmatch(base); m != nil {
		short := "dev@" + m[1][:7]
		if dirty {
			short += "*"
		}
		return short
	}
	if base == "" || base == "(devel)" || dirty {
		return "dev"
	}
	return base
}

// unavailable stands in for age-inspect when it cannot be used.
type unavailable struct{ err error }

func (u unavailable) Inspect(context.Context, io.Reader) (envelope.Header, error) {
	return envelope.Header{}, u.err
}
