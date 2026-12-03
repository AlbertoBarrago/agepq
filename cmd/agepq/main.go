// Command agepq finds files still encrypted to pre-quantum age keys.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/AlbertoBarrago/agepq/internal/ageinspect"
	"github.com/AlbertoBarrago/agepq/internal/envelope"
	"github.com/AlbertoBarrago/agepq/internal/report"
	"github.com/AlbertoBarrago/agepq/internal/scan"
)

const usage = `Usage:
    agepq scan [options] [PATH]

Reports which age files and sops YAML files under PATH (default ".") are
encrypted to post-quantum, legacy or mixed recipients. Nothing is decrypted.

Options:
    --json              Machine-readable output.
    --detail MODE       auto, counts or files. auto lists files, or only
                        counts when the CI environment variable is set.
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
	if args[0] != "scan" {
		fmt.Fprintf(stderr, "agepq: unknown command %q\n\n%s\n", args[0], usage)
		return report.ExitIncomplete
	}

	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	jsonOut := fs.Bool("json", false, "")
	detail := fs.String("detail", "auto", "")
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
	if *maxSize <= 0 || *timeout <= 0 {
		fmt.Fprintln(stderr, "agepq: --max-size and --timeout must be positive")
		return report.ExitIncomplete
	}
	root := "."
	if fs.NArg() == 1 {
		root = fs.Arg(0)
	}

	var insp envelope.Inspector
	tool, err := ageinspect.New(ctx, *inspectPath, *timeout)
	if err != nil {
		// Keep scanning: every age envelope will be reported as
		// indeterminate with this reason, and the exit code will say so.
		fmt.Fprintf(stderr, "agepq: warning: %v\n", err)
		insp = unavailable{err}
	} else {
		insp = tool
	}

	results, err := scan.Run(ctx, root, insp, scan.Options{MaxSize: *maxSize})
	if err != nil && results == nil {
		fmt.Fprintf(stderr, "agepq: %v\n", err)
		return report.ExitIncomplete
	}

	opts := report.Options{CountsOnly: countsOnly}
	write := report.WriteText
	if *jsonOut {
		write = report.WriteJSON
	}
	if werr := write(stdout, results, err, opts); werr != nil {
		fmt.Fprintf(stderr, "agepq: %v\n", werr)
		return report.ExitIncomplete
	}
	return report.Summarize(results).ExitCode(err)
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

// unavailable stands in for age-inspect when it cannot be used.
type unavailable struct{ err error }

func (u unavailable) Inspect(context.Context, io.Reader) (envelope.Header, error) {
	return envelope.Header{}, u.err
}
