package report

import (
	"strings"

	"github.com/AlbertoBarrago/agepq/internal/scan"
)

// ANSI SGR sequences. Only ever wrapped around text that is either fixed or
// already passed through escape: never around raw untrusted values.
const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiRed     = "\x1b[31m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiMagenta = "\x1b[35m"
	ansiCyan    = "\x1b[36m"
)

// banner is "agepq" in the figlet standard font.
var banner = []string{
	`   __ _  __ _  ___ _ __   __ _`,
	`  / _` + "`" + ` |/ _` + "`" + ` |/ _ \ '_ \ / _` + "`" + ` |`,
	` | (_| | (_| |  __/ |_) | (_| |`,
	`  \__,_|\__, |\___| .__/ \__, |`,
	`        |___/     |_|       |_|`,
}

// statusStyle is how one status is drawn: a fixed-width tag and its color.
type statusStyle struct {
	tag   string
	color string
}

var statusStyles = map[scan.Status]statusStyle{
	scan.PostQuantum:   {"[PQ ]", ansiGreen},
	scan.Legacy:        {"[!! ]", ansiBold + ansiRed},
	scan.Mixed:         {"[!? ]", ansiBold + ansiMagenta},
	scan.Indeterminate: {"[ ? ]", ansiYellow},
	scan.Unassessed:    {"[-- ]", ansiCyan},
	scan.Skipped:       {"[>> ]", ansiDim},
}

// barWidth is the number of cells in a summary bar.
const barWidth = 10

// painter applies colors when enabled and is a no-op otherwise.
type painter bool

func (p painter) paint(color, s string) string {
	if !p || color == "" {
		return s
	}
	return color + s + ansiReset
}

// bar draws n out of total as filled cells, rounding up so that any non-zero
// count shows at least one cell.
func bar(n, total int) string {
	filled := 0
	if total > 0 {
		filled = (n*barWidth + total - 1) / total
	}
	return strings.Repeat("#", filled) + strings.Repeat(".", barWidth-filled)
}
