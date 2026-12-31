package main

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"unicode/utf8"
)

// ---- OWL UI KIT (cyan "owl" house style) — stdlib only. Shared across the suite ----
// CYAN is the primary brand/frame colour; red is reserved for errors and
// CRITICAL/HIGH severities.
const (
	R   = "\033[91m"       // red     — errors / critical
	GRN = "\033[92m"       // green   — success / low
	YLW = "\033[93m"       // yellow  — prompts / warning text
	CY  = "\033[96m"       // cyan    — primary brand & frames
	W   = "\033[97m"       // white   — body text
	B   = "\033[1m"        // bold
	X   = "\033[0m"        // reset
	MG  = "\033[95m"       // magenta — suite name / accents
	DIM = "\033[2m"        // dim     — secondary text
	OR  = "\033[38;5;208m" // orange  — warning markers
)

var noColor = os.Getenv("NO_COLOR") != "" || !isatty()

// msgW receives the notices below: stdout in the menu and in screen reports,
// stderr while the command line loads data, so exports on stdout stay clean.
var msgW io.Writer = os.Stdout

func isatty() bool { fi, _ := os.Stdout.Stat(); return (fi.Mode() & os.ModeCharDevice) != 0 }

func col(s string, c ...string) string {
	if noColor {
		return s
	}
	return strings.Join(c, "") + s + X
}

func clear() { fmt.Print("\033[H\033[2J") }

func rule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func okMsg(s string) { fmt.Fprintln(msgW, "  "+col("[✔] ", GRN+B)+col(s, W)) }

func errMsg(s string) { fmt.Fprintln(msgW, "  "+col("[✘] ", R+B)+col(s, R)) }

func warnMsg(s string) { fmt.Fprintln(msgW, "  "+col("[!] ", OR+B)+col(s, YLW)) }

func info(s string) { fmt.Fprintln(msgW, "  "+col("[*] ", CY)+col(s, DIM+W)) }

func kv(k, v string) { fmt.Println("  " + col("│  ", CY) + col(pad(k+":", 20), DIM) + col(v, W)) }

const BANNER = `
 ██████╗ ███████╗██████╗ ███████╗███████╗
██╔═══██╗██╔════╝██╔══██╗██╔════╝██╔════╝
██║   ██║█████╗  ██████╔╝███████╗███████╗
██║   ██║██╔══╝  ██╔═══╝ ╚════██║╚════██║
╚██████╔╝███████╗██║     ███████║███████║
 ╚═════╝ ╚══════╝╚═╝     ╚══════╝╚══════╝
`

// banner prints the cyan ANSI-Shadow wordmark and the suite identity block.
func banner() {
	fmt.Println(col(BANNER, CY))
	fmt.Println("  " + col(SUITE+"  ", B+MG) + col("v"+VERSION, YLW))
	fmt.Println("  " + col(SUBLINE, W))
	fmt.Println()
	fmt.Println("  " + col("Developer : ", DIM) + col(AUTHOR, CY) +
		col("   |   Website : ", DIM) + col(WEBSITE, CY))
	rule()
	fmt.Println()
}

var stdin = bufio.NewReader(os.Stdin)

func prompt(label string) string {
	fmt.Print("  " + col("[»] ", YLW) + col(label+": ", W))
	s, _ := stdin.ReadString('\n')
	return strings.TrimSpace(s)
}

func pause() {
	fmt.Print(col("\n  [↩] Press Enter to continue...", YLW))
	stdin.ReadString('\n')
}

// sectionHeader prints a ⬡ heading between two cyan rules.
func sectionHeader(s string) {
	rule()
	fmt.Println("  " + col("⬡  "+s, B+CY))
	rule()
	fmt.Println()
}

func stripANSI(s string) string {
	var b strings.Builder
	esc := false
	for _, r := range s {
		if r == '\033' {
			esc = true
			continue
		}
		if esc {
			if r == 'm' {
				esc = false
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func vlen(s string) int { return utf8.RuneCountInString(stripANSI(s)) }

func pad(s string, n int) string {
	if l := vlen(s); l < n {
		return s + strings.Repeat(" ", n-l)
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n || n < 2 {
		return s
	}
	return string(r[:n-1]) + "…"
}

// table prints an aligned table; cells may already carry colour codes.
func table(headers []string, rows [][]string) {
	w := make([]int, len(headers))
	for i, h := range headers {
		w[i] = vlen(h)
	}
	for _, r := range rows {
		for i, c := range r {
			if i < len(w) && vlen(c) > w[i] {
				w[i] = vlen(c)
			}
		}
	}
	var hb strings.Builder
	for i, h := range headers {
		hb.WriteString(col(pad(h, w[i]), CY+B))
		if i < len(headers)-1 {
			hb.WriteString(col(" │ ", CY))
		}
	}
	fmt.Println("  " + hb.String())
	seg := make([]string, len(w))
	for i := range w {
		seg[i] = strings.Repeat("─", w[i])
	}
	fmt.Println("  " + col(strings.Join(seg, "─┼─"), CY))
	for _, r := range rows {
		var rb strings.Builder
		for i := range headers {
			v := ""
			if i < len(r) {
				v = r[i]
			}
			if !strings.Contains(v, "\033[") {
				v = col(v, W)
			}
			rb.WriteString(pad(v, w[i]))
			if i < len(headers)-1 {
				rb.WriteString(col(" │ ", CY))
			}
		}
		fmt.Println("  " + rb.String())
	}
}

func bar(n, max, width int, c string) string {
	if max <= 0 {
		return ""
	}
	l := n * width / max
	if n > 0 && l == 0 {
		l = 1
	}
	return col(strings.Repeat("█", l), c)
}

var sparkRunes = []rune("▁▂▃▄▅▆▇█")

func sparkline(v []float64) string {
	if len(v) == 0 {
		return ""
	}
	lo, hi := v[0], v[0]
	for _, x := range v {
		lo, hi = math.Min(lo, x), math.Max(hi, x)
	}
	var b strings.Builder
	for _, x := range v {
		i := 0
		if hi > lo {
			i = int((x - lo) / (hi - lo) * float64(len(sparkRunes)-1))
		}
		b.WriteRune(sparkRunes[i])
	}
	return b.String()
}
