package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"OEPSS helps you decide which vulnerabilities to fix first. For every CVE it shows the EPSS score (FIRST.org's probability that the CVE will be exploited in the next 30 days) and its percentile. It also checks whether the CVE is in CISA's KEV list (known to be exploited right now, including ransomware use) and puts each CVE into a priority bucket: act-now / urgent / scheduled / deferred.",
	"It reads plain CVE lists, CSV files, scanner output (Trivy, Grype, Nessus-style JSON ...), SBOM / VEX documents and its own reports. A data snapshot is built in, so it works offline. Use [8] Update datasets to download today's EPSS and KEV data.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. To rank a scan, use [2] (a file) or [3] (pasted CVE ids). You are then asked how to sort. The menu header shows which EPSS date and KEV version are loaded. [H] opens this help, [0] or a blank line quits.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Look up a CVE: enter an id such as CVE-2021-44228. Shows EPSS, percentile, KEV status and bucket. If the CVE is not in the offline data you can fetch it live (y)."},
	{"2", "Prioritise a file: enter a CVE list, CSV, scanner JSON, SBOM/VEX or report path, then a sort order (priority, epss, percentile, risk, cvss, cve; blank = priority)."},
	{"3", "Prioritise inline CVEs: paste CVE ids separated by spaces or commas."},
	{"4", "Compare two scans: enter an old and a new scan or report. Shows new, fixed and escalated CVEs, and CVEs newly added to KEV."},
	{"5", "Asset context: load a CSV of rules  pattern,criticality,exposure  (e.g. web-*,critical,internet) so CVEs on important or internet-facing assets rank higher. - clears the rules."},
	{"6", "Live fetch (FIRST API): enter CVE ids (blank = the unscored CVEs from the last result) to get their scores online."},
	{"7", "30-day EPSS history: enter a CVE id to see how its score changed over the last 30 days (needs internet)."},
	{"8", "Update datasets: downloads today's full EPSS file and the CISA KEV catalog into the local cache."},
	{"9", "Load a dataset file: use an EPSS .csv / .csv.gz / .json or a KEV .json you downloaded yourself (for offline machines)."},
	{"10", "Top CVEs in dataset: how many (blank = 25) of the highest-EPSS CVEs right now."},
	{"11", "KEV browser: search by vendor, product or CVE. Blank = the 20 most recent entries, r = only those used in ransomware."},
	{"12", "Threshold tuning: how many KEV CVEs each EPSS threshold would catch (coverage) and how much work it creates (efficiency)."},
	{"13", "Dataset statistics: distribution of the loaded EPSS scores."},
	{"14", "Trend vs snapshot: CVEs whose EPSS rose or fell the most since the built-in snapshot (load newer data first)."},
	{"15", "Policy: show or change the bucket thresholds, e.g. act=0.7,urgent=0.2,sched=0.02,kev=on (blank keeps the current policy)."},
	{"16", "Export last result: choose txt, md, json, csv, sarif or html and an output file (blank = print to screen)."},
	{"17", "Run demo: prioritises a synthetic scanner export."},
	{"18", "Self-test: the engine regression suite."},
	{"19", "Accepted CVEs: load a JSON list of CVEs you decided to live with, each with a reason and an end date. They stay listed but leave the exposure figures. - clears the list."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Anything in KEV is being exploited now. Fix it first, whatever its EPSS or CVSS score."},
	{"*", "EPSS is a probability, not a severity. Combine it with CVSS and asset context (option [5]) for the real risk."},
	{"*", "Save each week's result as json, then use [4] or --diff to see what changed."},
}

func owlHelpCLI() { usage() }
