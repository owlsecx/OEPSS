// ============================================================
//
//	OEPSS — EPSS Exploit Prioritizer
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Language: Go (stdlib only) — OWL suite
//
//	Ranks a CVE backlog by real-world exploitation likelihood: FIRST EPSS
//	probability + percentile, CISA KEV (known exploited) overrides, CVSS
//	impact, policy buckets with SLAs, backlog exposure (expected number of
//	exploited CVEs, P(any)), 30-day EPSS history and threshold tuning
//	(coverage / efficiency against KEV). Also: CycloneDX / SPDX SBOM input
//	with VEX, asset context (--assets), scan diffs (--diff) and a
//	self-contained HTML report. Works offline from embedded
//	snapshots; --update / --fetch pull live data from FIRST and CISA.
//
// ============================================================
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

const APPNAME = "OEPSS"

const SUITE = "Owl Vuln Intel Suite"

const TAGLINE = "EPSS Exploit Prioritizer"

const SUBLINE = "EPSS · KEV · SBOM/VEX · Asset Context · Diff · Exposure · HTML"

const VERSION = "1.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

// ====================================================================
//  INTERACTIVE TUI
// ====================================================================

var lastRows []priorityRow

var lastTarget string

// ====================================================================
//  CLI
// ====================================================================

func usage() {
	banner()
	fmt.Print(`USAGE:
  OEPSS [flags] [FILE ...]

  FILE may be anything that mentions CVE ids: plain lists, "CVE,cvss" CSV,
  Trivy / Grype / Nessus exports, CycloneDX / SPDX SBOMs (with VEX),
  advisories. "-" reads stdin. CVSS scores on the same line are picked up.
  With no input the interactive TUI starts.

INPUT & DATA:
  --cve LIST         CVE ids (comma/space separated)
  --fetch            Score unknown CVEs live via the FIRST EPSS API
  --update           Download the daily EPSS file + CISA KEV into the cache
  --offline          Ignore the cache; use only embedded snapshots
  --load FILE        Load EPSS data (.csv, .csv.gz, FIRST .json)
  --kev FILE         Load a CISA KEV catalog JSON

ANALYSIS:
  --sort MODE        priority | epss | percentile | risk | cvss | cve  (default priority)
  --policy SPEC      act=0.5,urgent=0.1,sched=0.01,act-pct=0.99,urgent-pct=0.95,sched-pct=0.8,kev=on
  --limit N          Rows to print in the TUI report (default 50, 0 = all)
  --history CVE      30-day EPSS history (FIRST API)
  --top N            Highest-EPSS CVEs in the loaded data
  --kev-recent N     Most recent KEV additions
  --tune             Threshold tuning: coverage / efficiency against KEV
  --distribution     EPSS distribution of the loaded data
  --trend            Biggest movers vs the embedded snapshot

CONTEXT & COMPARISON:
  --assets FILE      Asset context: "pattern,criticality,exposure" per line
                     criticality low|medium|high|critical · exposure isolated|internal|internet
                     matched against hosts / images / packages; moves buckets ±2
  --diff OLD         Compare OLD (a saved --format json report keeps its old
                     scores, or any input) with the current input: new, fixed,
                     escalated, newly-KEV, EPSS movers

OUTPUT:
  --format FMT       txt | md | json | csv | sarif | html   (diff: txt|md|json|csv)
  --output FILE      Write the report to FILE
  --demo             Prioritise a synthetic scanner export
  --selftest         Run the engine regression suite
  --no-color         Disable colours
  --version          Print version and data dates

EXIT CODES:
  0 nothing act-now · 1 error · 3 at least one act-now CVE (KEV or above threshold)

EXAMPLES:
  OEPSS --cve CVE-2021-44228,CVE-2023-4863
  trivy image -f json app:latest | OEPSS --fetch -
  OEPSS --update && OEPSS scan.csv --sort risk --format csv --output ranked.csv
  OEPSS --history CVE-2024-3094
  OEPSS --tune
  OEPSS sbom.cdx.json --assets assets.csv --format html --output report.html
  OEPSS scan.json --format json --output week44.json
  OEPSS --diff week43.json week44.json
`)
}

// parseInterleaved lets flags appear before or after positional files.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func fatal(err error) {
	errMsg(err.Error())
	os.Exit(1)
}

func main() {
	fs := flag.NewFlagSet(APPNAME, flag.ContinueOnError)
	fs.Usage = usage
	fCVE := fs.String("cve", "", "")
	fFetch := fs.Bool("fetch", false, "")
	fUpdate := fs.Bool("update", false, "")
	fOffline := fs.Bool("offline", false, "")
	fLoad := fs.String("load", "", "")
	fKEV := fs.String("kev", "", "")
	fSort := fs.String("sort", "priority", "")
	fPolicy := fs.String("policy", "", "")
	fLimit := fs.Int("limit", 50, "")
	fHistory := fs.String("history", "", "")
	fTop := fs.Int("top", 0, "")
	fKEVRecent := fs.Int("kev-recent", 0, "")
	fTune := fs.Bool("tune", false, "")
	fDist := fs.Bool("distribution", false, "")
	fTrend := fs.Bool("trend", false, "")
	fFormat := fs.String("format", "", "")
	fOutput := fs.String("output", "", "")
	fDemo := fs.Bool("demo", false, "")
	fSelf := fs.Bool("selftest", false, "")
	fNoColor := fs.Bool("no-color", false, "")
	fVersion := fs.Bool("version", false, "")
	fAssets := fs.String("assets", "", "")
	fDiff := fs.String("diff", "", "")
	files, err := parseInterleaved(fs, os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(1)
	}
	if *fNoColor {
		noColor = true
	}
	if *fSelf {
		if runSelfTest() != 0 {
			os.Exit(1)
		}
		return
	}
	if !*fOffline && !*fUpdate {
		if err := loadCache(false); err != nil {
			warnMsg("cache: " + err.Error())
		}
	}
	if *fVersion {
		fmt.Printf("%s v%s — %s\n  EPSS: %s (%d CVEs, scores %s)\n  KEV : %s (%d CVEs, catalog %s)\n",
			APPNAME, VERSION, TAGLINE, epssSource, len(epssDB), epssDate, kevSource, len(kevDB), kevVersion)
		return
	}
	if *fPolicy != "" {
		p, err := parsePolicy(*fPolicy)
		if err != nil {
			fatal(err)
		}
		pol = p
	}
	if !sortModes[*fSort] {
		fatal(fmt.Errorf("unknown --sort %q", *fSort))
	}
	if *fUpdate {
		if err := updateCache(); err != nil {
			fatal(err)
		}
	}
	if *fLoad != "" {
		n, err := loadEPSSFile(*fLoad)
		if err != nil {
			fatal(err)
		}
		fmt.Fprintf(os.Stderr, "# loaded %d EPSS records (scores %s)\n", n, epssDate)
	}
	if *fKEV != "" {
		n, err := loadKEVFile(*fKEV)
		if err != nil {
			fatal(err)
		}
		fmt.Fprintf(os.Stderr, "# loaded %d KEV entries (catalog %s)\n", n, kevVersion)
	}
	if *fAssets != "" {
		n, err := loadAssets(*fAssets)
		if err != nil {
			fatal(err)
		}
		fmt.Fprintf(os.Stderr, "# loaded %d asset rules\n", n)
	}
	if *fDiff != "" {
		if len(files) == 0 && *fCVE == "" {
			fatal(errors.New("--diff OLD needs the new scan as FILE or --cve"))
		}
		oldRows, oldLabel, err := loadSide([]string{*fDiff}, "")
		if err != nil {
			fatal(err)
		}
		newRows, newLabel, err := loadSide(files, *fCVE)
		if err != nil {
			fatal(err)
		}
		d := diffScans(oldRows, newRows, oldLabel, newLabel)
		if *fFormat == "" && *fOutput == "" {
			banner()
			printDiff(d, *fLimit)
		} else {
			out, err := renderDiff(d, *fFormat)
			if err != nil {
				fatal(err)
			}
			if err := writeOut(out, *fOutput); err != nil {
				fatal(err)
			}
		}
		if diffAlarming(d) {
			os.Exit(3)
		}
		return
	}

	switch {
	case *fHistory != "":
		c := normCVE(*fHistory)
		if c == "" {
			fatal(fmt.Errorf("not a CVE id: %s", *fHistory))
		}
		pts, err := fetchHistory(c)
		if err != nil {
			fatal(err)
		}
		if *fFormat == "json" {
			b, _ := json.MarshalIndent(map[string]any{"cve": c, "history": pts}, "", "  ")
			writeOut(string(b)+"\n", *fOutput)
			return
		}
		printHistory(c, pts)
		return
	case *fTop > 0:
		var rows [][]string
		for _, e := range topCVEs(*fTop) {
			_, k := kevDB[e.CVE]
			rows = append(rows, []string{e.CVE, fmt.Sprintf("%.5f", e.EPSS), fmt.Sprintf("%.5f", e.Percentile), map[bool]string{true: "KEV"}[k]})
		}
		table([]string{"CVE", "EPSS", "PERCENTILE", "KEV"}, rows)
		return
	case *fKEVRecent > 0:
		printKEV(kevSorted(), *fKEVRecent)
		return
	case *fTune:
		printTune()
		return
	case *fDist:
		var vals []float64
		for _, e := range epssDB {
			vals = append(vals, e.EPSS)
		}
		printDataSources()
		printDistribution(vals)
		return
	case *fTrend:
		uiTrend()
		return
	}

	var rep Report
	if *fDemo {
		rep = runDemo()
	} else {
		sets := [][]cveInput{extractCVEs(strings.ReplaceAll(*fCVE, ",", " "))}
		for _, f := range files {
			var data []byte
			if f == "-" {
				data, err = io.ReadAll(os.Stdin)
			} else {
				data, err = os.ReadFile(f)
			}
			if err != nil {
				fatal(err)
			}
			sets = append(sets, extractAny(data))
		}
		in := mergeInputs(sets...)
		if len(in) == 0 {
			if *fCVE != "" || len(files) > 0 {
				fatal(errors.New("no CVE ids found in the input"))
			}
			if *fUpdate || *fLoad != "" || *fKEV != "" {
				printDataSources()
				return
			}
			mainMenu()
			return
		}
		if *fFetch {
			var missing []string
			for _, c := range in {
				if _, ok := lookupEPSS(c.CVE); !ok {
					missing = append(missing, c.CVE)
				}
			}
			if len(missing) > 0 {
				n, err := fetchEPSS(missing)
				if err != nil {
					warnMsg("fetch: " + err.Error())
				}
				fmt.Fprintf(os.Stderr, "# FIRST API scored %d of %d unknown CVEs\n", n, len(missing))
			}
		}
		target := strings.Join(files, ", ")
		if *fCVE != "" {
			target = strings.TrimPrefix(target+", --cve", ", ")
		}
		rep = buildReport(target, prioritize(in, *fSort))
	}
	if *fDemo && *fSort != "priority" {
		sortRows(rep.Rows, *fSort)
	}

	if *fFormat == "" && *fOutput == "" {
		banner()
		sectionHeader("Prioritised CVEs — " + rep.Target)
		printDataSources()
		fmt.Println()
		printRows(rep.Rows, *fLimit)
		printExposure(rep.Rows)
	} else {
		out, err := render(rep, *fFormat)
		if err != nil {
			fatal(err)
		}
		if err := writeOut(out, *fOutput); err != nil {
			fatal(err)
		}
	}
	if rep.Exposure.Buckets[BucketActNow] > 0 {
		os.Exit(3)
	}
}
