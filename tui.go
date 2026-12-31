package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

type tuiAction struct {
	name, desc string
	fn         func()
}

var tuiActions []tuiAction

func init() {
	tuiActions = []tuiAction{
		{"Look up a CVE", "EPSS · percentile · KEV · bucket", uiLookup},
		{"Prioritise a file", "list · CSV · scanner JSON · SBOM/VEX", uiFile},
		{"Prioritise inline CVEs", "paste ids separated by spaces", uiInline},
		{"Compare two scans", "new · fixed · escalated · newly KEV", uiDiff},
		{"Asset context", "criticality / exposure rules", uiAssets},
		{"Live fetch (FIRST API)", "score CVEs missing offline", uiFetch},
		{"30-day EPSS history", "trend sparkline for one CVE", uiHistory},
		{"Update datasets", "daily EPSS file + CISA KEV", uiUpdate},
		{"Load a dataset file", "EPSS csv / csv.gz / json, KEV json", uiLoad},
		{"Top CVEs in dataset", "highest EPSS right now", uiTop},
		{"KEV browser", "recent · ransomware · search", uiKEV},
		{"Threshold tuning", "coverage vs efficiency (KEV)", uiTune},
		{"Dataset statistics", "distribution of loaded scores", uiStats},
		{"Trend vs snapshot", "biggest EPSS risers / fallers", uiTrend},
		{"Policy", "show / change bucket thresholds", uiPolicy},
		{"Export last result", "txt · md · json · csv · sarif · html", uiExport},
		{"Run demo", "synthetic scanner export", uiDemo},
		{"Self-test", "engine regression suite", uiSelfTest},
		{"Accepted CVEs", "known exceptions with an end date", uiAccept},
	}
}

func mainMenu() {
	for {
		clear()
		banner()
		fmt.Println("  " + col("⬡  Main Menu", B+CY) + col(fmt.Sprintf("     EPSS %s · %d CVEs · KEV %s", epssDate, len(epssDB), kevVersion), DIM))
		fmt.Println()
		for i, a := range tuiActions {
			fmt.Println("  " + col(pad(fmt.Sprintf("[%d]", i+1), 4), CY+B) + "  " +
				col(pad(a.name, 26), W) + col("─ "+a.desc, DIM))
		}
		fmt.Println()
		fmt.Println("  " + col(pad("[H]", 4), YLW+B) + "  " + col(pad("Help & Usage", 26), W) + col("─ How to use, every option, CLI flags & examples", DIM))
		fmt.Println("  " + col(pad("[0]", 4), R+B) + "  " + col(pad("Exit", 26), W) + col("─ Quit "+APPNAME, DIM))
		fmt.Println()
		rule()
		c := strings.TrimLeft(prompt("Select option"), "0")
		if c == "" {
			clear()
			okMsg("Goodbye.")
			return
		}
		if strings.EqualFold(c, "h") || strings.EqualFold(c, "help") || c == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(c)
		if err != nil || n < 1 || n > len(tuiActions) {
			errMsg("Unknown option")
			pause()
			continue
		}
		clear()
		banner()
		tuiActions[n-1].fn()
		pause()
	}
}

func uiLookup() {
	sectionHeader("Look Up a CVE")
	c := normCVE(prompt("CVE id"))
	if c == "" {
		errMsg("not a CVE id (CVE-YYYY-NNNN)")
		return
	}
	if _, ok := lookupEPSS(c); !ok && strings.HasPrefix(strings.ToLower(prompt("not in offline data — fetch live from FIRST? [y/N]")), "y") {
		if _, err := fetchEPSS([]string{c}); err != nil {
			errMsg(err.Error())
		}
	}
	fmt.Println()
	printLookup(c)
}

func runRows(target string, in []cveInput) {
	if len(in) == 0 {
		warnMsg("no CVE ids found")
		return
	}
	mode := prompt("sort [priority|epss|percentile|risk|cvss|cve] (blank = priority)")
	if !sortModes[mode] {
		mode = "priority"
	}
	lastRows, lastTarget = prioritize(in, mode), target
	fmt.Println()
	printRows(lastRows, 40)
	printExposure(lastRows)
}

func uiFile() {
	sectionHeader("Prioritise a File")
	p := prompt("path (CVE list, CSV, scanner JSON, report …)")
	if p == "" {
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		errMsg(err.Error())
		return
	}
	in := extractAny(data)
	info(fmt.Sprintf("found %d unique CVE ids", len(in)))
	runRows(p, in)
}

func uiInline() {
	sectionHeader("Prioritise Inline CVEs")
	runRows("inline", extractCVEs(strings.ReplaceAll(prompt("CVE ids"), ",", " ")))
}

func uiFetch() {
	sectionHeader("Live Fetch — FIRST EPSS API")
	in := extractCVEs(prompt("CVE ids (blank = unscored CVEs from the last result)"))
	if len(in) == 0 {
		for _, r := range lastRows {
			if !r.Known {
				in = append(in, cveInput{CVE: r.CVE, CVSS: r.CVSS})
			}
		}
	}
	if len(in) == 0 {
		warnMsg("nothing to fetch")
		return
	}
	n, err := fetchEPSS(cveIDs(in))
	if err != nil {
		errMsg(err.Error())
	}
	okMsg(fmt.Sprintf("FIRST returned scores for %d of %d CVEs (scores dated %s)", n, len(in), epssDate))
	if len(lastRows) > 0 {
		lastRows = prioritize(rowInputs(lastRows), "priority")
		info("last result re-ranked with the new scores")
	}
}

func uiHistory() {
	sectionHeader("30-Day EPSS History")
	c := normCVE(prompt("CVE id"))
	if c == "" {
		errMsg("not a CVE id")
		return
	}
	pts, err := fetchHistory(c)
	if err != nil {
		errMsg(err.Error())
		return
	}
	printHistory(c, pts)
}

func uiUpdate() {
	sectionHeader("Update Datasets")
	info("cache: " + cacheDir())
	if err := updateCache(); err != nil {
		errMsg(err.Error())
		return
	}
	printDataSources()
}

func uiLoad() {
	sectionHeader("Load a Dataset File")
	p := prompt("path (EPSS .csv/.csv.gz/.json or KEV .json)")
	if p == "" {
		return
	}
	if n, err := loadKEVFile(p); err == nil {
		okMsg(fmt.Sprintf("loaded %d KEV entries (catalog %s)", n, kevVersion))
		return
	}
	n, err := loadEPSSFile(p)
	if err != nil {
		errMsg(err.Error())
		return
	}
	okMsg(fmt.Sprintf("loaded %d EPSS records (now %d CVEs, scores %s)", n, len(epssDB), epssDate))
}

func topCVEs(n int) []epssEntry {
	all := make([]epssEntry, 0, len(epssDB))
	for _, e := range epssDB {
		all = append(all, e)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].EPSS != all[j].EPSS {
			return all[i].EPSS > all[j].EPSS
		}
		return all[i].CVE < all[j].CVE
	})
	if n > 0 && len(all) > n {
		all = all[:n]
	}
	return all
}

func uiTop() {
	sectionHeader("Top CVEs in Dataset")
	n, err := strconv.Atoi(prompt("how many (blank = 25)"))
	if err != nil || n <= 0 {
		n = 25
	}
	var rows [][]string
	for _, e := range topCVEs(n) {
		k := ""
		if _, ok := kevDB[e.CVE]; ok {
			k = col("KEV", R)
		}
		rows = append(rows, []string{e.CVE, fmt.Sprintf("%.5f", e.EPSS), fmt.Sprintf("%.3f", e.Percentile*100), k})
	}
	table([]string{"CVE", "EPSS", "PCTL", "KEV"}, rows)
}

func kevSorted() []kevEntry {
	all := make([]kevEntry, 0, len(kevDB))
	for _, k := range kevDB {
		all = append(all, k)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Added != all[j].Added {
			return all[i].Added > all[j].Added
		}
		return all[i].CVE > all[j].CVE
	})
	return all
}

func printKEV(list []kevEntry, limit int) {
	var rows [][]string
	for i, k := range list {
		if i >= limit {
			break
		}
		ep := "-"
		if e, ok := epssDB[k.CVE]; ok {
			ep = fmt.Sprintf("%.4f", e.EPSS)
		}
		rw := ""
		if k.Ransomware {
			rw = col("yes", R+B)
		}
		rows = append(rows, []string{k.CVE, k.Added, k.Due, trunc(k.Vendor+" "+k.Product, 34), ep, rw})
	}
	table([]string{"CVE", "ADDED", "DUE", "PRODUCT", "EPSS", "RANSOM"}, rows)
	if len(list) > limit {
		info(fmt.Sprintf("… %d more", len(list)-limit))
	}
}

func uiKEV() {
	sectionHeader("KEV Browser")
	kv("Catalog", fmt.Sprintf("%s — %d CVEs (%s)", kevVersion, len(kevDB), kevSource))
	q := prompt("search vendor/product/CVE (blank = 20 most recent, 'r' = ransomware)")
	var list []kevEntry
	for _, k := range kevSorted() {
		switch {
		case q == "":
			list = append(list, k)
		case q == "r":
			if k.Ransomware {
				list = append(list, k)
			}
		default:
			h := strings.ToLower(k.CVE + " " + k.Vendor + " " + k.Product + " " + k.Name)
			if strings.Contains(h, strings.ToLower(q)) {
				list = append(list, k)
			}
		}
	}
	fmt.Println()
	printKEV(list, 20)
}

func uiTune() {
	sectionHeader("Threshold Tuning vs KEV")
	printTune()
}

func uiStats() {
	sectionHeader("Dataset Statistics")
	printDataSources()
	var vals []float64
	var sum float64
	for _, e := range epssDB {
		vals = append(vals, e.EPSS)
		sum += e.EPSS
	}
	if len(vals) == 0 {
		warnMsg("dataset is empty")
		return
	}
	sort.Float64s(vals)
	kv("Mean EPSS", fmt.Sprintf("%.5f", sum/float64(len(vals))))
	kv("Median EPSS", fmt.Sprintf("%.5f", vals[len(vals)/2]))
	kv("Max EPSS", fmt.Sprintf("%.5f", vals[len(vals)-1]))
	fmt.Println()
	printDistribution(vals)
}

func uiTrend() {
	sectionHeader("Trend vs Embedded Snapshot (" + snapshotDate + ")")
	risers, fallers := trendDiff(15)
	if len(risers)+len(fallers) == 0 {
		warnMsg("no differences — load newer data first (Update datasets / --update)")
		return
	}
	mk := func(ts []trendRow) [][]string {
		var rows [][]string
		for _, t := range ts {
			rows = append(rows, []string{t.CVE, fmt.Sprintf("%.4f", t.Old), fmt.Sprintf("%.4f", t.New), fmt.Sprintf("%+.4f", t.Del)})
		}
		return rows
	}
	fmt.Println("  " + col("Biggest risers", R+B))
	table([]string{"CVE", "OLD", "NEW", "Δ"}, mk(risers))
	fmt.Println()
	fmt.Println("  " + col("Biggest fallers", GRN+B))
	table([]string{"CVE", "OLD", "NEW", "Δ"}, mk(fallers))
}

func uiPolicy() {
	sectionHeader("Remediation Policy")
	table([]string{"BUCKET", "TRIGGER", "SLA"}, [][]string{
		{bucketColor(BucketActNow), fmt.Sprintf("KEV=%v · EPSS ≥ %.3g · pct ≥ %s", pol.KEVActNow, pol.ActEPSS, pctNum(pol.ActPct)), "24-48 hours"},
		{bucketColor(BucketUrgent), fmt.Sprintf("EPSS ≥ %.3g · pct ≥ %s", pol.UrgEPSS, pctNum(pol.UrgPct)), "7 days"},
		{bucketColor(BucketScheduled), fmt.Sprintf("EPSS ≥ %.3g · pct ≥ %s", pol.SchEPSS, pctNum(pol.SchPct)), "30 days"},
		{bucketColor(BucketDeferred), "below all thresholds", "opportunistic"},
		{bucketColor(BucketUnknown), "no EPSS score", "fetch / update"},
	})
	fmt.Println()
	info("EPSS = probability of exploitation activity in the next 30 days; percentile ranks it against all CVEs.")
	s := prompt("new policy (e.g. act=0.7,urgent=0.2,sched=0.02,kev=on — blank keeps)")
	if s == "" {
		return
	}
	p, err := parsePolicy(s)
	if err != nil {
		errMsg(err.Error())
		return
	}
	pol = p
	okMsg("policy set: " + policyString(pol))
	if len(lastRows) > 0 {
		lastRows = prioritize(rowInputs(lastRows), "priority")
		info("last result re-bucketed")
	}
}

func uiExport() {
	sectionHeader("Export Last Result")
	if len(lastRows) == 0 {
		warnMsg("prioritise something first")
		return
	}
	f := prompt("format [txt|md|json|csv|sarif|html]")
	out := prompt("output file (blank = stdout)")
	if out == "" && strings.EqualFold(f, "html") {
		out = "oepss-report.html"
	}
	s, err := render(buildReport(lastTarget, lastRows), f)
	if err != nil {
		errMsg(err.Error())
		return
	}
	if err := writeOut(s, out); err != nil {
		errMsg(err.Error())
	} else if out != "" {
		okMsg("wrote " + out)
	}
}

func uiDiff() {
	sectionHeader("Compare Two Scans")
	info("a saved JSON report (--format json) keeps the scores it had; other inputs are scored now")
	o := prompt("old scan / report")
	n := prompt("new scan / report")
	if o == "" || n == "" {
		return
	}
	oldRows, ol, err := loadSide([]string{o}, "", false)
	if err != nil {
		errMsg(err.Error())
		return
	}
	newRows, nl, err := loadSide([]string{n}, "", false)
	if err != nil {
		errMsg(err.Error())
		return
	}
	fmt.Println()
	printDiff(diffScans(oldRows, newRows, ol, nl), 40)
}

func uiAssets() {
	sectionHeader("Asset Context")
	if len(assetRules) > 0 {
		var tr [][]string
		for _, r := range assetRules {
			tr = append(tr, []string{r.pattern, r.crit, r.expo, fmt.Sprintf("%+d", r.adj), fmt.Sprintf("×%.2f", r.weight)})
		}
		table([]string{"PATTERN", "CRITICALITY", "EXPOSURE", "BUCKET", "RISK"}, tr)
		fmt.Println()
	}
	info("file format: pattern,criticality,exposure   e.g.  web-*,critical,internet")
	p := prompt("assets file (blank = keep, - = clear)")
	switch p {
	case "":
		return
	case "-":
		assetRules = nil
		okMsg("asset rules cleared")
	default:
		n, err := loadAssets(p)
		if err != nil {
			errMsg(err.Error())
			return
		}
		okMsg(fmt.Sprintf("%d asset rule(s) loaded — applied to the next prioritisation", n))
	}
}

func uiAccept() {
	sectionHeader("Accepted CVEs")
	if len(acceptedCVEs) > 0 {
		var ids []string
		for id := range acceptedCVEs {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		var tr [][]string
		for _, id := range ids {
			a := acceptedCVEs[id]
			tr = append(tr, []string{id, map[bool]string{true: "no end date", false: a.Expires}[a.Expires == ""], a.Reason})
		}
		table([]string{"CVE", "UNTIL", "REASON"}, tr)
		fmt.Println()
	}
	info(`file format: [{"cve": "CVE-2024-1234", "reason": "...", "expires": "2027-03-31"}]`)
	p := prompt("accept file (blank = keep, - = clear)")
	switch p {
	case "":
		return
	case "-":
		acceptedCVEs = map[string]acceptEntry{}
		okMsg("accepted CVEs cleared")
	default:
		n, expired, err := loadAccepted(p)
		if err != nil {
			errMsg(err.Error())
			return
		}
		okMsg(fmt.Sprintf("%d accepted CVE(s) loaded", n))
		if len(expired) > 0 {
			warnMsg("acceptance has run out, counted again: " + strings.Join(expired, ", "))
		}
	}
	if len(lastRows) > 0 {
		lastRows = prioritize(rowInputs(lastRows), "priority")
		info("last result ranked again")
	}
}

func uiDemo() {
	sectionHeader("Demo — synthetic scanner export")
	rep := runDemo()
	lastRows, lastTarget = rep.Rows, rep.Target
	printDataSources()
	fmt.Println()
	printRows(rep.Rows, 0)
	printExposure(rep.Rows)
}

func uiSelfTest() {
	sectionHeader("Self-Test")
	runSelfTest()
}
