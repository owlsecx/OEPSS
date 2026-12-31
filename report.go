package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  REPORT + EXPORT
// ====================================================================

type Finding struct {
	ID       string  `json:"id"`
	Title    string  `json:"title"`
	Severity string  `json:"severity"`
	Bucket   string  `json:"bucket"`
	Detail   string  `json:"detail"`
	Remedy   string  `json:"remediation"`
	Score    float64 `json:"risk"`
}

type Report struct {
	Tool       string         `json:"tool"`
	Version    string         `json:"version"`
	Target     string         `json:"target"`
	Generated  string         `json:"generated"`
	EPSSSource string         `json:"epss_source"`
	EPSSDate   string         `json:"epss_date"`
	KEVSource  string         `json:"kev_source"`
	KEVVersion string         `json:"kev_version"`
	Policy     string         `json:"policy"`
	Exposure   exposure       `json:"exposure"`
	Counts     map[string]int `json:"counts"`
	Rows       []priorityRow  `json:"cves"`
	Findings   []Finding      `json:"findings"`
}

func policyString(p policy) string {
	return fmt.Sprintf("act=%.3g/pct%s urgent=%.3g/pct%s sched=%.3g/pct%s kev=%v",
		p.ActEPSS, pctNum(p.ActPct), p.UrgEPSS, pctNum(p.UrgPct), p.SchEPSS, pctNum(p.SchPct), p.KEVActNow)
}

func rowDetail(r priorityRow) string {
	var b strings.Builder
	if r.Known {
		fmt.Fprintf(&b, "EPSS %.4f (%.1f%% chance of exploitation activity in 30 days, percentile %.1f).", r.EPSS, r.EPSS*100, r.Percentile*100)
	} else {
		b.WriteString("No EPSS score in the loaded data.")
	}
	if r.CVSS >= 0 {
		fmt.Fprintf(&b, " CVSS %.1f (%s); risk %.2f/10.", r.CVSS, r.CVSSSource, r.Risk)
	}
	if r.KEV {
		fmt.Fprintf(&b, " CISA KEV since %s, federal due date %s", r.KEVAdded, r.KEVDue)
		if r.Ransomware {
			b.WriteString(", used in ransomware campaigns")
		}
		if r.Product != "" {
			b.WriteString(" — " + r.Product)
		}
		b.WriteString(".")
	}
	if len(r.Components) > 0 {
		b.WriteString(" Affects: " + strings.Join(r.Components, ", ") + ".")
	}
	fmt.Fprintf(&b, " Bucket: %s (%s).", r.Bucket, r.Reason)
	return b.String()
}

// rowSeverity / rowRemedy: a CVE closed by VEX or accepted needs no remediation.
func rowSeverity(r priorityRow) string {
	if r.closed() {
		return SevInfo
	}
	return bucketSeverity(r.Bucket)
}

func rowRemedy(r priorityRow) string {
	if vexClosed(r.VEX) {
		return "Closed by VEX (" + r.VEX + ") — no remediation needed."
	}
	if r.Accepted != "" {
		return "Accepted: " + r.Accepted + "."
	}
	return pol.SLA[r.Bucket]
}

func buildReport(target string, rows []priorityRow) Report {
	rep := Report{Tool: APPNAME, Version: VERSION, Target: target,
		Generated:  time.Now().UTC().Format(time.RFC3339),
		EPSSSource: epssSource, EPSSDate: epssDate, KEVSource: kevSource, KEVVersion: kevVersion,
		Policy: policyString(pol), Exposure: computeExposure(rows), Counts: map[string]int{},
		Rows: rows, Findings: []Finding{}}
	if rep.Rows == nil {
		rep.Rows = []priorityRow{}
	}
	for _, s := range []string{SevCritical, SevHigh, SevMedium, SevLow, SevInfo} {
		rep.Counts[s] = 0
	}
	for _, r := range rows {
		sev := rowSeverity(r)
		rep.Counts[sev]++
		title := r.CVE + " — " + r.Bucket
		if r.KEV {
			title += " (KEV)"
		}
		rep.Findings = append(rep.Findings, Finding{ID: r.CVE, Title: title, Severity: sev, Bucket: r.Bucket,
			Detail: rowDetail(r), Remedy: rowRemedy(r), Score: math.Round(r.Risk*100) / 100})
	}
	return rep
}

func exportTXT(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s v%s — %s\n", APPNAME, VERSION, TAGLINE)
	fmt.Fprintf(&b, "Target    : %s\nGenerated : %s\nEPSS      : %s (scores %s)\nKEV       : %s (catalog %s)\nPolicy    : %s\n",
		r.Target, r.Generated, r.EPSSSource, r.EPSSDate, r.KEVSource, r.KEVVersion, r.Policy)
	ex := r.Exposure
	fmt.Fprintf(&b, "Exposure  : %d CVEs, %d scored, %d KEV (%d ransomware); expected exploited (30d) %.2f; P(any) %.1f%%; grade %s\n",
		ex.Total, ex.Known, ex.KEV, ex.Ransomware, ex.Expected, ex.PAny*100, ex.Grade)
	b.WriteString(strings.Repeat("-", 66) + "\n")
	fmt.Fprintf(&b, "%-18s %-9s %-8s %-6s %-5s %-6s %-4s %s\n", "CVE", "BUCKET", "EPSS", "PCTL", "CVSS", "RISK", "KEV", "REASON")
	for _, x := range r.Rows {
		fmt.Fprintf(&b, "%-18s %-9s %-8s %-6s %-5s %-6.2f %-4s %s\n", x.CVE, x.Bucket, epssStr(x), pctStr(x), cvssStr(x.CVSS), x.Risk, kevStr(x), x.Reason)
	}
	return b.String()
}

func exportMD(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — CVE prioritisation\n\n", APPNAME)
	ex := r.Exposure
	fmt.Fprintf(&b, "- **Target:** %s\n- **Generated:** %s\n- **EPSS:** %s (scores %s)\n- **KEV:** %s (catalog %s)\n- **Policy:** `%s`\n",
		r.Target, r.Generated, r.EPSSSource, r.EPSSDate, r.KEVSource, r.KEVVersion, r.Policy)
	fmt.Fprintf(&b, "- **Exposure:** %d CVEs · %d KEV (%d ransomware) · expected exploited in 30 d **%.2f** · P(any) **%.1f%%** · grade **%s**\n\n",
		ex.Total, ex.KEV, ex.Ransomware, ex.Expected, ex.PAny*100, ex.Grade)
	b.WriteString("| CVE | Bucket | EPSS | Percentile | CVSS | Risk | KEV | Reason |\n|---|---|---|---|---|---|---|---|\n")
	for _, x := range r.Rows {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %.2f | %s | %s |\n", x.CVE, x.Bucket, epssStr(x), pctStr(x), cvssStr(x.CVSS), x.Risk, kevStr(x), strings.ReplaceAll(x.Reason, "|", "\\|"))
	}
	return b.String()
}

func exportJSON(r Report) string {
	b, _ := json.MarshalIndent(r, "", "  ")
	return string(b) + "\n"
}

func exportCSV(r Report) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write([]string{"cve", "bucket", "severity", "epss", "percentile", "cvss", "risk", "kev", "kev_added", "kev_due", "ransomware", "product", "reason", "occurrences", "sla", "components", "asset", "vex", "accepted"})
	for _, x := range r.Rows {
		cv := ""
		if x.CVSS >= 0 {
			cv = fmt.Sprintf("%.1f", x.CVSS)
		}
		ep, pc := "", ""
		if x.Known {
			ep, pc = fmt.Sprintf("%.5f", x.EPSS), fmt.Sprintf("%.5f", x.Percentile)
		}
		w.Write([]string{x.CVE, x.Bucket, rowSeverity(x), ep, pc, cv, fmt.Sprintf("%.3f", x.Risk),
			strconv.FormatBool(x.KEV), x.KEVAdded, x.KEVDue, strconv.FormatBool(x.Ransomware), x.Product, x.Reason,
			strconv.Itoa(x.Count), rowRemedy(x), strings.Join(x.Components, " "), x.Asset, x.VEX, x.Accepted})
	}
	w.Flush()
	return buf.String()
}

func exportSARIF(r Report) string {
	level := func(s string) string {
		switch s {
		case SevCritical, SevHigh:
			return "error"
		case SevMedium:
			return "warning"
		}
		return "note"
	}
	var rules, results []map[string]any
	for _, bk := range bucketOrder {
		rules = append(rules, map[string]any{"id": "EPSS-" + strings.ToUpper(bk), "name": bk,
			"shortDescription":     map[string]any{"text": "EPSS bucket " + bk},
			"help":                 map[string]any{"text": pol.SLA[bk]},
			"defaultConfiguration": map[string]any{"level": level(bucketSeverity(bk))}})
	}
	for _, f := range r.Findings {
		h := sha256.Sum256([]byte(f.ID))
		results = append(results, map[string]any{
			"ruleId": "EPSS-" + strings.ToUpper(f.Bucket), "level": level(f.Severity),
			"message":             map[string]any{"text": f.Title + ": " + f.Detail},
			"locations":           []any{map[string]any{"logicalLocations": []any{map[string]any{"name": f.ID, "kind": "vulnerability"}}}},
			"partialFingerprints": map[string]any{"cve": hex.EncodeToString(h[:8])},
			"properties":          map[string]any{"risk": f.Score},
		})
	}
	if results == nil {
		results = []map[string]any{}
	}
	doc := map[string]any{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": APPNAME, "version": VERSION, "informationUri": "https://" + WEBSITE, "rules": rules}},
			"results": results}}}
	b, _ := json.MarshalIndent(doc, "", "  ")
	return string(b) + "\n"
}

func render(r Report, format string) (string, error) {
	switch strings.ToLower(format) {
	case "", "txt", "text":
		return exportTXT(r), nil
	case "md", "markdown":
		return exportMD(r), nil
	case "json":
		return exportJSON(r), nil
	case "csv":
		return exportCSV(r), nil
	case "sarif":
		return exportSARIF(r), nil
	case "html":
		return exportHTML(r), nil
	}
	return "", fmt.Errorf("unknown format %q (txt|md|json|csv|sarif|html)", format)
}

func writeOut(content, path string) error {
	if path == "" || path == "-" {
		fmt.Print(content)
		return nil
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

// ====================================================================
//  RENDERING (TUI)
// ====================================================================

func epssStr(r priorityRow) string {
	if !r.Known {
		return "-"
	}
	return fmt.Sprintf("%.4f", r.EPSS)
}

func pctStr(r priorityRow) string {
	if !r.Known {
		return "-"
	}
	return fmt.Sprintf("%.1f", r.Percentile*100)
}

func cvssStr(v float64) string {
	if v < 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f", v)
}

func kevStr(r priorityRow) string {
	switch {
	case r.Ransomware:
		return "KEV+R"
	case r.KEV:
		return "KEV"
	}
	return ""
}

func printDataSources() {
	kv("EPSS data", fmt.Sprintf("%s — %d CVEs, scores %s", epssSource, len(epssDB), epssDate))
	kv("KEV data", fmt.Sprintf("%s — %d CVEs, catalog %s", kevSource, len(kevDB), kevVersion))
}

func printRows(rows []priorityRow, limit int) {
	var tr [][]string
	withComps := false
	for _, r := range rows {
		if len(r.Components) > 0 {
			withComps = true
			break
		}
	}
	for i, r := range rows {
		if limit > 0 && i >= limit {
			break
		}
		k := kevStr(r)
		switch k {
		case "KEV+R":
			k = col(k, R+B)
		case "KEV":
			k = col(k, R)
		}
		bk := bucketColor(r.Bucket)
		if vexClosed(r.VEX) {
			bk = col(r.Bucket+"·vex", DIM)
		} else if r.Accepted != "" {
			bk = col(r.Bucket+"·acc", DIM)
		}
		row := []string{r.CVE, bk, epssStr(r), pctStr(r), cvssStr(r.CVSS), fmt.Sprintf("%.2f", r.Risk), k}
		if withComps {
			c := ""
			if len(r.Components) > 0 {
				c = r.Components[0]
				if len(r.Components) > 1 {
					c = trunc(c, 16) + fmt.Sprintf(" +%d", len(r.Components)-1)
				}
			}
			row = append(row, trunc(c, 22))
		}
		tr = append(tr, append(row, trunc(r.Reason, 30)))
	}
	hdr := []string{"CVE", "BUCKET", "EPSS", "PCTL", "CVSS", "RISK", "KEV"}
	if withComps {
		hdr = append(hdr, "COMPONENT")
	}
	table(append(hdr, "WHY"), tr)
	if limit > 0 && len(rows) > limit {
		info(fmt.Sprintf("… %d more rows (use --limit 0 or export)", len(rows)-limit))
	}
}

func printExposure(rows []priorityRow) {
	ex := computeExposure(rows)
	fmt.Println()
	sectionHeader("Backlog Exposure")
	max := 0
	for _, b := range bucketOrder {
		if ex.Buckets[b] > max {
			max = ex.Buckets[b]
		}
	}
	for _, b := range bucketOrder {
		c := map[string]string{BucketActNow: R + B, BucketUrgent: R, BucketScheduled: OR, BucketDeferred: YLW, BucketUnknown: DIM}[b]
		fmt.Printf("  %s %5d  %s\n", pad(bucketColor(b), 10), ex.Buckets[b], bar(ex.Buckets[b], max, 36, c))
	}
	fmt.Println()
	unk := ex.Total - ex.Known - ex.VEXClosed - ex.Accepted
	kv("CVEs", fmt.Sprintf("%d total · %d scored · %d unknown", ex.Total, ex.Known, unk))
	if ex.VEXClosed > 0 {
		kv("VEX closed", fmt.Sprintf("%d not affected / resolved — excluded from exposure", ex.VEXClosed))
	}
	if ex.Accepted > 0 {
		kv("Accepted", fmt.Sprintf("%d by --accept — excluded from exposure", ex.Accepted))
	}
	kev := fmt.Sprintf("%d listed", ex.KEV)
	if ex.Ransomware > 0 {
		kev += fmt.Sprintf(" · %d used by ransomware", ex.Ransomware)
	}
	kv("CISA KEV", kev)
	kv("Expected exploited", fmt.Sprintf("%.2f CVEs in the next 30 days (Σ EPSS)", ex.Expected))
	kv("P(at least one)", fmt.Sprintf("%.1f%%", ex.PAny*100))
	kv("Exposure grade", gradeColor(ex.Grade)+col("  ("+ex.scoreStr()+")", DIM))
	if unk > 0 {
		warnMsg(fmt.Sprintf("%d CVE(s) have no score in the loaded data — try --fetch (live FIRST API) or --update.", unk))
	}
	// act-now first steps
	var top []string
	for _, r := range rows {
		if r.Bucket == BucketActNow && !r.closed() && len(top) < 5 {
			top = append(top, r.CVE)
		}
	}
	if len(top) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Patch first: ", R+B) + col(strings.Join(top, ", "), W))
	}
}

func printLookup(cve string) {
	r := prioritize([]cveInput{{CVE: cve, CVSS: -1}}, "priority")[0]
	kv("CVE", col(r.CVE, B+W))
	if r.Known {
		kv("EPSS", fmt.Sprintf("%.5f  (%.3f%% chance of exploitation activity in 30 days)", r.EPSS, r.EPSS*100))
		kv("Percentile", fmt.Sprintf("%.3f  (scores higher than %.1f%% of all CVEs)", r.Percentile, r.Percentile*100))
	} else {
		kv("EPSS", col("not in the loaded data", DIM))
	}
	if r.CVSS >= 0 {
		kv("CVSS", fmt.Sprintf("%.1f (%s)", r.CVSS, r.CVSSSource))
	}
	if k, ok := kevDB[r.CVE]; ok {
		v := fmt.Sprintf("listed %s · due %s", k.Added, k.Due)
		if k.Ransomware {
			v += " · " + col("known ransomware use", R+B)
		}
		kv("CISA KEV", col("YES", R+B)+"  "+v)
		if p := strings.TrimSpace(k.Vendor + " " + k.Product); p != "" {
			kv("Product", p)
		}
		if k.Name != "" {
			kv("Name", trunc(k.Name, 60))
		}
	} else {
		kv("CISA KEV", "no")
	}
	kv("Bucket", bucketColor(r.Bucket)+col("  ("+r.Reason+")", DIM))
	kv("SLA", pol.SLA[r.Bucket])
}

func printHistory(cve string, pts []histPoint) {
	if len(pts) == 0 {
		return
	}
	var ev []float64
	for _, p := range pts {
		ev = append(ev, p.EPSS)
	}
	first, last := pts[0], pts[len(pts)-1]
	kv("CVE", col(cve, B+W))
	kv("Window", fmt.Sprintf("%s → %s (%d days)", first.Date, last.Date, len(pts)))
	kv("EPSS trend", col(sparkline(ev), CY)+fmt.Sprintf("  %.4f → %.4f", first.EPSS, last.EPSS))
	d := last.EPSS - first.EPSS
	dir := col(fmt.Sprintf("%+.4f", d), DIM)
	switch {
	case d >= 0.05:
		dir = col(fmt.Sprintf("%+.4f  rising sharply", d), R+B)
	case d > 0:
		dir = col(fmt.Sprintf("%+.4f  rising", d), OR)
	case d < 0:
		dir = col(fmt.Sprintf("%+.4f  falling", d), GRN)
	}
	kv("Change", dir)
	lo, hi := ev[0], ev[0]
	for _, v := range ev {
		lo, hi = math.Min(lo, v), math.Max(hi, v)
	}
	kv("Range", fmt.Sprintf("%.4f – %.4f", lo, hi))
	fmt.Println()
	var rows [][]string
	for i := len(pts) - 1; i >= 0 && len(rows) < 10; i-- {
		rows = append(rows, []string{pts[i].Date, fmt.Sprintf("%.5f", pts[i].EPSS), fmt.Sprintf("%.1f", pts[i].Percentile*100)})
	}
	table([]string{"DATE", "EPSS", "PCTL"}, rows)
}

func printTune() {
	rows, total, kevScored := tuneThresholds()
	kv("Population", fmt.Sprintf("%d scored CVEs (%s)", total, epssSource))
	kv("Ground truth", fmt.Sprintf("%d KEV CVEs that have an EPSS score", kevScored))
	if total < 100000 {
		warnMsg("Only the embedded snapshot is loaded — it is biased toward high-EPSS CVEs.")
		warnMsg("Run --update for the full daily dataset before trusting these numbers.")
	}
	fmt.Println()
	best := 0
	for i, r := range rows {
		if r.F1 > rows[best].F1 {
			best = i
		}
	}
	var tr [][]string
	for i, r := range rows {
		mark := ""
		if i == best {
			mark = col("◀ best F1", GRN+B)
		}
		tr = append(tr, []string{fmt.Sprintf("%.3f", r.Threshold), strconv.Itoa(r.Flagged),
			fmt.Sprintf("%.2f%%", r.Effort*100), fmt.Sprintf("%.1f%%", r.Coverage*100),
			fmt.Sprintf("%.1f%%", r.Efficiency*100), fmt.Sprintf("%.3f", r.F1), mark})
	}
	table([]string{"EPSS ≥", "FLAGGED", "EFFORT", "COVERAGE", "EFFICIENCY", "F1", ""}, tr)
	fmt.Println()
	info("effort = share of all CVEs you would patch · coverage = share of KEV you would catch")
	info("efficiency = share of patched CVEs that are KEV. KEV is a lower bound on exploitation.")
}

// ====================================================================
//  SBOM INPUT: CycloneDX (vulnerabilities + VEX) and SPDX
// ====================================================================

func str(v any) string { s, _ := v.(string); return s }
