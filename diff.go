package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ====================================================================
//  DIFF: compare two scans
// ====================================================================

type diffRow struct {
	CVE    string       `json:"cve"`
	Change string       `json:"change"`
	Old    *priorityRow `json:"old,omitempty"`
	New    *priorityRow `json:"new,omitempty"`
}

type diffReport struct {
	Tool      string         `json:"tool"`
	Version   string         `json:"version"`
	Generated string         `json:"generated"`
	OldLabel  string         `json:"old"`
	NewLabel  string         `json:"new"`
	OldExp    exposure       `json:"old_exposure"`
	NewExp    exposure       `json:"new_exposure"`
	Counts    map[string]int `json:"counts"`
	Rows      []diffRow      `json:"changes"`
}

// change kinds, most important first
var diffOrder = []string{"newly-kev", "new", "escalated", "epss-up", "de-escalated", "epss-down", "vex-closed", "accepted", "fixed"}

var diffColor = map[string]string{"newly-kev": R + B, "new": OR, "escalated": R, "epss-up": YLW,
	"de-escalated": GRN, "epss-down": GRN, "vex-closed": GRN, "accepted": GRN, "fixed": GRN + B}

// loadSide reads one side of a diff. A saved OEPSS JSON report keeps the
// scores it was produced with (that is what makes a diff over time mean
// something); any other input is scored against the data loaded now.
func loadSide(paths []string, cves string, fetch bool) ([]priorityRow, string, error) {
	if len(paths) == 1 && cves == "" {
		data, err := readInput(paths[0])
		if err != nil {
			return nil, "", err
		}
		var rep Report
		if json.Unmarshal(data, &rep) == nil && rep.Tool == APPNAME && rep.Rows != nil {
			return rep.Rows, fmt.Sprintf("%s (report %s, EPSS %s)", paths[0], rep.Generated[:min(10, len(rep.Generated))], rep.EPSSDate), nil
		}
		return scoreSide(extractAny(data), paths[0], fetch)
	}
	sets := [][]cveInput{extractCVEs(strings.ReplaceAll(cves, ",", " "))}
	for _, p := range paths {
		data, err := readInput(p)
		if err != nil {
			return nil, "", err
		}
		sets = append(sets, extractAny(data))
	}
	label := strings.Join(paths, ", ")
	if cves != "" {
		label = strings.TrimPrefix(label+", --cve", ", ")
	}
	return scoreSide(mergeInputs(sets...), label, fetch)
}

func scoreSide(in []cveInput, label string, fetch bool) ([]priorityRow, string, error) {
	if len(in) == 0 {
		warnMsg("no CVE ids found in " + label + " — check that it is a complete scan")
	}
	if fetch {
		fetchMissing(in)
	}
	return prioritize(in, "priority"), label + " (scored now)", nil
}

const epssMove = 0.05 // EPSS change worth reporting when the bucket is unchanged

func diffScans(oldRows, newRows []priorityRow, oldLabel, newLabel string) diffReport {
	d := diffReport{Tool: APPNAME, Version: VERSION, Generated: time.Now().UTC().Format(time.RFC3339),
		OldLabel: oldLabel, NewLabel: newLabel, OldExp: computeExposure(oldRows), NewExp: computeExposure(newRows),
		Counts: map[string]int{}, Rows: []diffRow{}}
	om := map[string]*priorityRow{}
	for i := range oldRows {
		om[oldRows[i].CVE] = &oldRows[i]
	}
	seen := map[string]bool{}
	for i := range newRows {
		n := &newRows[i]
		seen[n.CVE] = true
		o, ok := om[n.CVE]
		ch := ""
		switch {
		case !ok:
			ch = "new"
		case vexClosed(n.VEX) && !o.closed():
			ch = "vex-closed"
		case n.Accepted != "" && !o.closed():
			ch = "accepted"
		case n.closed():
			// closed in both scans
		case o.closed():
			ch = "escalated" // the VEX closure or the acceptance is gone
		case n.KEV && !o.KEV:
			ch = "newly-kev"
		case n.Bucket == BucketUnknown, o.Bucket == BucketUnknown && n.Bucket == BucketDeferred:
			// a score lost, or a first low score: no change in risk
		case bucketRank[n.Bucket] > bucketRank[o.Bucket]:
			ch = "escalated"
		case bucketRank[n.Bucket] < bucketRank[o.Bucket]:
			ch = "de-escalated"
		case n.EPSS-o.EPSS >= epssMove:
			ch = "epss-up"
		case o.EPSS-n.EPSS >= epssMove:
			ch = "epss-down"
		}
		if ch != "" {
			d.Rows = append(d.Rows, diffRow{n.CVE, ch, o, n})
		}
	}
	for i := range oldRows {
		if !seen[oldRows[i].CVE] {
			d.Rows = append(d.Rows, diffRow{oldRows[i].CVE, "fixed", &oldRows[i], nil})
		}
	}
	rank := map[string]int{}
	for i, k := range diffOrder {
		rank[k] = i
	}
	sort.SliceStable(d.Rows, func(i, j int) bool {
		a, b := d.Rows[i], d.Rows[j]
		if rank[a.Change] != rank[b.Change] {
			return rank[a.Change] < rank[b.Change]
		}
		ra, rb := a.New, b.New
		if ra == nil || rb == nil {
			return a.CVE < b.CVE
		}
		if bucketRank[ra.Bucket] != bucketRank[rb.Bucket] {
			return bucketRank[ra.Bucket] > bucketRank[rb.Bucket]
		}
		return ra.EPSS > rb.EPSS
	})
	for _, r := range d.Rows {
		d.Counts[r.Change]++
	}
	return d
}

// diffAlarming: something new or worse now sits in act-now.
func diffAlarming(d diffReport) bool {
	for _, r := range d.Rows {
		if r.New != nil && r.New.Bucket == BucketActNow && !r.New.closed() &&
			(r.Change == "new" || r.Change == "newly-kev" || r.Change == "escalated") {
			return true
		}
	}
	return false
}

func sideStr(r *priorityRow) string {
	if r == nil {
		return "—"
	}
	s := r.Bucket + " " + epssStr(*r)
	if r.KEV {
		s += " KEV"
	}
	if note := r.closedNote(); note != "" {
		s += " " + note
	}
	return s
}

func printDiff(d diffReport, limit int) {
	sectionHeader("Scan Diff")
	kv("Old", d.OldLabel)
	kv("New", d.NewLabel)
	var cs []string
	for _, k := range diffOrder {
		cs = append(cs, col(fmt.Sprintf("%s %d", k, d.Counts[k]), diffColor[k]))
	}
	kv("Changes", strings.Join(cs, col(" · ", DIM)))
	o, n := d.OldExp, d.NewExp
	kv("Act-now", fmt.Sprintf("%d → %d", o.Buckets[BucketActNow], n.Buckets[BucketActNow]))
	kv("Expected exploited", fmt.Sprintf("%.2f → %.2f  (%+.2f)", o.Expected, n.Expected, n.Expected-o.Expected))
	kv("P(at least one)", fmt.Sprintf("%.1f%% → %.1f%%", o.PAny*100, n.PAny*100))
	kv("Exposure grade", gradeColor(o.Grade)+col(" → ", DIM)+gradeColor(n.Grade))
	fmt.Println()
	if len(d.Rows) == 0 {
		okMsg("No changes between the two scans.")
		return
	}
	var tr [][]string
	for i, r := range d.Rows {
		if limit > 0 && i >= limit {
			break
		}
		why := ""
		if r.New != nil {
			why = r.New.Reason
		}
		tr = append(tr, []string{r.CVE, col(r.Change, diffColor[r.Change]), sideStr(r.Old), sideStr(r.New), trunc(why, 30)})
	}
	table([]string{"CVE", "CHANGE", "BEFORE", "NOW", "WHY"}, tr)
	if limit > 0 && len(d.Rows) > limit {
		info(fmt.Sprintf("… %d more changes (use --limit 0 or export)", len(d.Rows)-limit))
	}
}

func renderDiff(d diffReport, format string) (string, error) {
	var b strings.Builder
	switch strings.ToLower(format) {
	case "json":
		j, _ := json.MarshalIndent(d, "", "  ")
		return string(j) + "\n", nil
	case "csv":
		w := csv.NewWriter(&b)
		w.Write([]string{"cve", "change", "old_bucket", "old_epss", "old_kev", "new_bucket", "new_epss", "new_kev", "reason"})
		for _, r := range d.Rows {
			rec := []string{r.CVE, r.Change, "", "", "", "", "", "", ""}
			if r.Old != nil {
				rec[2], rec[3], rec[4] = r.Old.Bucket, fmt.Sprintf("%.5f", r.Old.EPSS), strconv.FormatBool(r.Old.KEV)
			}
			if r.New != nil {
				rec[5], rec[6], rec[7], rec[8] = r.New.Bucket, fmt.Sprintf("%.5f", r.New.EPSS), strconv.FormatBool(r.New.KEV), r.New.Reason
			}
			w.Write(rec)
		}
		w.Flush()
		return b.String(), nil
	case "md", "markdown":
		fmt.Fprintf(&b, "# %s — scan diff\n\n- **Old:** %s\n- **New:** %s\n- **Act-now:** %d → %d\n- **Expected exploited (30 d):** %.2f → %.2f\n- **Grade:** %s → %s\n\n",
			APPNAME, d.OldLabel, d.NewLabel, d.OldExp.Buckets[BucketActNow], d.NewExp.Buckets[BucketActNow],
			d.OldExp.Expected, d.NewExp.Expected, d.OldExp.Grade, d.NewExp.Grade)
		b.WriteString("| CVE | Change | Before | Now |\n|---|---|---|---|\n")
		for _, r := range d.Rows {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", r.CVE, r.Change, sideStr(r.Old), sideStr(r.New))
		}
		return b.String(), nil
	case "", "txt", "text":
		fmt.Fprintf(&b, "%s v%s — scan diff\nOld: %s\nNew: %s\n", APPNAME, VERSION, d.OldLabel, d.NewLabel)
		fmt.Fprintf(&b, "Act-now %d -> %d · expected exploited %.2f -> %.2f · grade %s -> %s\n%s\n",
			d.OldExp.Buckets[BucketActNow], d.NewExp.Buckets[BucketActNow], d.OldExp.Expected, d.NewExp.Expected,
			d.OldExp.Grade, d.NewExp.Grade, strings.Repeat("-", 66))
		for _, r := range d.Rows {
			fmt.Fprintf(&b, "%-18s %-13s %-28s %s\n", r.CVE, r.Change, sideStr(r.Old), sideStr(r.New))
		}
		return b.String(), nil
	}
	return "", fmt.Errorf("diff format %q: txt|md|json|csv", format)
}
