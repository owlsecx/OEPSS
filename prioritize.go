package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// ====================================================================
//  PRIORITISATION ENGINE
// ====================================================================

type priorityRow struct {
	CVE        string   `json:"cve"`
	EPSS       float64  `json:"epss"`
	Percentile float64  `json:"percentile"`
	CVSS       float64  `json:"cvss"`
	CVSSSource string   `json:"cvss_source,omitempty"`
	Risk       float64  `json:"risk"`
	Known      bool     `json:"epss_known"`
	KEV        bool     `json:"kev"`
	KEVAdded   string   `json:"kev_added,omitempty"`
	KEVDue     string   `json:"kev_due,omitempty"`
	Ransomware bool     `json:"kev_ransomware,omitempty"`
	Product    string   `json:"product,omitempty"`
	Bucket     string   `json:"bucket"`
	Reason     string   `json:"reason"`
	Count      int      `json:"occurrences"`
	Components []string `json:"components,omitempty"`
	Asset      string   `json:"asset,omitempty"`     // matched --assets rule
	AssetAdj   int      `json:"asset_adj,omitempty"` // bucket steps it moved
	VEX        string   `json:"vex,omitempty"`       // SBOM analysis state
	Accepted   string   `json:"accepted,omitempty"`  // reason from --accept
	tokens     []string
}

// vexClosed: VEX says the CVE does not affect this product (or is fixed);
// such rows stay listed but leave the exposure maths and the exit code.
func vexClosed(state string) bool {
	switch state {
	case "not_affected", "false_positive", "resolved", "resolved_with_pedigree", "fixed":
		return true
	}
	return false
}

// combinedRisk: exploitation probability scaled by impact (0..10). Without a
// CVSS score the probability alone ranks the item (epss × 10).
func combinedRisk(epss, cvss float64) float64 {
	if cvss < 0 {
		return epss * 10
	}
	return epss * cvss
}

func prioritize(inputs []cveInput, mode string) []priorityRow {
	rows := make([]priorityRow, 0, len(inputs))
	for _, in := range inputs {
		r := priorityRow{CVE: in.CVE, CVSS: in.CVSS, Count: in.Count, Components: in.Comps, VEX: in.VEX, tokens: in.Tokens}
		if r.Count == 0 {
			r.Count = 1
		}
		if r.CVSS >= 0 {
			r.CVSSSource = "input"
		} else if v, ok := knownCVSS[in.CVE]; ok {
			r.CVSS, r.CVSSSource = v, "built-in"
		}
		if e, ok := lookupEPSS(in.CVE); ok {
			r.Known, r.EPSS, r.Percentile = true, e.EPSS, e.Percentile
		}
		if k, ok := kevDB[in.CVE]; ok {
			r.KEV, r.KEVAdded, r.KEVDue, r.Ransomware = true, k.Added, k.Due, k.Ransomware
			r.Product = strings.TrimSpace(k.Vendor + " " + k.Product)
		}
		r.Risk = combinedRisk(r.EPSS, r.CVSS)
		r.Bucket, r.Reason = pol.bucket(r.EPSS, r.Percentile, r.Known, r.KEV)
		applyAsset(&r)
		if a, ok := acceptedCVEs[r.CVE]; ok {
			r.Accepted = a.String()
			r.Reason = "accepted: " + r.Accepted + " · " + r.Reason
		}
		if vexClosed(r.VEX) {
			r.Reason = "VEX " + r.VEX + " · " + r.Reason
		}
		rows = append(rows, r)
	}
	sortRows(rows, mode)
	return rows
}

func sortRows(rows []priorityRow, mode string) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch mode {
		case "epss":
			return a.EPSS > b.EPSS
		case "percentile":
			return a.Percentile > b.Percentile
		case "risk":
			return a.Risk > b.Risk
		case "cvss":
			return a.CVSS > b.CVSS
		case "cve":
			return a.CVE < b.CVE
		}
		// "priority": open before VEX-closed, bucket, KEV ransomware, risk, EPSS
		if a.closed() != b.closed() {
			return !a.closed()
		}
		if bucketRank[a.Bucket] != bucketRank[b.Bucket] {
			return bucketRank[a.Bucket] > bucketRank[b.Bucket]
		}
		if a.Ransomware != b.Ransomware {
			return a.Ransomware
		}
		if a.KEV != b.KEV {
			return a.KEV
		}
		if a.Risk != b.Risk {
			return a.Risk > b.Risk
		}
		return a.EPSS > b.EPSS
	})
}

var sortModes = map[string]bool{"priority": true, "epss": true, "percentile": true, "risk": true, "cvss": true, "cve": true}

// exposure summarises a backlog the way EPSS is meant to be read: the
// expected number of CVEs exploited in the next 30 days (Σ p) and the chance
// that at least one is (1 − Π(1 − p)).
type exposure struct {
	Total, Known, KEV, Ransomware int
	VEXClosed                     int `json:",omitempty"`
	Accepted                      int `json:",omitempty"`
	Expected, PAny                float64
	Buckets                       map[string]int
	Score                         int
	Grade                         string
}

// gradeNone: not one open CVE has an EPSS score, so there is nothing to grade.
const gradeNone = "N/A"

// scoreStr is the note printed beside the grade.
func (ex exposure) scoreStr() string {
	if ex.Grade == gradeNone {
		return "no scored CVEs"
	}
	return fmt.Sprintf("score %d/100", ex.Score)
}

func computeExposure(rows []priorityRow) exposure {
	ex := exposure{Total: len(rows), Buckets: map[string]int{}}
	notAny := 1.0
	for _, r := range rows {
		if vexClosed(r.VEX) {
			ex.VEXClosed++
			continue
		}
		if r.Accepted != "" {
			ex.Accepted++
			continue
		}
		ex.Buckets[r.Bucket]++
		if r.Known {
			ex.Known++
			ex.Expected += r.EPSS
			notAny *= 1 - r.EPSS
		}
		if r.KEV {
			ex.KEV++
		}
		if r.Ransomware {
			ex.Ransomware++
		}
	}
	ex.PAny = 1 - notAny
	ex.Score = int(math.Round(100 * notAny))
	switch {
	case ex.KEV > 0:
		ex.Grade = "F"
	case ex.Known == 0 && ex.Total > ex.VEXClosed+ex.Accepted:
		ex.Grade = gradeNone
	case ex.PAny < 0.01:
		ex.Grade = "A+"
	case ex.PAny < 0.05:
		ex.Grade = "A"
	case ex.PAny < 0.15:
		ex.Grade = "B"
	case ex.PAny < 0.35:
		ex.Grade = "C"
	case ex.PAny < 0.60:
		ex.Grade = "D"
	default:
		ex.Grade = "F"
	}
	if ex.KEV > 0 || ex.Grade == gradeNone {
		ex.Score = 0
	}
	return ex
}

func gradeColor(g string) string {
	switch g {
	case "A+", "A":
		return col(g, GRN+B)
	case "B":
		return col(g, CY+B)
	case "C":
		return col(g, YLW+B)
	case "D":
		return col(g, OR+B)
	case gradeNone:
		return col(g, DIM)
	}
	return col(g, R+B)
}

// ====================================================================
//  ANALYTICS: distribution, trend vs snapshot, threshold tuning
// ====================================================================

var epssBands = []struct {
	Label  string
	Lo, Hi float64
}{
	{"≥ 0.90", 0.90, 1.01}, {"0.50–0.90", 0.50, 0.90}, {"0.10–0.50", 0.10, 0.50},
	{"0.01–0.10", 0.01, 0.10}, {"0.001–0.01", 0.001, 0.01}, {"< 0.001", -1, 0.001},
}

func printDistribution(values []float64) {
	counts := make([]int, len(epssBands))
	for _, v := range values {
		for i, b := range epssBands {
			if v >= b.Lo && v < b.Hi {
				counts[i]++
				break
			}
		}
	}
	max := 0
	for _, c := range counts {
		if c > max {
			max = c
		}
	}
	for i, b := range epssBands {
		share := 0.0
		if len(values) > 0 {
			share = float64(counts[i]) * 100 / float64(len(values))
		}
		fmt.Printf("  %s %8d %6.2f%%  %s\n", pad(b.Label, 11), counts[i], share, bar(counts[i], max, 36, CY))
	}
}

type trendRow struct {
	CVE           string
	Old, New, Del float64
}

// trendDiff compares the loaded dataset against the embedded snapshot.
func trendDiff(limit int) (risers, fallers []trendRow) {
	var all []trendRow
	for _, base := range epssSnapshot {
		cur, ok := epssDB[base.CVE]
		if !ok || cur.EPSS == base.EPSS {
			continue
		}
		all = append(all, trendRow{base.CVE, base.EPSS, cur.EPSS, cur.EPSS - base.EPSS})
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].Del > all[j].Del })
	for _, t := range all {
		if t.Del > 0 && len(risers) < limit {
			risers = append(risers, t)
		}
	}
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].Del < 0 && len(fallers) < limit {
			fallers = append(fallers, all[i])
		}
	}
	return
}

type tuneRow struct {
	Threshold                    float64
	Flagged, Hits                int
	Effort, Coverage, Efficiency float64
	F1                           float64
}

// tuneThresholds measures each EPSS cut-off against KEV as ground truth:
// effort = share of all CVEs flagged, coverage = share of KEV CVEs caught,
// efficiency = share of flagged CVEs that are KEV (the EPSS paper's metrics).
func tuneThresholds() ([]tuneRow, int, int) {
	thresholds := []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9}
	total, kevScored := len(epssDB), 0
	for c := range kevDB {
		if _, ok := epssDB[c]; ok {
			kevScored++
		}
	}
	rows := make([]tuneRow, len(thresholds))
	for i, t := range thresholds {
		rows[i].Threshold = t
	}
	for c, e := range epssDB {
		_, isKEV := kevDB[c]
		for i := range rows {
			if e.EPSS >= rows[i].Threshold {
				rows[i].Flagged++
				if isKEV {
					rows[i].Hits++
				}
			}
		}
	}
	for i := range rows {
		r := &rows[i]
		if total > 0 {
			r.Effort = float64(r.Flagged) / float64(total)
		}
		if kevScored > 0 {
			r.Coverage = float64(r.Hits) / float64(kevScored)
		}
		if r.Flagged > 0 {
			r.Efficiency = float64(r.Hits) / float64(r.Flagged)
		}
		if r.Coverage+r.Efficiency > 0 {
			r.F1 = 2 * r.Coverage * r.Efficiency / (r.Coverage + r.Efficiency)
		}
	}
	return rows, total, kevScored
}
