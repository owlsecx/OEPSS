package main

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// ====================================================================
//  CVSS cross-reference (only used when the input carries no score)
// ====================================================================

var knownCVSS = map[string]float64{
	"CVE-2021-44228": 10.0, "CVE-2014-0160": 7.5, "CVE-2017-0144": 8.1, "CVE-2019-0708": 9.8,
	"CVE-2014-6271": 9.8, "CVE-2018-7600": 9.8, "CVE-2017-5638": 9.8, "CVE-2020-1472": 10.0,
	"CVE-2021-34527": 8.8, "CVE-2022-22965": 9.8, "CVE-2023-4863": 8.8, "CVE-2024-3094": 10.0,
	"CVE-2021-26855": 9.8, "CVE-2023-34362": 9.8, "CVE-2023-20198": 10.0, "CVE-2024-21762": 9.8,
	"CVE-2020-0601": 8.1, "CVE-2019-11510": 10.0, "CVE-2022-1388": 9.8, "CVE-2021-21972": 9.8,
}

// ====================================================================
//  INPUT: extract CVEs from anything (lists, CSV, scanner JSON, reports)
// ====================================================================

type cveInput struct {
	CVE    string
	CVSS   float64  // <0 = unknown
	Count  int      // occurrences in the input
	Comps  []string // affected packages (SBOM / scanner JSON)
	Tokens []string // other words on the same line / scan target (asset matching)
	VEX    string   // CycloneDX analysis.state
}

// addUniq appends the values missing from dst (bounded, order kept).
func addUniq(dst []string, vals ...string) []string {
	for _, v := range vals {
		if v == "" || len(dst) >= 24 {
			continue
		}
		dup := false
		for _, d := range dst {
			if d == v {
				dup = true
				break
			}
		}
		if !dup {
			dst = append(dst, v)
		}
	}
	return dst
}

var reLineTok = regexp.MustCompile(`[^\s,;|"'()\[\]{}]+`)

// lineTokens: the non-CVE, non-numeric words of an input line — host names,
// packages, images — that an --assets rule can match.
func lineTokens(ln string) []string {
	var out []string
	for _, t := range reLineTok.FindAllString(ln, 12) {
		if reCVE.MatchString(t) || len(t) < 2 {
			continue
		}
		if _, err := strconv.ParseFloat(t, 64); err == nil {
			continue
		}
		out = addUniq(out, t)
	}
	return out
}

var (
	reCVSSKey = regexp.MustCompile(`(?i)(?:cvss|basescore|v3score)[a-z0-9_ .:"'{}\[\]-]{0,40}?(10(?:\.0)?|\d\.\d)\b`)
	reBareNum = regexp.MustCompile(`(?:^|[,;\t ])(10(?:\.0)?|\d\.\d)(?:$|[,;\t ])`)
)

// extractCVEs pulls every CVE id out of free text and keeps the highest CVSS
// seen on the same line (scanner exports: Trivy, Grype, Nessus CSV, OpenVAS…).
func extractCVEs(text string) []cveInput {
	idx := map[string]int{}
	var out []cveInput
	for _, ln := range strings.Split(text, "\n") {
		ms := reCVE.FindAllStringSubmatch(ln, -1)
		if len(ms) == 0 {
			continue
		}
		cvss := -1.0
		if m := reCVSSKey.FindStringSubmatch(ln); m != nil {
			cvss, _ = strconv.ParseFloat(m[1], 64)
		} else if len(ms) == 1 {
			rest := strings.Replace(ln, ms[0][0], " ", 1)
			if m := reBareNum.FindStringSubmatch(rest); m != nil {
				cvss, _ = strconv.ParseFloat(m[1], 64)
			}
		}
		toks := lineTokens(ln)
		for _, m := range ms {
			c := "CVE-" + m[1] + "-" + m[2]
			if i, ok := idx[c]; ok {
				out[i].Count++
				if cvss > out[i].CVSS {
					out[i].CVSS = cvss
				}
				out[i].Tokens = addUniq(out[i].Tokens, toks...)
				continue
			}
			idx[c] = len(out)
			out = append(out, cveInput{CVE: c, CVSS: cvss, Count: 1, Tokens: toks})
		}
	}
	return out
}

// reScoreKey names JSON fields that carry a CVSS base score.
var reScoreKey = regexp.MustCompile(`(?i)^(?:v3score|v3_score|v31score|v40score|basescore|base_score|cvss3?_?score|cvss_v3|score)$`)

// extractJSON understands structured scanner output (Trivy, Grype, OSV,
// Dependency-Track …): every object whose own string fields hold a CVE id
// gets the highest CVSS-like number found beneath it.
func extractJSON(data []byte) ([]cveInput, bool) {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, false
	}
	idx := map[string]int{}
	var out []cveInput
	var maxScore func(v any) float64
	maxScore = func(v any) float64 {
		best := -1.0
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				if f, ok := x.(float64); ok && reScoreKey.MatchString(k) && f >= 0 && f <= 10 && f > best {
					best = f
				}
				if s := maxScore(x); s > best {
					best = s
				}
			}
		case []any:
			for _, x := range t {
				if s := maxScore(x); s > best {
					best = s
				}
			}
		}
		return best
	}
	// ctx carries the package / scan target of the enclosing objects down to
	// the vulnerability record (Trivy: PkgName on the record, Target on the
	// Result; Grype: artifact beside vulnerability; OSV: package).
	var walk func(v any, comp, target string)
	walk = func(v any, comp, target string) {
		switch t := v.(type) {
		case map[string]any:
			if c := pkgOf(t); c != "" {
				comp = c
			}
			if tg, ok := t["Target"].(string); ok && tg != "" {
				target = tg
			}
			var own []string
			for _, x := range t {
				if s, ok := x.(string); ok {
					if c := normCVE(s); c != "" {
						own = append(own, c)
					}
				}
			}
			if len(own) > 0 {
				sc := maxScore(t)
				for _, c := range own {
					if i, ok := idx[c]; ok {
						out[i].Count++
						if sc > out[i].CVSS {
							out[i].CVSS = sc
						}
						out[i].Comps = addUniq(out[i].Comps, comp)
						out[i].Tokens = addUniq(out[i].Tokens, target)
						continue
					}
					idx[c] = len(out)
					out = append(out, cveInput{CVE: c, CVSS: sc, Count: 1,
						Comps: addUniq(nil, comp), Tokens: addUniq(nil, target)})
				}
			}
			for _, x := range t {
				walk(x, comp, target)
			}
		case []any:
			for _, x := range t {
				walk(x, comp, target)
			}
		}
	}
	walk(doc, "", "")
	return out, len(out) > 0
}

// extractAny prefers SBOMs, then structured JSON, then line-based text.
func extractAny(data []byte) []cveInput {
	if t := bytes.TrimSpace(data); len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		if in, _, ok := extractSBOM(t); ok {
			return in
		}
		if in, ok := extractJSON(t); ok {
			return in
		}
	}
	return extractCVEs(string(data))
}

// mergeInputs unions several extractions, keeping the highest CVSS.
func mergeInputs(sets ...[]cveInput) []cveInput {
	idx := map[string]int{}
	var out []cveInput
	for _, set := range sets {
		for _, c := range set {
			if i, ok := idx[c.CVE]; ok {
				out[i].Count += c.Count
				if c.CVSS > out[i].CVSS {
					out[i].CVSS = c.CVSS
				}
				out[i].Comps = addUniq(out[i].Comps, c.Comps...)
				out[i].Tokens = addUniq(out[i].Tokens, c.Tokens...)
				if out[i].VEX == "" {
					out[i].VEX = c.VEX
				}
				continue
			}
			idx[c.CVE] = len(out)
			out = append(out, c)
		}
	}
	return out
}

func cveIDs(in []cveInput) []string {
	ids := make([]string, len(in))
	for i, c := range in {
		ids[i] = c.CVE
	}
	return ids
}
