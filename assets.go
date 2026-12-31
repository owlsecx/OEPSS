package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
)

// ====================================================================
//  ASSET CONTEXT (--assets FILE)
// ====================================================================

// assetRule: hosts / images / packages matching pattern get their bucket
// moved by criticality and network exposure, and their risk weighted.
type assetRule struct {
	pattern, crit, expo string
	adj                 int
	weight              float64
}

var assetRules []assetRule

var (
	critAdj  = map[string]int{"low": -1, "medium": 0, "high": 0, "critical": 1}
	critW    = map[string]float64{"low": 0.5, "medium": 1, "high": 1.5, "critical": 2}
	expoAdj  = map[string]int{"isolated": -1, "internal": 0, "internet": 1, "dmz": 1}
	expoW    = map[string]float64{"isolated": 0.5, "internal": 1, "internet": 1.5, "dmz": 1.5}
	rankName = map[int]string{5: BucketActNow, 4: BucketUrgent, 3: BucketScheduled, 2: BucketDeferred}
)

// parseAssets reads "pattern, criticality[, exposure]" lines (comma, tab or
// space separated; # comments). Patterns are case-insensitive globs.
func parseAssets(text string) ([]assetRule, error) {
	var out []assetRule
	for i, ln := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		if j := strings.Index(ln, "#"); j >= 0 {
			ln = ln[:j]
		}
		f := strings.FieldsFunc(ln, func(r rune) bool { return r == ',' || r == '\t' || r == ' ' || r == ';' || r == '\r' })
		if len(f) == 0 {
			continue
		}
		if len(f) < 2 {
			return nil, fmt.Errorf("assets line %d: want PATTERN,CRITICALITY[,EXPOSURE]", i+1)
		}
		if strings.EqualFold(f[0], "pattern") && (i == 0 || strings.EqualFold(f[1], "criticality")) {
			continue // header row
		}
		r := assetRule{pattern: strings.ToLower(f[0]), crit: strings.ToLower(f[1]), expo: "internal"}
		if len(f) > 2 {
			r.expo = strings.ToLower(f[2])
		}
		ca, ok1 := critAdj[r.crit]
		ea, ok2 := expoAdj[r.expo]
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("assets line %d: criticality low|medium|high|critical, exposure isolated|internal|internet|dmz", i+1)
		}
		if _, err := filepath.Match(r.pattern, ""); err != nil {
			return nil, fmt.Errorf("assets line %d: bad pattern %q", i+1, f[0])
		}
		r.adj = max(-2, min(2, ca+ea))
		r.weight = critW[r.crit] * expoW[r.expo]
		out = append(out, r)
	}
	return out, nil
}

func loadAssets(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	rules, err := parseAssets(string(data))
	if err != nil {
		return 0, err
	}
	assetRules = rules
	return len(rules), nil
}

// globMatch is filepath.Match with "*" also crossing "/", because image names
// and package groups contain slashes (ghcr.io/acme/app, org.apache/log4j).
func globMatch(pattern, s string) bool {
	ok, _ := filepath.Match(strings.ReplaceAll(pattern, "/", "\x1f"), strings.ReplaceAll(s, "/", "\x1f"))
	return ok
}

// matchAsset returns the most severe rule matching any of the row's tokens
// or components (a component also matches by its bare name, without @version).
func matchAsset(r priorityRow) (assetRule, string, bool) {
	var cands []string
	for _, t := range r.tokens {
		cands = append(cands, strings.ToLower(t))
	}
	for _, c := range r.Components {
		c = strings.ToLower(c)
		cands = append(cands, c)
		if n, _, ok := strings.Cut(c, "@"); ok {
			cands = append(cands, n)
		}
	}
	var best assetRule
	who, found := "", false
	for _, ar := range assetRules {
		for _, c := range cands {
			if !globMatch(ar.pattern, c) {
				continue
			}
			if !found || ar.adj > best.adj || ar.adj == best.adj && ar.weight > best.weight {
				best, who, found = ar, c, true
			}
		}
	}
	return best, who, found
}

// applyAsset shifts the bucket by the asset's steps. Never into or out of
// "unknown", never below deferred, and a KEV act-now is never demoted.
func applyAsset(r *priorityRow) {
	if len(assetRules) == 0 {
		return
	}
	ar, who, ok := matchAsset(*r)
	if !ok {
		return
	}
	r.Asset = fmt.Sprintf("%s (%s, %s)", who, ar.crit, ar.expo)
	r.Risk = math.Min(10, r.Risk*ar.weight) // stays on the 0..10 scale
	if r.Bucket == BucketUnknown || ar.adj == 0 || r.KEV && pol.KEVActNow && ar.adj < 0 {
		return
	}
	nr := max(2, min(5, bucketRank[r.Bucket]+ar.adj))
	if moved := nr - bucketRank[r.Bucket]; moved != 0 {
		r.AssetAdj = moved
		r.Bucket = rankName[nr]
		r.Reason += fmt.Sprintf(" · asset %s %+d", who, moved)
	}
}
