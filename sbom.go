package main

import (
	"encoding/json"
	"strings"
)

// pkgOf names the package an object describes (Trivy, Grype, OSV shapes).
func pkgOf(m map[string]any) string {
	join := func(n, v string) string {
		if n == "" {
			return ""
		}
		if v != "" {
			return n + "@" + v
		}
		return n
	}
	if n := str(m["PkgName"]); n != "" {
		return join(n, str(m["InstalledVersion"]))
	}
	for _, k := range []string{"artifact", "package"} {
		if a, ok := m[k].(map[string]any); ok {
			if n := str(a["name"]); n != "" {
				return join(n, str(a["version"]))
			}
		}
	}
	return ""
}

// extractSBOM recognises CycloneDX and SPDX JSON documents. kind names the
// format for messages; ok is false for anything else (or an SBOM without
// CVE references), so the caller falls back to the generic JSON walker.
func extractSBOM(data []byte) (in []cveInput, kind string, ok bool) {
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		return nil, "", false
	}
	switch {
	case strings.EqualFold(str(doc["bomFormat"]), "CycloneDX"):
		in = extractCycloneDX(doc)
		kind = "CycloneDX " + str(doc["specVersion"])
	case str(doc["spdxVersion"]) != "":
		in = extractSPDX(doc)
		kind = str(doc["spdxVersion"])
	default:
		return nil, "", false
	}
	return in, kind, len(in) > 0
}

func extractCycloneDX(doc map[string]any) []cveInput {
	comps := map[string]string{} // bom-ref → name@version
	var addComps func(v any)
	addComps = func(v any) {
		arr, _ := v.([]any)
		for _, x := range arr {
			c, ok := x.(map[string]any)
			if !ok {
				continue
			}
			name := str(c["name"])
			if g := str(c["group"]); g != "" {
				name = g + "/" + name
			}
			if v := str(c["version"]); v != "" {
				name += "@" + v
			}
			if ref := str(c["bom-ref"]); ref != "" && name != "" {
				comps[ref] = name
			}
			addComps(c["components"])
		}
	}
	addComps(doc["components"])
	if md, ok := doc["metadata"].(map[string]any); ok {
		addComps([]any{md["component"]})
	}
	var sets [][]cveInput
	open := map[string]bool{} // CVEs with at least one entry not closed by VEX
	vulns, _ := doc["vulnerabilities"].([]any)
	for _, x := range vulns {
		v, ok := x.(map[string]any)
		if !ok {
			continue
		}
		// the id may be a GHSA / OSV id with the CVE among its references
		var ids []string
		if c := normCVE(str(v["id"])); c != "" {
			ids = append(ids, c)
		}
		refs, _ := v["references"].([]any)
		for _, r := range refs {
			if rm, ok := r.(map[string]any); ok {
				if c := normCVE(str(rm["id"])); c != "" {
					ids = addUniq(ids, c)
				}
			}
		}
		if len(ids) == 0 {
			continue
		}
		score := -1.0
		ratings, _ := v["ratings"].([]any)
		for _, r := range ratings {
			if rm, ok := r.(map[string]any); ok {
				if f, ok := rm["score"].(float64); ok && f >= 0 && f <= 10 && f > score &&
					(str(rm["method"]) == "" || strings.Contains(strings.ToUpper(str(rm["method"])), "CVSS")) {
					score = f
				}
			}
		}
		var affected []string
		aff, _ := v["affects"].([]any)
		for _, a := range aff {
			if am, ok := a.(map[string]any); ok {
				ref := str(am["ref"])
				if n, ok := comps[ref]; ok {
					ref = n
				}
				affected = addUniq(affected, ref)
			}
		}
		state := ""
		if an, ok := v["analysis"].(map[string]any); ok {
			state = str(an["state"])
		}
		var set []cveInput
		for _, c := range ids {
			set = append(set, cveInput{CVE: c, CVSS: score, Count: 1, Comps: affected, VEX: state})
			if !vexClosed(state) {
				open[c] = true
			}
		}
		sets = append(sets, set)
	}
	out := mergeInputs(sets...)
	for i := range out {
		// closed for one component but still open for another: stays open
		if open[out[i].CVE] && vexClosed(out[i].VEX) {
			out[i].VEX = ""
		}
	}
	return out
}

// extractSPDX maps CVE ids found anywhere inside a package (externalRefs of
// category SECURITY, annotations, comments) to that package.
func extractSPDX(doc map[string]any) []cveInput {
	var sets [][]cveInput
	pkgs, _ := doc["packages"].([]any)
	for _, x := range pkgs {
		p, ok := x.(map[string]any)
		if !ok {
			continue
		}
		name := str(p["name"])
		if v := str(p["versionInfo"]); v != "" {
			name += "@" + v
		}
		b, _ := json.Marshal(p)
		var set []cveInput
		for _, c := range extractCVEs(string(b)) {
			set = append(set, cveInput{CVE: c.CVE, CVSS: -1, Count: 1, Comps: addUniq(nil, name)})
		}
		sets = append(sets, set)
	}
	return mergeInputs(sets...)
}
