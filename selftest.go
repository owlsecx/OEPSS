package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ====================================================================
//  DEMO + SELF-TEST
// ====================================================================

func demoInput() string {
	return `# synthetic scanner export (Trivy-like JSON lines + CSV)
{"VulnerabilityID":"CVE-2021-44228","PkgName":"log4j-core","CVSS":{"nvd":{"V3Score":10.0}}}
{"VulnerabilityID":"CVE-2014-0160","PkgName":"openssl","CVSS":{"nvd":{"V3Score":7.5}}}
host-01,CVE-2019-0708,9.8
host-02,CVE-2017-0144,8.1
host-02,CVE-2017-0144,8.1
CVE-2020-1472 cvss 10.0 netlogon
CVE-2022-22965, 9.8
CVE-2024-3094
CVE-2023-4863 cvss:8.8
CVE-2018-7600
CVE-2021-34527
CVE-2026-33005
CVE-2099-0001 9.0 (not a real CVE)
`
}

func runDemo() Report {
	in := extractCVEs(demoInput())
	rows := prioritize(in, "priority")
	return buildReport("demo: synthetic scanner export", rows)
}

func runSelfTest() int {
	// always test the engine on the embedded data and the default policy,
	// whatever the user has loaded or changed
	ep, kv, po, as, ac := epssDB, kevDB, pol, assetRules, acceptedCVEs
	defer func() { epssDB, kevDB, pol, assetRules, acceptedCVEs = ep, kv, po, as, ac }()
	epssDB, kevDB, pol, assetRules, acceptedCVEs = embeddedEPSS(), embeddedKEV(), defaultPolicy(), nil, nil
	var rows [][]string
	fail, total := 0, 0
	check := func(name, expect, got string, ok bool) {
		total++
		res := col("PASS", GRN+B)
		if !ok {
			res = col("FAIL", R+B)
			fail++
		}
		rows = append(rows, []string{name, trunc(expect, 26), trunc(got, 30), res})
	}
	// snapshot lookups
	e, ok := lookupEPSS("cve-2021-44228")
	check("lookup (case-insensitive)", "≥0.9", fmt.Sprintf("%.4f", e.EPSS), ok && e.EPSS >= 0.9)
	r := prioritize([]cveInput{{CVE: "CVE-2014-0160", CVSS: -1}}, "priority")[0]
	check("high EPSS → act-now", BucketActNow, r.Bucket, r.Bucket == BucketActNow)
	// KEV override for a KEV CVE that EPSS does not know
	var kevOnly string
	for c := range kevDB {
		if _, ok := epssDB[c]; !ok {
			kevOnly = c
			break
		}
	}
	if kevOnly != "" {
		r = prioritize([]cveInput{{CVE: kevOnly, CVSS: -1}}, "priority")[0]
		check("KEV overrides missing EPSS", BucketActNow, r.Bucket+"/"+r.Reason, r.Bucket == BucketActNow && r.KEV)
	}
	r = prioritize([]cveInput{{CVE: "CVE-2099-0001", CVSS: 9}}, "priority")[0]
	check("unscored → unknown (not deferred)", BucketUnknown, r.Bucket, r.Bucket == BucketUnknown)
	// policy buckets
	p := defaultPolicy()
	b1, _ := p.bucket(0.2, 0.5, true, false)
	b2, _ := p.bucket(0.005, 0.96, true, false)
	b3, _ := p.bucket(0.0004, 0.1, true, false)
	check("policy thresholds", "urgent,urgent,deferred", b1+","+b2+","+b3, b1 == BucketUrgent && b2 == BucketUrgent && b3 == BucketDeferred)
	np, err := parsePolicy("act=0.7,urgent=0.2,sched=0.02,kev=off")
	b4, _ := np.bucket(0.01, 0.1, true, true)
	check("parse policy + kev=off", "deferred", b4, err == nil && np.ActEPSS == 0.7 && b4 == BucketDeferred)
	_, err = parsePolicy("act=0.1,urgent=0.5")
	check("reject inverted policy", "error", fmt.Sprint(err != nil), err != nil)
	// extraction
	in := extractCVEs(demoInput())
	var c0144 cveInput
	for _, c := range in {
		if c.CVE == "CVE-2017-0144" {
			c0144 = c
		}
	}
	check("extract + dedupe", "12 CVEs, 0144×2", fmt.Sprintf("%d, ×%d", len(in), c0144.Count), len(in) == 12 && c0144.Count == 2)
	tj, ok := extractJSON([]byte(`{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2021-44228","References":["x"],"CVSS":{"nvd":{"V3Score":10}}},{"VulnerabilityID":"CVE-2022-22965","CVSS":{"ghsa":{"V3Score":9.8}}}]}]}`))
	check("Trivy JSON (nested CVSS)", "2 · 10 · 9.8", fmt.Sprintf("%d", len(tj)), ok && len(tj) == 2 && tj[0].CVSS == 10 && tj[1].CVSS == 9.8)
	gj, ok := extractJSON([]byte(`{"matches":[{"vulnerability":{"id":"CVE-2023-4863","cvss":[{"metrics":{"baseScore":8.8}}]}}]}`))
	check("Grype JSON (baseScore)", "CVE-2023-4863 8.8", fmt.Sprint(gj), ok && len(gj) == 1 && gj[0].CVSS == 8.8)
	cv := map[string]float64{}
	for _, c := range in {
		cv[c.CVE] = c.CVSS
	}
	check("CVSS from JSON/CSV/text", "10,9.8,10,8.8,-1", fmt.Sprintf("%g,%g,%g,%g,%g", cv["CVE-2021-44228"], cv["CVE-2019-0708"], cv["CVE-2020-1472"], cv["CVE-2023-4863"], cv["CVE-2024-3094"]),
		cv["CVE-2021-44228"] == 10 && cv["CVE-2019-0708"] == 9.8 && cv["CVE-2020-1472"] == 10 && cv["CVE-2023-4863"] == 8.8 && cv["CVE-2024-3094"] == -1)
	check("reject non-CVE tokens", "0", fmt.Sprint(len(extractCVEs("CVE-21-1 cve2021-44228 XCVE-2021-1"))), len(extractCVEs("CVE-21-1 cve2021-44228"))+len(normCVE("CVE-2021-1")) == 0)
	// loaders
	m := map[string]epssEntry{}
	n, date, model, err := loadEPSSCSV([]byte("#model_version:v2025.03.14,score_date:2026-10-30T00:00:00+0000\ncve,epss,percentile\nCVE-2020-0001,0.01,0.8\nCVE-2020-0002,0.5,0.99\n"), m)
	check("EPSS CSV loader", "2 rows 2026-10-30", fmt.Sprintf("%d rows %s %s", n, date, model), err == nil && n == 2 && date == "2026-10-30" && model == "v2025.03.14")
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte("cve,epss,percentile\nCVE-2020-0003,0.2,0.9\n"))
	zw.Close()
	raw, err := maybeGunzip(gz.Bytes())
	m = map[string]epssEntry{}
	n, _, _, _ = loadEPSSCSV(raw, m)
	check("gzip CSV", "1 row", fmt.Sprintf("%d row", n), err == nil && n == 1)
	n, date, err = loadEPSSJSON([]byte(`{"status":"OK","data":[{"cve":"CVE-2021-44228","epss":"0.999990000","percentile":"1.000000000","date":"2026-10-30"}]}`), map[string]epssEntry{})
	check("FIRST API JSON", "1 2026-10-30", fmt.Sprintf("%d %s", n, date), err == nil && n == 1 && date == "2026-10-30")
	pts, err := parseHistory([]byte(`{"data":[{"cve":"CVE-1","epss":"0.3","percentile":"0.9","date":"2026-10-30","time-series":[{"epss":"0.1","percentile":"0.8","date":"2026-10-28"},{"epss":"0.2","percentile":"0.85","date":"2026-10-29"}]}]}`))
	check("time-series parse (sorted)", "3 pts 0.1→0.3", fmt.Sprintf("%d pts", len(pts)), err == nil && len(pts) == 3 && pts[0].EPSS == 0.1 && pts[2].EPSS == 0.3)
	km, ver, err := loadKEVJSON([]byte(`{"catalogVersion":"2026.10.30","vulnerabilities":[{"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2","dateAdded":"2021-12-10","dueDate":"2021-12-24","knownRansomwareCampaignUse":"Known"}]}`))
	check("KEV JSON loader", "1 ransomware", fmt.Sprintf("%d %v %s", len(km), km["CVE-2021-44228"].Ransomware, ver), err == nil && len(km) == 1 && km["CVE-2021-44228"].Ransomware)
	// exposure maths: p = 0.5 and 0.5 → expected 1.0, P(any) 0.75
	ex := computeExposure([]priorityRow{{Known: true, EPSS: 0.5, Bucket: BucketActNow}, {Known: true, EPSS: 0.5, Bucket: BucketActNow}})
	check("exposure Σp / P(any)", "1.00 / 75%", fmt.Sprintf("%.2f / %.0f%%", ex.Expected, ex.PAny*100), math.Abs(ex.Expected-1) < 1e-9 && math.Abs(ex.PAny-0.75) < 1e-9)
	// embedded data sanity
	check("embedded KEV snapshot", "≥1000 entries", strconv.Itoa(len(kevSnapshot)), len(kevSnapshot) >= 1000 && len(kevDB) == len(kevSnapshot))
	selfTestExtras(check)
	table([]string{"CASE", "EXPECT", "GOT", "RESULT"}, rows)
	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("self-test: %d/%d passed", total, total))
	} else {
		errMsg(fmt.Sprintf("self-test: %d/%d FAILED", fail, total))
	}
	return fail
}

// selfTestExtras covers SBOM parsing, VEX, asset context, diff and HTML.
func selfTestExtras(check func(name, expect, got string, ok bool)) {
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"bom-ref":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1","group":"org.apache.logging.log4j","name":"log4j-core","version":"2.14.1"},{"bom-ref":"c2","name":"openssl","version":"1.0.1f"}],
"vulnerabilities":[{"id":"CVE-2021-44228","ratings":[{"score":10.0,"method":"CVSSv31"}],"affects":[{"ref":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]},
{"id":"GHSA-jfh8-c2jp-5v3q","references":[{"id":"CVE-2021-45046"}],"affects":[{"ref":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}]},
{"id":"CVE-2014-0160","ratings":[{"score":7.5,"method":"CVSSv3"}],"affects":[{"ref":"c2"}],"analysis":{"state":"not_affected","justification":"code_not_reachable"}}]}`
	in, kind, ok := extractSBOM([]byte(cdx))
	m := map[string]cveInput{}
	for _, c := range in {
		m[c.CVE] = c
	}
	l4 := m["CVE-2021-44228"]
	check("CycloneDX vulns + components", "3 · log4j-core · 10", fmt.Sprintf("%d %s", len(in), kind),
		ok && len(in) == 3 && l4.CVSS == 10 && len(l4.Comps) == 1 && l4.Comps[0] == "org.apache.logging.log4j/log4j-core@2.14.1" &&
			m["CVE-2021-45046"].CVE != "")
	rows := prioritize(in, "priority")
	ex := computeExposure(rows)
	last := rows[len(rows)-1]
	check("VEX not_affected excluded", "closed, sorted last", fmt.Sprintf("%s vex=%d", last.CVE, ex.VEXClosed),
		last.CVE == "CVE-2014-0160" && ex.VEXClosed == 1 && ex.Total == 3)
	spdx := `{"spdxVersion":"SPDX-2.3","packages":[{"name":"openssl","versionInfo":"3.0.1","externalRefs":[{"referenceCategory":"SECURITY","referenceType":"advisory","referenceLocator":"https://nvd.nist.gov/vuln/detail/CVE-2022-3602"}]},{"name":"zlib","versionInfo":"1.2.11"}]}`
	in, _, ok = extractSBOM([]byte(spdx))
	check("SPDX externalRefs", "CVE-2022-3602 → openssl", fmt.Sprint(in), ok && len(in) == 1 && in[0].Comps[0] == "openssl@3.0.1")
	tj, _ := extractJSON([]byte(`{"Results":[{"Target":"app:1.2","Vulnerabilities":[{"VulnerabilityID":"CVE-2021-44228","PkgName":"log4j-core","InstalledVersion":"2.14.1"}]}]}`))
	check("Trivy package + target", "log4j-core@2.14.1, app:1.2", fmt.Sprint(tj), len(tj) == 1 && len(tj[0].Comps) == 1 &&
		tj[0].Comps[0] == "log4j-core@2.14.1" && len(tj[0].Tokens) == 1 && tj[0].Tokens[0] == "app:1.2")

	nx, ok := extractXML([]byte(`<NessusClientData_v2><Report><ReportHost name="web-01"><ReportItem><cve>CVE-2021-44228</cve><cve>CVE-2021-45046</cve><cvss3_base_score>10.0</cvss3_base_score><cvss_base_score>9.3</cvss_base_score></ReportItem></ReportHost></Report></NessusClientData_v2>`))
	check("Nessus XML", "2 CVEs · 10 · web-01", fmt.Sprintf("%d", len(nx)), ok && len(nx) == 2 && nx[0].CVSS == 10 && nx[0].Comps[0] == "web-01")
	acceptedCVEs = map[string]acceptEntry{"CVE-2021-44228": {CVE: "CVE-2021-44228", Reason: "test"}}
	ax := computeExposure(prioritize(nx, "priority"))
	acceptedCVEs = nil
	check("accepted CVE leaves exposure", "1 accepted", fmt.Sprintf("%d accepted", ax.Accepted), ax.Accepted == 1 && ax.KEV == 1)

	// asset context: a deferred CVE on a critical internet host moves up 2
	saved := assetRules
	defer func() { assetRules = saved }()
	var err error
	assetRules, err = parseAssets("pattern,criticality,exposure\nweb-*, critical, internet\nlab-*, low, isolated\nlog4j-core, high, internet\n")
	r := priorityRow{CVE: "CVE-X", Known: true, EPSS: 0.002, Percentile: 0.3, tokens: []string{"web-01"}, CVSS: 5, Risk: 0.01}
	r.Bucket, r.Reason = pol.bucket(r.EPSS, r.Percentile, true, false)
	applyAsset(&r)
	check("asset: critical+internet", "deferred → urgent", r.Bucket+" "+r.Asset, err == nil && r.Bucket == BucketUrgent && r.AssetAdj == 2)
	r = priorityRow{CVE: "CVE-Y", Known: true, EPSS: 0.2, KEV: true, tokens: []string{"lab-7"}}
	r.Bucket, r.Reason = pol.bucket(r.EPSS, 0.9, true, true)
	applyAsset(&r)
	check("asset: KEV never demoted", "act-now", r.Bucket, r.Bucket == BucketActNow)
	r = priorityRow{CVE: "CVE-Z", Known: true, EPSS: 0.2, Components: []string{"log4j-core@2.14.1"}}
	r.Bucket, r.Reason = pol.bucket(r.EPSS, 0.9, true, false)
	applyAsset(&r)
	check("asset: component bare name", "urgent → act-now", r.Bucket, r.Bucket == BucketActNow)
	_, err = parseAssets("web-*, vital")
	check("asset: reject bad criticality", "error", fmt.Sprint(err != nil), err != nil)
	assetRules = saved

	// diff
	old := []priorityRow{{CVE: "A", Bucket: BucketDeferred, EPSS: 0.001, Known: true}, {CVE: "B", Bucket: BucketScheduled, EPSS: 0.02, Known: true},
		{CVE: "C", Bucket: BucketUrgent, EPSS: 0.2, Known: true}, {CVE: "D", Bucket: BucketUrgent, EPSS: 0.3, Known: true}}
	nw := []priorityRow{{CVE: "A", Bucket: BucketActNow, EPSS: 0.6, Known: true}, {CVE: "B", Bucket: BucketActNow, EPSS: 0.02, Known: true, KEV: true},
		{CVE: "C", Bucket: BucketUrgent, EPSS: 0.2, Known: true}, {CVE: "E", Bucket: BucketScheduled, EPSS: 0.03, Known: true}}
	d := diffScans(old, nw, "old", "new")
	var got []string
	for _, x := range d.Rows {
		got = append(got, x.CVE+":"+x.Change)
	}
	g := strings.Join(got, " ")
	check("diff categories", "B:kev A:esc E:new D:fixed", g, g == "B:newly-kev E:new A:escalated D:fixed" && diffAlarming(d))

	// HTML report is self-contained and escaped
	rep := buildReport(`<x>&"`, prioritize([]cveInput{{CVE: "CVE-2021-44228", CVSS: 10, Comps: []string{"<script>"}}}, "priority"))
	h := exportHTML(rep)
	check("HTML self-contained + escaped", "no src=/href=http(s) assets", fmt.Sprintf("%d bytes", len(h)),
		strings.Contains(h, "&lt;script&gt;") && !strings.Contains(h, "<script>\"") && !strings.Contains(h, "src=") &&
			!strings.Contains(h, "<link") && strings.Contains(h, "&lt;x&gt;"))
}
