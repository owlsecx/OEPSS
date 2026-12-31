<h1 align="center">🦉 OEPSS</h1>

<p align="center"><b>EPSS Exploit Prioritizer</b><br/>
FIRST EPSS · CISA KEV · CVSS · SLA Buckets · Exposure · History · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OEPSS/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use for vulnerability triage on assets you own or are
> authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OEPSS is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OEPSS is an offline-first **exploit prioritizer** written in Go. It takes any input
that mentions CVE ids — plain lists, `CVE,cvss` CSVs, Trivy / Grype / Nessus
exports, CycloneDX / SPDX SBOMs (with VEX), advisories — and ranks them by real-world
exploit likelihood using **FIRST EPSS** scores, **CISA KEV** known-exploited status
and CVSS, sorting each CVE into actionable SLA buckets (act-now / urgent / scheduled).
It ships with embedded EPSS and KEV snapshots so it works with no network at all, and
can optionally refresh them from the live FIRST EPSS and CISA KEV feeds. It adds asset context,
exposure weighting, distribution and trend views, threshold tuning against KEV, and
scan-to-scan diffs. Reports export as `txt`, Markdown, JSON, CSV, SARIF or HTML.

---

## 💭 Why I built this

A scanner that hands you 4,000 "critical" CVEs is not helping you — almost none of
them will ever be exploited, and the few that matter are buried. EPSS and CISA KEV
answer the real question, *which of these is actually being exploited in the wild?*,
but wiring them into a triage workflow is fiddly and usually online-only. I wanted a
single static binary that eats any scanner's output, ranks it by exploit likelihood,
sorts it into SLA buckets I can act on — and does it offline, from embedded data,
when I have no network. That is OEPSS.

— Khaled.s.Haddad

---

## ✨ Features

- **EPSS + KEV + CVSS prioritisation** — combines FIRST EPSS probability and
  percentile, CISA KEV known-exploited status and CVSS into one ranked list
- **SLA buckets** — act-now / urgent / scheduled / deferred, driven by a tunable policy
- **Reads anything with CVEs** — plain lists, `CVE,cvss` CSVs, Trivy / Grype JSON, Nessus
  `.nessus` and CSV, CycloneDX JSON and XML (with VEX), SPDX JSON, advisories, or stdin
- **Accepted CVEs** — a list with a reason and an end date; they stay visible but leave the
  exposure figures and the exit code until they expire
- **Offline-first** — embedded EPSS and CISA KEV snapshots; `--offline` forces them,
  `--fetch` (FIRST EPSS API) and `--update` (daily EPSS file + CISA KEV) go online
  only when you ask
- **Asset context** — weight CVEs by host / image / package criticality and exposure
  (isolated / internal / internet), moving buckets up or down
- **Analysis views** — EPSS distribution, biggest movers (trend), 30-day history, and
  threshold tuning (coverage / efficiency against KEV)
- **Scan diffs** — compare two scans: new, fixed, escalated, newly-KEV and EPSS movers
- **Reports** as `txt`, `md`, `json`, `csv`, `sarif` or `html`
- **Interactive menu** with an in-app help page, a demo and a self-test
- Standard library only — no third-party modules, a single static binary

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)
- Network only for the optional `--fetch`, `--update` and `--history` lookups

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OEPSS` from the
[v2.0.0 release](https://github.com/owlsecx/OEPSS/releases/tag/v2.0.0):

```bash
chmod +x OEPSS
./OEPSS
```

**From source:**

```bash
git clone https://github.com/owlsecx/OEPSS.git
cd OEPSS
go build -o OEPSS .
./OEPSS
# or install it into your Go bin directory:
go install github.com/owlsecx/OEPSS@latest
```

---

## 🚀 Usage

Run `OEPSS` with no arguments for the interactive menu, or feed it CVEs. It works
fully offline from embedded data unless you pass `--fetch`, `--update` or `--history`:

```bash
# prioritise a scanner export
OEPSS trivy-report.json

# score a quick list of CVEs
OEPSS --cve CVE-2021-44228,CVE-2023-23397

# prioritise an SBOM and write HTML
OEPSS sbom.cdx.json --format html --output triage.html

# add asset context (criticality + exposure)
OEPSS grype.json --assets assets.txt

# a Nessus export, without the CVEs you decided to live with
OEPSS scan.nessus --accept accepted.json --format html --output report.html

# compare today's scan against a saved one
OEPSS today.json --diff last-week.json

# download today's EPSS scores and the CISA KEV catalog, then score from that cache
OEPSS --update
OEPSS scan.json

# see it work on a synthetic scanner export
OEPSS --demo
```

Run `OEPSS --help` for every flag.

`accepted.json` is a list; `expires` is the last valid day and may be left out:

```json
[{"cve": "CVE-2024-1234", "reason": "not reachable, WAF rule 12", "expires": "2027-03-31"}]
```

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and usage
ui.go          terminal colours, banner, prompts, tables and sparklines
report.go      finding model, report assembly and txt/md/json/csv/sarif export
policy.go      SLA buckets, bucket severity and policy parsing
epssdata.go    embedded FIRST EPSS snapshot and lookup index
epss.go        EPSS CSV / JSON / gzip loading
kevdata.go     embedded CISA KEV snapshot and loaders
fetch.go       live FIRST EPSS API fetch, history and on-disk cache
input.go       CVE extraction from lists, CSV, JSON and scanner output
prioritize.go  scoring, sorting, exposure, distribution, trend and tuning
xmlinput.go    Nessus and CycloneDX XML
accept.go      accepted CVEs with an end date
sbom.go        CycloneDX / SPDX SBOM (and VEX) extraction
assets.go      asset context rules and bucket adjustment
diff.go        scan-to-scan comparison
html.go        HTML report export
tui.go         interactive menu and screens
help.go        in-app help pages
selftest.go    synthetic demo input and engine self-tests
```

---

## 🔍 Transparency

OEPSS is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It works entirely offline from embedded EPSS and KEV snapshots; it only reaches the
network when you explicitly ask (`--fetch`, `--update`, `--history`, or the same menu
options), and then only to the addresses you can see in the code: the FIRST EPSS API,
the daily EPSS file (epss.empiricalsecurity.com) and the CISA KEV catalog. Verify it yourself — read `prioritize.go` and
`fetch.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OEPSS/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
