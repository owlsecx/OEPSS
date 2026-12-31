package main

import (
	"bytes"
	"encoding/xml"
	"io"
	"strconv"
	"strings"
)

// ====================================================================
//  XML INPUT: Nessus (.nessus) and CycloneDX XML
// ====================================================================

type xmlNode struct {
	Name string
	Attr map[string]string
	Text string
	Kids []*xmlNode
}

func (n *xmlNode) child(name string) *xmlNode {
	if n != nil {
		for _, k := range n.Kids {
			if k.Name == name {
				return k
			}
		}
	}
	return nil
}

func (n *xmlNode) all(name string) []*xmlNode {
	var out []*xmlNode
	if n != nil {
		for _, k := range n.Kids {
			if k.Name == name {
				out = append(out, k)
			}
		}
	}
	return out
}

func (n *xmlNode) text(name string) string {
	if k := n.child(name); k != nil {
		return strings.TrimSpace(k.Text)
	}
	return ""
}

func newXMLDecoder(data []byte) *xml.Decoder {
	dec := xml.NewDecoder(bytes.NewReader(data))
	// older scanners write ISO-8859-1; every byte is one character there
	dec.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
		raw, err := io.ReadAll(in)
		if err != nil || strings.EqualFold(label, "utf-8") {
			return bytes.NewReader(raw), err
		}
		runes := make([]rune, len(raw))
		for i, b := range raw {
			runes[i] = rune(b)
		}
		return strings.NewReader(string(runes)), nil
	}
	return dec
}

// readElement builds the tree below a start tag.
func readElement(dec *xml.Decoder, start xml.StartElement) (*xmlNode, error) {
	n := &xmlNode{Name: start.Name.Local, Attr: map[string]string{}}
	for _, a := range start.Attr {
		n.Attr[a.Name.Local] = a.Value
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return n, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			k, err := readElement(dec, t)
			n.Kids = append(n.Kids, k)
			if err != nil {
				return n, err
			}
		case xml.CharData:
			n.Text += string(t)
		case xml.EndElement:
			return n, nil
		}
	}
}

// extractXML understands Nessus exports and CycloneDX XML. ok is false for
// other or damaged XML, which is then searched as plain text.
func extractXML(data []byte) ([]cveInput, bool) {
	dec := newXMLDecoder(data)
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		start, isStart := tok.(xml.StartElement)
		if !isStart {
			continue
		}
		switch start.Name.Local {
		case "NessusClientData_v2":
			in, err := extractNessus(dec)
			return in, err == nil && len(in) > 0
		case "bom":
			root, err := readElement(dec, start)
			if err != nil {
				return nil, false
			}
			in := extractCycloneDX(cycloneDXDoc(root))
			return in, len(in) > 0
		}
		return nil, false
	}
}

// extractNessus reads one host at a time, so a large export stays small in memory.
func extractNessus(dec *xml.Decoder) ([]cveInput, error) {
	var out []cveInput
	idx := map[string]int{}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		start, isStart := tok.(xml.StartElement)
		if !isStart || start.Name.Local != "ReportHost" {
			continue
		}
		host, err := readElement(dec, start)
		if err != nil {
			return out, err
		}
		names := addUniq(nil, host.Attr["name"])
		for _, tag := range host.child("HostProperties").all("tag") {
			switch tag.Attr["name"] {
			case "host-ip", "host-fqdn", "netbios-name", "hostname":
				names = addUniq(names, strings.TrimSpace(tag.Text))
			}
		}
		for _, item := range host.all("ReportItem") {
			score := -1.0
			for _, key := range []string{"cvss4_base_score", "cvss3_base_score", "cvss_base_score"} {
				if f, err := strconv.ParseFloat(item.text(key), 64); err == nil && f >= 0 && f <= 10 {
					score = f
					break // the newest CVSS version wins
				}
			}
			var ids []string
			for _, c := range item.all("cve") {
				ids = addUniq(ids, normCVE(c.Text))
			}
			for _, c := range ids {
				i, seen := idx[c]
				if !seen {
					i = len(out)
					idx[c] = i
					out = append(out, cveInput{CVE: c, CVSS: -1})
				}
				out[i].Count++
				out[i].CVSS = max(out[i].CVSS, score)
				out[i].Comps = addUniq(out[i].Comps, host.Attr["name"])
				out[i].Tokens = addUniq(out[i].Tokens, names...)
			}
		}
	}
}

// cycloneDXDoc turns the XML form into the shape of the JSON form, so both
// are read by the same code.
func cycloneDXDoc(root *xmlNode) map[string]any {
	var component func(n *xmlNode) map[string]any
	components := func(n *xmlNode) []any {
		var out []any
		for _, c := range n.child("components").all("component") {
			out = append(out, component(c))
		}
		return out
	}
	component = func(n *xmlNode) map[string]any {
		return map[string]any{"bom-ref": n.Attr["bom-ref"], "group": n.text("group"), "name": n.text("name"),
			"version": n.text("version"), "components": components(n)}
	}
	doc := map[string]any{"bomFormat": "CycloneDX", "components": components(root)}
	if c := root.child("metadata").child("component"); c != nil {
		doc["metadata"] = map[string]any{"component": component(c)}
	}
	var vulns []any
	for _, v := range root.child("vulnerabilities").all("vulnerability") {
		m := map[string]any{"id": v.text("id")}
		var refs, ratings, affects []any
		for _, x := range v.child("references").all("reference") {
			refs = append(refs, map[string]any{"id": x.text("id")})
		}
		for _, x := range v.child("ratings").all("rating") {
			if f, err := strconv.ParseFloat(x.text("score"), 64); err == nil {
				ratings = append(ratings, map[string]any{"score": f, "method": x.text("method")})
			}
		}
		for _, x := range v.child("affects").all("target") {
			affects = append(affects, map[string]any{"ref": x.text("ref")})
		}
		m["references"], m["ratings"], m["affects"] = refs, ratings, affects
		if a := v.child("analysis"); a != nil {
			m["analysis"] = map[string]any{"state": a.text("state")}
		}
		vulns = append(vulns, m)
	}
	doc["vulnerabilities"] = vulns
	return doc
}
