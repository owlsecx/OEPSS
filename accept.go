package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// ====================================================================
//  ACCEPTED CVEs (--accept FILE)
// ====================================================================

// acceptEntry records the decision to live with one CVE for a while. It stays
// listed, but leaves the exposure figures and the exit code.
type acceptEntry struct {
	CVE     string `json:"cve"`
	Reason  string `json:"reason"`
	Expires string `json:"expires,omitempty"` // YYYY-MM-DD, last valid day
}

var acceptedCVEs = map[string]acceptEntry{}

// loadAccepted reads a JSON list and returns the entries that ran out.
func loadAccepted(path string) (n int, expired []string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, nil, err
	}
	var list []acceptEntry
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &list); err != nil {
		return 0, nil, fmt.Errorf("%s: expected a JSON list of {cve, reason, expires}: %w", path, err)
	}
	fresh, today := map[string]acceptEntry{}, time.Now().Format("2006-01-02")
	for i, e := range list {
		id := normCVE(e.CVE)
		if id == "" {
			return 0, nil, fmt.Errorf("%s: entry %d: %q is not a CVE id", path, i+1, e.CVE)
		}
		if strings.TrimSpace(e.Reason) == "" {
			return 0, nil, fmt.Errorf("%s: entry %d: %s needs a reason", path, i+1, id)
		}
		if e.Expires != "" {
			if _, err := time.Parse("2006-01-02", e.Expires); err != nil {
				return 0, nil, fmt.Errorf("%s: entry %d: expires must be YYYY-MM-DD", path, i+1)
			}
			if e.Expires < today {
				expired = append(expired, id+" ("+e.Expires+")")
				continue
			}
		}
		e.CVE = id
		fresh[id] = e
	}
	acceptedCVEs = fresh
	return len(fresh), expired, nil
}

func (e acceptEntry) String() string {
	if e.Expires != "" {
		return e.Reason + " (until " + e.Expires + ")"
	}
	return e.Reason
}

// closed: needs no action, because of VEX or because it was accepted.
func (r priorityRow) closed() bool { return vexClosed(r.VEX) || r.Accepted != "" }

// closedNote is the short mark beside the bucket of a closed row.
func (r priorityRow) closedNote() string {
	if vexClosed(r.VEX) {
		return "VEX " + r.VEX
	}
	if r.Accepted != "" {
		return "accepted"
	}
	return ""
}
