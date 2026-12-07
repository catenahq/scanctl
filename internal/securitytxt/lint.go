// SPDX-License-Identifier: Apache-2.0

package securitytxt

import (
	"bytes"
	"mime"
	"net/url"
	"strings"
	"time"
)

// The levels of a finding.
const (
	LevelError   = "error"
	LevelWarning = "warning"
	LevelNote    = "note"
)

// Finding is one thing Lint found: its level, the key of its text, the field it is about and the line it is on (0 for
// the file as a whole).
type Finding struct {
	Level string `json:"level"`
	Key   string `json:"key"`
	Field string `json:"field,omitempty"`
	Line  int    `json:"line,omitempty"`
}

// Field is one field of the file as written: its name, its value and its line.
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Line  int    `json:"line"`
}

// Report is what Lint found and the fields it read.
type Report struct {
	Findings []Finding `json:"findings"`
	Fields   []Field   `json:"fields"`
}

// Count is the number of findings of a level.
func (r Report) Count(level string) int {
	n := 0
	for _, f := range r.Findings {
		if f.Level == level {
			n++
		}
	}
	return n
}

// Has reports whether the file has a field of the name, in any letter case.
func (r Report) Has(name string) bool {
	for _, f := range r.Fields {
		if strings.EqualFold(f.Name, name) {
			return true
		}
	}
	return false
}

func (r *Report) add(level, key, field string, line int) {
	r.Findings = append(r.Findings, Finding{Level: level, Key: key, Field: field, Line: line})
}

const (
	signedStart    = "-----BEGIN PGP SIGNED MESSAGE-----"
	signatureStart = "-----BEGIN PGP SIGNATURE-----"
)

// known are the fields of RFC 9116 and the CSAF field (CSAF 2.0 section 7.1.8), by their lower-case name.
var known = map[string]bool{
	"contact": true, "expires": true, "preferred-languages": true, "canonical": true, "policy": true,
	"encryption": true, "acknowledgments": true, "hiring": true, "csaf": true,
}

type line struct {
	n    int
	text string
}

// content returns the lines to read: every line, or, in a file signed with OpenPGP cleartext signatures, the signed
// lines without their dash escapes. Line ends may be LF or CRLF.
func content(body []byte) (lines []line, signed bool) {
	all := strings.Split(string(body), "\n")
	for i, l := range all {
		all[i] = strings.TrimSuffix(l, "\r")
	}
	start := 0
	for start < len(all) && strings.TrimSpace(all[start]) == "" {
		start++
	}
	if start == len(all) || strings.TrimSpace(all[start]) != signedStart {
		for i, l := range all {
			lines = append(lines, line{i + 1, l})
		}
		return lines, false
	}
	i := start + 1
	for i < len(all) && all[i] != "" {
		i++
	}
	for i++; i < len(all) && all[i] != signatureStart; i++ {
		lines = append(lines, line{i + 1, strings.TrimPrefix(all[i], "- ")})
	}
	return lines, true
}

// scheme is the lower-case scheme of an address, "" when it has none or an https address has no host.
func scheme(v string) string {
	u, err := url.Parse(v)
	if err != nil {
		return ""
	}
	s := strings.ToLower(u.Scheme)
	if s == "https" && u.Host == "" {
		return ""
	}
	return s
}

// Lint checks a security.txt against RFC 9116: the fields it must have once (Contact at least once, Expires exactly once,
// Preferred-Languages at most once), the schemes of the addresses, the Expires date against now, a Canonical field
// that names fetchedURL, and the Content-Type. A body that looks like HTML is an error and nothing more is read. Field
// names are read in any letter case; lines starting with # are comments.
func Lint(body []byte, fetchedURL, contentType string, now time.Time) Report {
	r := Report{Findings: []Finding{}, Fields: []Field{}}
	if t := bytes.TrimLeft(body, " \t\r\n"); len(t) > 0 && t[0] == '<' {
		r.add(LevelError, "html", "", 0)
		return r
	}
	lines, signed := content(body)
	if signed {
		r.add(LevelNote, "signed", "", 0)
	}
	if mt, params, err := mime.ParseMediaType(contentType); err != nil || mt != "text/plain" {
		r.add(LevelWarning, "content_type", "", 0)
	} else if cs, ok := params["charset"]; !ok || !strings.EqualFold(cs, "utf-8") {
		r.add(LevelWarning, "charset", "", 0)
	}
	count := map[string]int{}
	canonical, canonicalOK := false, false
	for _, l := range lines {
		text := strings.TrimSpace(l.text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		name, value, ok := strings.Cut(text, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			r.add(LevelError, "syntax", "", l.n)
			continue
		}
		r.Fields = append(r.Fields, Field{Name: name, Value: value, Line: l.n})
		key := strings.ToLower(name)
		if !known[key] {
			r.add(LevelNote, "unknown", name, l.n)
			continue
		}
		count[key]++
		switch key {
		case "contact":
			// RFC 9116 section 2.5.3: any URI, web addresses in https only.
			switch s := scheme(value); {
			case s == "http":
				r.add(LevelError, "contact.http", name, l.n)
			case s == "":
				r.add(LevelError, "contact.scheme", name, l.n)
			case s != "https" && s != "mailto" && s != "tel":
				r.add(LevelWarning, "contact.other", name, l.n)
			}
		case "expires":
			if count[key] > 1 {
				r.add(LevelError, "expires.many", name, l.n)
			}
			switch t, err := time.Parse(time.RFC3339, value); {
			case err != nil:
				r.add(LevelError, "expires.format", name, l.n)
			case t.Before(now):
				r.add(LevelError, "expires.past", name, l.n)
			case t.After(now.AddDate(1, 0, 0)):
				r.add(LevelWarning, "expires.far", name, l.n)
			}
		case "preferred-languages":
			if count[key] > 1 {
				r.add(LevelError, "languages.many", name, l.n)
			}
		default:
			if key == "canonical" {
				canonical = true
				canonicalOK = canonicalOK || value == fetchedURL
			} else {
				r.add(LevelNote, "present", name, l.n)
			}
			if s := scheme(value); s != "https" && !(key == "encryption" && (s == "dns" || s == "openpgp4fpr")) {
				r.add(LevelError, "https", name, l.n)
			}
		}
	}
	if count["contact"] == 0 {
		r.add(LevelError, "contact.missing", "Contact", 0)
	}
	if count["expires"] == 0 {
		r.add(LevelError, "expires.missing", "Expires", 0)
	}
	if canonical && !canonicalOK && fetchedURL != "" {
		r.add(LevelWarning, "canonical.other", "Canonical", 0)
	}
	return r
}

// Check is Lint of a file fetched for a domain, with a note when the file comes from another host or port (after
// redirects) and a warning when the file is longer than MaxBody bytes and only its start is read.
func Check(domain string, f Fetched, now time.Time) Report {
	r := Lint(f.Body, f.URL, f.ContentType, now)
	if u, err := url.Parse(f.URL); err == nil && !strings.EqualFold(strings.TrimSuffix(u.Host, ":443"), strings.TrimSuffix(domain, ":443")) {
		r.add(LevelNote, "other_host", "", 0)
	}
	if f.Truncated {
		r.add(LevelWarning, "truncated", "", 0)
	}
	return r
}
