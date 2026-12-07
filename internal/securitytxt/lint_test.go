// SPDX-License-Identifier: Apache-2.0

package securitytxt

import (
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

const (
	fetchedURL = "https://acme.example/.well-known/security.txt"
	plainUTF8  = "text/plain; charset=utf-8"
	valid      = "# Acme\nContact: mailto:security@acme.example\nContact: https://acme.example/security\nContact: tel:+1-555-0100\n" +
		"Expires: 2027-06-01T00:00:00Z\nPreferred-Languages: en, fr\nCanonical: " + fetchedURL + "\n"
)

func hasKey(r Report, key string) bool {
	for _, f := range r.Findings {
		if f.Key == key {
			return true
		}
	}
	return false
}

func TestLintAcceptsAValidFile(t *testing.T) {
	r := Lint([]byte(valid), fetchedURL, plainUTF8, now)
	if len(r.Findings) != 0 {
		t.Errorf("findings %+v", r.Findings)
	}
	if len(r.Fields) != 6 || r.Fields[0] != (Field{Name: "Contact", Value: "mailto:security@acme.example", Line: 2}) || !r.Has("contact") || r.Has("Policy") {
		t.Errorf("fields %+v", r.Fields)
	}
}

func TestLintRules(t *testing.T) {
	for _, c := range []struct {
		name, body, contentType string
		level, key, field       string
		line                    int
	}{
		{"html", "  \n<!DOCTYPE html><p>Contact: mailto:a@b.example</p>", plainUTF8, LevelError, "html", "", 0},
		{"no contact", "Expires: 2027-06-01T00:00:00Z\n", plainUTF8, LevelError, "contact.missing", "Contact", 0},
		{"http contact", valid + "Contact: http://acme.example/sec\n", plainUTF8, LevelError, "contact.http", "Contact", 8},
		{"contact without a scheme", valid + "Contact: security@acme.example\n", plainUTF8, LevelError, "contact.scheme", "Contact", 8},
		{"other contact scheme", valid + "Contact: xmpp:security@acme.example\n", plainUTF8, LevelWarning, "contact.other", "Contact", 8},
		{"no expires", "Contact: mailto:a@acme.example\n", plainUTF8, LevelError, "expires.missing", "Expires", 0},
		{"two expires", valid + "Expires: 2027-06-02T00:00:00Z\n", plainUTF8, LevelError, "expires.many", "Expires", 8},
		{"expires not rfc 3339", strings.Replace(valid, "2027-06-01T00:00:00Z", "Tue, 1 Jun 2027 00:00:00 GMT", 1), plainUTF8, LevelError, "expires.format", "Expires", 5},
		{"expired", strings.Replace(valid, "2027-06-01", "2026-12-01", 1), plainUTF8, LevelError, "expires.past", "Expires", 5},
		{"expires far ahead", strings.Replace(valid, "2027-06-01", "2028-01-01", 1), plainUTF8, LevelWarning, "expires.far", "Expires", 5},
		{"two languages fields", valid + "Preferred-Languages: de\n", plainUTF8, LevelError, "languages.many", "Preferred-Languages", 8},
		{"canonical elsewhere", strings.Replace(valid, fetchedURL, "https://other.example/.well-known/security.txt", 1), plainUTF8, LevelWarning, "canonical.other", "Canonical", 0},
		{"policy noted", valid + "Policy: https://acme.example/policy\n", plainUTF8, LevelNote, "present", "Policy", 8},
		{"encryption noted", valid + "Encryption: openpgp4fpr:5f2de5521c63a801ab59ccb603d49de44b29100f\n", plainUTF8, LevelNote, "present", "Encryption", 8},
		{"acknowledgments noted", valid + "Acknowledgments: https://acme.example/thanks\n", plainUTF8, LevelNote, "present", "Acknowledgments", 8},
		{"hiring noted", valid + "Hiring: https://acme.example/jobs\n", plainUTF8, LevelNote, "present", "Hiring", 8},
		{"csaf noted", valid + "CSAF: https://acme.example/.well-known/csaf/provider-metadata.json\n", plainUTF8, LevelNote, "present", "CSAF", 8},
		{"http policy", valid + "Policy: http://acme.example/policy\n", plainUTF8, LevelError, "https", "Policy", 8},
		{"http canonical", valid + "Canonical: http://acme.example/.well-known/security.txt\n", plainUTF8, LevelError, "https", "Canonical", 8},
		{"ftp encryption", valid + "Encryption: ftp://acme.example/key.asc\n", plainUTF8, LevelError, "https", "Encryption", 8},
		{"signed", "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + valid + "-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n", plainUTF8, LevelNote, "signed", "", 0},
		{"html content type", valid, "text/html; charset=utf-8", LevelWarning, "content_type", "", 0},
		{"no content type", valid, "", LevelWarning, "content_type", "", 0},
		{"latin-1", valid, "text/plain; charset=iso-8859-1", LevelWarning, "charset", "", 0},
		{"no charset", valid, "text/plain", LevelWarning, "charset", "", 0},
		{"unknown field", valid + "Foo: bar\n", plainUTF8, LevelNote, "unknown", "Foo", 8},
		{"not a field", valid + "just words\n", plainUTF8, LevelError, "syntax", "", 8},
	} {
		r := Lint([]byte(c.body), fetchedURL, c.contentType, now)
		want := Finding{Level: c.level, Key: c.key, Field: c.field, Line: c.line}
		found := false
		for _, f := range r.Findings {
			found = found || f == want
		}
		if !found {
			t.Errorf("%s: no %+v in %+v", c.name, want, r.Findings)
		}
		if c.key == "html" && len(r.Findings) != 1 {
			t.Errorf("html: read on after the error: %+v", r.Findings)
		}
	}
}

func TestLintReadsNamesInAnyCaseAndCRLF(t *testing.T) {
	body := strings.NewReplacer("Contact:", "contact:", "Expires:", "EXPIRES:", "Canonical:", "canonical:", "\n", "\r\n").Replace(valid)
	if r := Lint([]byte(body), fetchedURL, plainUTF8, now); len(r.Findings) != 0 || len(r.Fields) != 6 || r.Fields[5].Value != fetchedURL {
		t.Errorf("findings %+v, fields %+v", r.Findings, r.Fields)
	}
}

func TestLintReadsTheSignedContent(t *testing.T) {
	body := "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n" + valid + "- # dash escaped comment\n-----BEGIN PGP SIGNATURE-----\n\niQ\n-----END PGP SIGNATURE-----\n"
	r := Lint([]byte(body), fetchedURL, plainUTF8, now)
	if len(r.Findings) != 1 || r.Findings[0].Key != "signed" || len(r.Fields) != 6 || r.Fields[0].Line != 5 {
		t.Errorf("findings %+v, fields %+v", r.Findings, r.Fields)
	}
}

func TestReportCounts(t *testing.T) {
	r := Lint([]byte("Foo: bar\nExpires: 2028-01-01T00:00:00Z\n"), fetchedURL, "text/html", now)
	if r.Count(LevelError) != 1 || r.Count(LevelWarning) != 2 || r.Count(LevelNote) != 1 {
		t.Errorf("findings %+v", r.Findings)
	}
}
