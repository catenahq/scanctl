// SPDX-License-Identifier: Apache-2.0

package securitytxt

import (
	"strings"
	"testing"
)

// The inputs below make Lint and Check produce every finding key.
func TestEveryFindingKeyHasBothTexts(t *testing.T) {
	bodies := []string{
		"<html>",
		"-----BEGIN PGP SIGNED MESSAGE-----\n\nFoo: x\njust words\n-----BEGIN PGP SIGNATURE-----\n",
		"Contact: http://a.example\nContact: a@b.example\nContact: xmpp:a@b.example\nExpires: x\nExpires: 2020-01-01T00:00:00Z\n" +
			"Preferred-Languages: en\nPreferred-Languages: fr\nCanonical: https://x.example/\nPolicy: http://a.example\n",
		"Expires: 2099-01-01T00:00:00Z\nPolicy: https://a.example\n",
	}
	seen := map[string]bool{}
	for _, b := range bodies {
		for _, f := range Lint([]byte(b), fetchedURL, "text/html", now).Findings {
			seen[f.Key] = true
		}
	}
	for _, f := range Lint([]byte(valid), fetchedURL, "text/plain", now).Findings {
		seen[f.Key] = true
	}
	for _, f := range Check("other.example", Fetched{URL: fetchedURL, Body: []byte("Contact: tel:1\n"), Truncated: true}, now).Findings {
		seen[f.Key] = true
	}
	for key := range texts["en"] {
		if !seen[key] {
			t.Errorf("no input produces the finding %q", key)
		}
	}
	for key := range seen {
		for _, lang := range []string{"en", "fr"} {
			if Text(lang, key) == "" {
				t.Errorf("no %s text for %q", lang, key)
			}
		}
	}
	for key := range texts["fr"] {
		if texts["en"][key] == "" {
			t.Errorf("en is missing %q", key)
		}
	}
	for key := range texts["en"] {
		if texts["fr"][key] == "" {
			t.Errorf("fr is missing %q", key)
		}
	}
}

func TestTextAndDescribe(t *testing.T) {
	if got := Text("fr", "expires.past"); got != "La date Expires est passée : le fichier est périmé." {
		t.Errorf("fr = %q", got)
	}
	if got := Text("de", "expires.past"); got != Text("en", "expires.past") {
		t.Errorf("another language reads as English: %q", got)
	}
	if Text("en", "nothing") != "" {
		t.Error("an unknown key has no text")
	}
	if got := Describe("en", Finding{Key: "https", Field: "Policy"}); !strings.HasPrefix(got, "The Policy value") {
		t.Errorf("describe = %q", got)
	}
	if got := Describe("fr", Finding{Key: "unknown", Field: "Foo"}); !strings.HasPrefix(got, "Foo n'est pas") {
		t.Errorf("describe = %q", got)
	}
}
