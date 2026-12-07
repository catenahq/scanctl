// SPDX-License-Identifier: Apache-2.0

package cra

import (
	"bytes"
	"strings"
	"testing"

	"github.com/catenahq/scanctl/internal/sbom"
)

func sampleReport(lang string) *Report {
	epss := 0.9712
	return &Report{
		Format:         "cyclonedx",
		ProductName:    "acme-app",
		ProductVersion: "2.3.1",
		ComponentCount: 4,
		Quality:        Quality{NoVersion: 1, NoPURL: 2, NoSupplier: 3, Unchecked: 2, Tool: "syft 1.18.0"},
		KEVKnown:       true,
		KEVAsOf:        "2026-12-01",
		EUVDKnown:      true,
		EUVDAsOf:       "2026-12-02",
		ExploitedCount: 1,
		Findings: []Finding{
			{ID: "GHSA-aaaa", Aliases: []string{"CVE-2021-23337", "CVE-2020-8203"}, Summary: "Command *injection*", Severity: "HIGH",
				Fixed: []string{"4.17.21"}, Component: sbom.Component{Name: "lodash", Version: "4.17.20"}, Exploited: true, EPSS: &epss},
			{ID: "GHSA-bbbb", Severity: "moderate", Component: sbom.Component{Name: "other", Version: "1.0.0"}},
		},
		Matchers: []Matcher{{Name: "osv", Ran: true}, {Name: "grype", Reason: "the binary is not installed"}},
		SecurityPolicies: []SecurityPolicy{{
			URL: "https://example.com/.well-known/security.txt", Found: true, Linted: true,
			Findings: []PolicyFinding{{Level: "warning", Text: "The Expires field is missing."}},
		}},
		Checklist: ChecklistIn(lang),
	}
}

func TestMarkdownGolden(t *testing.T) {
	for _, lang := range []string{"en", "fr"} {
		var b bytes.Buffer
		Markdown(&b, sampleReport(lang), lang, "Gap check", "Closing line.")
		golden(t, "report."+lang+".md", b.Bytes())
	}
}

func TestMarkdownEmptyReport(t *testing.T) {
	for lang, want := range map[string]string{
		"en": "None found, but the KEV and EUVD lists could not be fetched",
		"fr": "Aucune trouvée, mais la récupération des listes KEV et EUVD a échoué",
	} {
		var b bytes.Buffer
		Markdown(&b, &Report{Checklist: ChecklistIn(lang)}, lang, "T", "")
		out := b.String()
		if !strings.Contains(out, want) {
			t.Errorf("%s: a failed list is not said to be unknown:\n%s", lang, out)
		}
		if strings.Contains(out, "Security policy") || strings.Contains(out, "Politique de sécurité") {
			t.Errorf("%s: a policy section without a policy", lang)
		}
		if !strings.Contains(out, text(lang, "legal")) || strings.HasSuffix(out, "\n\n") {
			t.Errorf("%s: legal line or ending wrong:\n%s", lang, out)
		}
	}
}

// An unknown list is said whenever it is unknown: exploited findings from the other list do not make it complete.
func TestMarkdownWarnsOfAnUnknownListBesideExploitedFindings(t *testing.T) {
	r := &Report{KEVKnown: true, Findings: []Finding{{ID: "CVE-1", Exploited: true}}}
	for lang, want := range map[string]string{
		"en": "Only part of the check ran: the EUVD list could not be fetched, so other findings may be exploited too.",
		"fr": "Vérification incomplète : la récupération de la liste EUVD a échoué",
	} {
		var b bytes.Buffer
		Markdown(&b, r, lang, "T", "")
		if !strings.Contains(b.String(), want) || !strings.Contains(b.String(), "**CVE-1**") {
			t.Errorf("%s:\n%s", lang, b.String())
		}
	}
}

// A checklist reason is printed under its item.
func TestMarkdownPrintsTheReasonOfAStatus(t *testing.T) {
	r := &Report{Checklist: []ChecklistItem{{Text: "Contact.", Source: "Art. 13(17)", Status: StatusPartlyFound, Reason: "Why."}}}
	var b bytes.Buffer
	Markdown(&b, r, "en", "T", "")
	if !strings.Contains(b.String(), "- **Partly found**: Contact. (Art. 13(17))\n  - Why.\n") {
		t.Errorf("\n%s", b.String())
	}
}

func TestMarkdownEscapesSBOMText(t *testing.T) {
	var b bytes.Buffer
	r := &Report{ProductName: "x](http://evil)<b>", Findings: []Finding{{ID: "A\nB", Exploited: true}}}
	Markdown(&b, r, "en", "T", "")
	out := b.String()
	if strings.Contains(out, "<b>") || strings.Contains(out, "x](http") || strings.Contains(out, "A\nB") {
		t.Errorf("SBOM text is not escaped:\n%s", out)
	}
}

func TestMarkdownCapsExploitedList(t *testing.T) {
	r := &Report{KEVKnown: true, EUVDKnown: true}
	for i := 0; i < maxListed+3; i++ {
		r.Findings = append(r.Findings, Finding{ID: "X", Exploited: true})
	}
	var b bytes.Buffer
	Markdown(&b, r, "fr", "T", "")
	if !strings.Contains(b.String(), "- et 3 autres.") {
		t.Errorf("no cap line:\n%s", b.String())
	}
}

func TestMarkdownTextsCoverBothLanguages(t *testing.T) {
	for key := range markdownTexts["en"] {
		if markdownTexts["fr"][key] == "" {
			t.Errorf("fr is missing %q", key)
		}
	}
	for key := range markdownTexts["fr"] {
		if markdownTexts["en"][key] == "" {
			t.Errorf("en is missing %q", key)
		}
	}
}
