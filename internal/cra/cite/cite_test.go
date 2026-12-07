// SPDX-License-Identifier: Apache-2.0

package cite

import (
	"slices"
	"strings"
	"testing"
)

const cra = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/"

func TestParseLinksEachReferenceToItsAnchor(t *testing.T) {
	tests := []struct {
		src, lang string
		want      []Part
	}{
		{"CRA Art 14(2)(a)", "en", []Part{{"Art. 14(2)(a)", cra + "eng#014.002"}}},
		{"CRA Art 13(8), 13(19)", "fr", []Part{{"art. 13(8)", cra + "fra#013.008"}, {", ", ""}, {"13(19)", cra + "fra#013.019"}}},
		{"CRA Art 3(22), recital 15; judgment", "en", []Part{{"Art. 3(22)", cra + "eng#art_3"}, {", ", ""},
			{"recital 15", cra + "eng#rct_15"}, {"; judgment", ""}}},
		{"CRA Art 14(1) to 14(4), Art 16", "fr", []Part{{"art. 14(1)", cra + "fra#014.001"}, {" à ", ""},
			{"14(4)", cra + "fra#014.004"}, {", ", ""}, {"art. 16", cra + "fra#art_16"}}},
		{"CRA Art 13, 19", "en", []Part{{"Art. 13", cra + "eng#art_13"}, {", ", ""}, {"19", cra + "eng#art_19"}}},
		{"CRA recitals 11, 12; GUIDE 21, example 5", "fr", []Part{{"considérants 11", cra + "fra#rct_11"}, {", ", ""},
			{"12", cra + "fra#rct_12"}, {"; ", ""}, {"GUIDE 21, exemple 5", "https://eur-lex.europa.eu/eli/C/2026/6013/oj/fra"}}},
		{"CRA Annex I, Part II, points 7, 8; Art 13(9)", "fr", []Part{{"annexe I, partie II, points 7, 8", cra + "fra#anx_I"},
			{"; ", ""}, {"art. 13(9)", cra + "fra#013.009"}}},
		{"CRA Art 2(1); recital 9; GUIDE 28", "en", []Part{{"Art. 2(1)", cra + "eng#002.001"}, {"; ", ""},
			{"recital 9", cra + "eng#rct_9"}, {"; ", ""}, {"GUIDE 28", "https://eur-lex.europa.eu/eli/C/2026/6013/oj/eng"}}},
		{"DR Art 1; GUIDE 242", "en", []Part{{"DR Art. 1", "https://eur-lex.europa.eu/eli/reg_del/2025/1535/oj/eng"}, {"; ", ""},
			{"GUIDE 242", "https://eur-lex.europa.eu/eli/C/2026/6013/oj/eng"}}},
	}
	for _, tt := range tests {
		if got := Parse(tt.src, tt.lang); !slices.Equal(got, tt.want) {
			t.Errorf("Parse(%q, %s) = %+v, want %+v", tt.src, tt.lang, got, tt.want)
		}
	}
}

func TestTextAndLink(t *testing.T) {
	if got := Text("CRA Art 64(10)(a); the wording of this article is unclear: judgment", "fr"); got != "art. 64(10)(a); la rédaction de cet article n'est pas claire: appréciation d'Ukemi" {
		t.Errorf("Text = %q", got)
	}
	if got := Link("CRA Annex V", "en"); got != cra+"eng#anx_V" {
		t.Errorf("Link = %q", got)
	}
	if got := Link("judgment", "en"); got != "" {
		t.Errorf("Link of a reading without a reference = %q", got)
	}
	if got := URL("de", ""); got != cra+"eng" {
		t.Errorf("a language EUR-Lex is not asked for reads as English: %q", got)
	}
	for key, want := range map[string]string{"CRA": cra + "fra", "IR": "https://eur-lex.europa.eu/eli/reg_impl/2025/2392/oj/fra",
		"GUIDE": "https://eur-lex.europa.eu/eli/C/2026/6013/oj/fra", "X": ""} {
		if got := Doc(key, "fr"); got != want {
			t.Errorf("Doc(%s) = %q", key, got)
		}
	}
}

func TestHTMLEscapesAndLinks(t *testing.T) {
	got := string(HTML("CRA Art 13(8); judgment", "en"))
	want := `<span class="cite">(<a href="` + cra + `eng#013.008">Art. 13(8)</a>; judgment)</span>`
	if got != want {
		t.Errorf("HTML = %s", got)
	}
	if got := string(HTML("CRA Art 1 <b>", "en")); strings.Contains(got, "<b>") {
		t.Errorf("text is not escaped: %s", got)
	}
}
