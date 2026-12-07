// SPDX-License-Identifier: Apache-2.0

// Package cite writes the citations of Regulation (EU) 2024/2847 (the Cyber Resilience Act, CRA) and of the acts and
// guidance beside it, in English or French, and links each reference to its official text on EUR-Lex in that
// language.
//
// A source is written as data in English: groups separated by "; ", each opening with a document key (CRA, IR, DR,
// GUIDE, SME), which a group without one takes from the group before it. A CRA group holds references such as
// "Art 14(2)(a)", "Art 14(1) to 14(4), 14(7)", "recitals 11, 12" and "Annex I, Part II, points 7, 8"; a group that
// reads "judgment" marks a reading of our own and has no link. The CRA key is not shown: "CRA Art 13(8)" reads
// "Art. 13(8)".
package cite

import (
	"fmt"
	"html/template"
	"regexp"
	"strconv"
	"strings"
)

// Addresses of the documents, completed by a EUR-Lex language code. EUR-Lex serves each in the language the address
// ends with.
const (
	craELI   = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/"
	irELI    = "https://eur-lex.europa.eu/eli/reg_impl/2025/2392/oj/"
	drELI    = "https://eur-lex.europa.eu/eli/reg_del/2025/1535/oj/"
	guideELI = "https://eur-lex.europa.eu/eli/C/2026/6013/oj/"
	smePage  = "https://single-market-economy.ec.europa.eu/smes/sme-fundamentals/sme-definition_en"
)

// noParagraphs are the CRA articles without numbered paragraphs on EUR-Lex: a reference to one of their points links
// the article.
var noParagraphs = map[int]bool{1: true, 3: true, 6: true, 10: true, 11: true, 21: true, 25: true, 29: true, 34: true,
	40: true, 48: true, 50: true, 53: true, 65: true, 66: true, 67: true, 68: true}

func eurLexLang(lang string) string {
	if lang == "fr" {
		return "fra"
	}
	return "eng"
}

// URL is the address of a point of the CRA in lang. The anchor is EUR-Lex's: "art_14" for an article, "014.002" for
// its paragraph 2, "anx_I" for an annex, "rct_18" for a recital; an empty anchor gives the whole Regulation.
func URL(lang, anchor string) string {
	u := craELI + eurLexLang(lang)
	if anchor != "" {
		u += "#" + anchor
	}
	return u
}

// Part is a piece of a citation: a reference with the address of its text, or plain text between references.
type Part struct {
	Text string `json:"text"`
	URL  string `json:"url,omitempty"`
}

var (
	reAnnex = regexp.MustCompile(`^Annex ([IVX]+)((?:, Part [IVX]+)?(?:, points? [0-9a-z()]+(?:(?:, | and )[0-9a-z()]*[0-9][0-9a-z()]*)*)?)`)
	reRef   = regexp.MustCompile(`^(Art |recitals? )?(\d+)((?:\([0-9a-z]+\))*)(?:-(\d+))?`)
	reKey   = regexp.MustCompile(`^(CRA|IR|DR|GUIDE|SME)(?: |$)`)
)

var enWords = strings.NewReplacer("Art ", "Art. ")

var frWords = strings.NewReplacer(
	"Art ", "art. ", "Annex ", "annexe ", "Part ", "partie ", " to ", " à ", " and ", " et ", "recitals", "considérants", "recital", "considérant",
	"examples", "exemples", "example", "exemple", "footnote", "note de bas de page", "judgment", "appréciation d'Ukemi",
	"the wording of this article is unclear", "la rédaction de cet article n'est pas claire",
)

func words(s, lang string) string {
	if lang == "fr" {
		return frWords.Replace(s)
	}
	return enWords.Replace(s)
}

// Parse splits a source into its parts in lang, each reference with its address.
func Parse(src, lang string) []Part {
	var out []Part
	key := "CRA"
	for i, group := range strings.Split(src, "; ") {
		if i > 0 {
			out = append(out, Part{Text: "; "})
		}
		if m := reKey.FindStringSubmatch(group); m != nil {
			key = m[1]
			if key == "CRA" {
				group = strings.TrimPrefix(strings.TrimPrefix(group, "CRA"), " ")
			}
		}
		if strings.Contains(group, "judgment") {
			out = append(out, Part{Text: words(group, lang)})
			continue
		}
		switch key {
		case "CRA":
			out = append(out, craParts(group, lang)...)
		case "SME":
			out = append(out, Part{Text: group, URL: smePage})
		default:
			out = append(out, Part{Text: words(group, lang), URL: Doc(key, lang)})
		}
	}
	return merge(out)
}

// Doc is the address of the document a key (CRA, IR, DR, GUIDE, SME) stands for, in lang where EUR-Lex serves it.
func Doc(key, lang string) string {
	switch key {
	case "CRA":
		return URL(lang, "")
	case "IR":
		return irELI + eurLexLang(lang)
	case "DR":
		return drELI + eurLexLang(lang)
	case "GUIDE":
		return guideELI + eurLexLang(lang)
	case "SME":
		return smePage
	}
	return ""
}

// craParts reads the references of a CRA group. A number takes the kind of the reference before it: "Art 13, 19" is
// two articles, "recitals 11, 12" two recitals.
func craParts(s, lang string) []Part {
	var out []Part
	art, recital := "Art. ", "recital "
	if lang == "fr" {
		art, recital = "art. ", "considérant "
	}
	kind := "art"
	for s != "" {
		if m := reAnnex.FindStringSubmatch(s); m != nil {
			out = append(out, Part{Text: words(m[0], lang), URL: URL(lang, "anx_"+m[1])})
			s = s[len(m[0]):]
			continue
		}
		if m := reRef.FindStringSubmatch(s); m != nil {
			n, _ := strconv.Atoi(m[2])
			text := m[2] + m[3]
			if m[4] != "" {
				text += "-" + m[4]
			}
			switch m[1] {
			case "Art ":
				kind, text = "art", art+text
			case "recital ":
				kind, text = "recital", recital+text
			case "recitals ":
				kind, text = "recital", words("recitals ", lang)+text
			}
			out = append(out, Part{Text: text, URL: URL(lang, anchor(kind, n, m[3]))})
			s = s[len(m[0]):]
			continue
		}
		// Plain text up to the next reference.
		next := len(s)
		for j := 1; j < len(s); j++ {
			if reAnnex.MatchString(s[j:]) || reRef.MatchString(s[j:]) && !isDigit(s[j-1]) {
				next = j
				break
			}
		}
		out = append(out, Part{Text: words(s[:next], lang)})
		s = s[next:]
	}
	return out
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// anchor is the EUR-Lex anchor of an article (with its first paragraph number when it has numbered paragraphs) or of
// a recital.
func anchor(kind string, n int, parens string) string {
	if kind == "recital" {
		return fmt.Sprintf("rct_%d", n)
	}
	if p, ok := firstNumber(parens); ok && !noParagraphs[n] {
		return fmt.Sprintf("%03d.%03d", n, p)
	}
	return fmt.Sprintf("art_%d", n)
}

func firstNumber(parens string) (int, bool) {
	if !strings.HasPrefix(parens, "(") {
		return 0, false
	}
	end := strings.IndexByte(parens, ')')
	n, err := strconv.Atoi(parens[1:end])
	return n, err == nil
}

// merge joins neighbouring plain parts.
func merge(parts []Part) []Part {
	var out []Part
	for _, p := range parts {
		if n := len(out); n > 0 && p.URL == "" && out[n-1].URL == "" {
			out[n-1].Text += p.Text
			continue
		}
		out = append(out, p)
	}
	return out
}

// Text is a source written out in lang, without addresses.
func Text(src, lang string) string {
	var b strings.Builder
	for _, p := range Parse(src, lang) {
		b.WriteString(p.Text)
	}
	return b.String()
}

// Link is the address of the first reference of a source, or "" when it has none.
func Link(src, lang string) string {
	for _, p := range Parse(src, lang) {
		if p.URL != "" {
			return p.URL
		}
	}
	return ""
}

// HTML is a source as a bracketed citation whose references link to their text.
func HTML(src, lang string) template.HTML {
	var b strings.Builder
	b.WriteString(`<span class="cite">(`)
	for _, p := range Parse(src, lang) {
		if p.URL == "" {
			b.WriteString(template.HTMLEscapeString(p.Text))
			continue
		}
		fmt.Fprintf(&b, `<a href="%s">%s</a>`, template.HTMLEscapeString(p.URL), template.HTMLEscapeString(p.Text))
	}
	b.WriteString(`)</span>`)
	return template.HTML(b.String())
}
