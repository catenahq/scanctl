// SPDX-License-Identifier: Apache-2.0

package cra

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
)

const maxListed = 50

var severities = []string{"critical", "high", "medium", "low"}

// markdownTexts are the fixed texts of the Markdown report; a text with a verb is a format string.
var markdownTexts = map[string]map[string]string{
	"en": {
		"subject":        "the SBOM",
		"summary":        "%s, %s: %d components.",
		"h.exploited":    "Actively exploited vulnerabilities",
		"exploited.none": "None of the matched vulnerabilities is listed as actively exploited.",
		"exploited.gap":  "None found, but %s could not be fetched, so this is not evidence that there are none.",
		"exploited.part": "Only part of the check ran: %s could not be fetched, so other findings may be exploited too.",
		"more":           "- and %d more.",
		"lists.both":     "the KEV and EUVD lists",
		"lists.kev":      "the KEV list",
		"lists.euvd":     "the EUVD list",
		"asof.kev":       "KEV list as of %s.",
		"asof.euvd":      "EUVD list as of %s.",
		"h.severity":     "Vulnerabilities by severity",
		"severity.none":  "No known vulnerability matched the components that could be checked.",
		"severity.head":  "| critical | high | medium | low | other |",
		"fixed":          " Fixed in %s.",
		"epss":           " EPSS %.2f.",
		"h.quality":      "SBOM quality",
		"q.unchecked":    "%d components have no package URL or no version, so they could not be matched.",
		"q.noversion":    "%d components have no version.",
		"q.nopurl":       "%d components have no package URL.",
		"q.nosupplier":   "%d components have no supplier.",
		"q.norel":        "The SBOM records no dependency relationships.",
		"q.notime":       "The SBOM has no timestamp.",
		"q.notool":       "The SBOM does not name the tool that made it.",
		"q.clean":        "No gaps found in the fields the check reads.",
		"h.checklist":    "CRA checklist",
		"h.matchers":     "Vulnerability matchers",
		"matcher.ran":    "%s: ran.",
		"matcher.not":    "%s: not run, %s.",
		"feed.copy":      "%s: copy fetched %s, %d h old.",
		"feed.note":      "%s: copy fetched %s, %d h old (%s).",
		"feed.offline":   "offline, not refreshed",
		"h.policy":       "Security policy",
		"policy.found":   "Security policy file read from %s.",
		"policy.none":    "No security policy file was read: %s.",
		"policy.no.url":  "No security policy file was read.",
		"policy.no.find": "No problems found in the file.",
		"policy.no.md":   "no SECURITY.md at the root, in .github/ or in docs/",
		"policy.no.txt":  "no security.txt in .well-known/ or at the root",
		"policy.empty":   "%s is empty",
		"policy.offline": "offline, %s was not fetched",
		"policy.absent":  "%s answered without the file",
		"policy.unreach": "%s could not be reached",
		"status.found":   "Found",
		"status.partly":  "Partly found",
		"status.gap":     "Gap",
		"status.unknown": "Not checkable by a scan",
		"reason.contact": "Security contact found; the single point of contact for users (Art. 13(17)) is not checkable by a scan.",
		"reason.domain":  "The security.txt of the domain was not read: %s.",
		"legal":          "This report is not legal advice.",
		"title":          "CRA scan",
		"closing":        "Track these results and the rest of the checklist in Ukemi: " + ukemiURL,
	},
	"fr": {
		"subject":        "le SBOM",
		"summary":        "%s, %s : %d composants.",
		"h.exploited":    "Vulnérabilités activement exploitées",
		"exploited.none": "Aucune des vulnérabilités trouvées n'est répertoriée comme activement exploitée.",
		"exploited.gap":  "Aucune trouvée, mais la récupération %s a échoué, ce qui ne prouve pas qu'il n'y en a pas.",
		"exploited.part": "Vérification incomplète : la récupération %s a échoué, donc d'autres vulnérabilités trouvées peuvent aussi être exploitées.",
		"more":           "- et %d autres.",
		"lists.both":     "des listes KEV et EUVD",
		"lists.kev":      "de la liste KEV",
		"lists.euvd":     "de la liste EUVD",
		"asof.kev":       "Liste KEV au %s.",
		"asof.euvd":      "Liste EUVD au %s.",
		"h.severity":     "Vulnérabilités par gravité",
		"severity.none":  "Aucune vulnérabilité connue ne correspond aux composants qui ont pu être vérifiés.",
		"severity.head":  "| critique | élevée | moyenne | faible | autre |",
		"fixed":          " Corrigée dans %s.",
		"epss":           " EPSS %.2f.",
		"h.quality":      "Qualité du SBOM",
		"q.unchecked":    "%d composants n'ont pas d'URL de paquet ou pas de version, donc n'ont pas pu être rapprochés.",
		"q.noversion":    "%d composants n'ont pas de version.",
		"q.nopurl":       "%d composants n'ont pas d'URL de paquet.",
		"q.nosupplier":   "%d composants n'ont pas de fournisseur.",
		"q.norel":        "Le SBOM n'enregistre aucune relation de dépendance.",
		"q.notime":       "Le SBOM n'a pas d'horodatage.",
		"q.notool":       "Le SBOM ne nomme pas l'outil qui l'a produit.",
		"q.clean":        "Aucune lacune trouvée dans les champs lus par la vérification.",
		"h.checklist":    "Liste de contrôle CRA",
		"h.matchers":     "Outils de rapprochement des vulnérabilités",
		"matcher.ran":    "%s : exécuté.",
		"matcher.not":    "%s : non exécuté, %s.",
		"feed.copy":      "%s : copie récupérée le %s, âge %d h.",
		"feed.note":      "%s : copie récupérée le %s, âge %d h (%s).",
		"feed.offline":   "hors ligne, non actualisée",
		"h.policy":       "Politique de sécurité",
		"policy.found":   "Fichier de politique de sécurité lu depuis %s.",
		"policy.none":    "Aucun fichier de politique de sécurité n'a été lu : %s.",
		"policy.no.url":  "Aucun fichier de politique de sécurité n'a été lu.",
		"policy.no.find": "Aucun problème trouvé dans le fichier.",
		"policy.no.md":   "aucun SECURITY.md à la racine, dans .github/ ni dans docs/",
		"policy.no.txt":  "aucun security.txt dans .well-known/ ni à la racine",
		"policy.empty":   "%s est vide",
		"policy.offline": "hors ligne, %s n'a pas été récupéré",
		"policy.absent":  "%s a répondu sans le fichier",
		"policy.unreach": "%s n'a pas pu être joint",
		"status.found":   "Trouvé",
		"status.partly":  "Trouvé en partie",
		"status.gap":     "Lacune",
		"status.unknown": "Non vérifiable par une analyse",
		"reason.contact": "Contact de sécurité trouvé ; le point de contact unique pour les utilisateurs (art. 13(17)) n'est pas vérifiable par une analyse.",
		"reason.domain":  "Le security.txt du domaine n'a pas été lu : %s.",
		"legal":          "Ce rapport ne constitue pas un avis juridique.",
		"title":          "Analyse CRA",
		"closing":        "Suivez ces résultats et le reste de la liste de contrôle dans Ukemi : " + ukemiURL,
	},
}

// ukemiURL is where the closing line of a scan report leads.
const ukemiURL = "https://app.ukemi.dev/login?utm_source=scanctl&utm_campaign=cra"

// statusKeys are the keys of the texts of the checklist statuses.
var statusKeys = map[string]string{StatusFound: "status.found", StatusPartlyFound: "status.partly", StatusGap: "status.gap",
	StatusNotCheckable: "status.unknown"}

func text(lang, key string) string {
	if lang != "fr" {
		lang = "en"
	}
	return markdownTexts[lang][key]
}

// ScanMarkdown prints the report of a scan in lang: Markdown under the title of a scan, closing with the line that
// leads to Ukemi.
func ScanMarkdown(w io.Writer, r *Report, lang string) {
	Markdown(w, r, lang, text(lang, "title"), text(lang, "closing"))
}

// Markdown prints the report in lang under the heading title: exploited findings first, then the counts by
// severity, the gaps of the SBOM, the CRA checklist with its citations and statuses, the matchers and feeds, the
// security policy files, a line that the report is not legal advice, and closing when it is not empty. The title and
// closing are written by the caller and printed as they are.
func Markdown(w io.Writer, r *Report, lang, title, closing string) {
	pr := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	pr("## %s", title)
	pr("")
	subject := md(r.ProductName, 100)
	if subject == "" {
		subject = text(lang, "subject")
	} else if r.ProductVersion != "" {
		subject += " " + md(r.ProductVersion, 50)
	}
	pr(text(lang, "summary"), subject, md(r.Format, 20), r.ComponentCount)
	pr("")

	var hot []Finding
	for _, f := range r.Findings {
		if f.Exploited {
			hot = append(hot, f)
		}
	}
	pr("### %s", text(lang, "h.exploited"))
	pr("")
	for i, f := range hot {
		if i == maxListed {
			pr(text(lang, "more"), len(hot)-maxListed)
			break
		}
		pr("- %s", findingLine(f, lang))
	}
	switch {
	case r.KEVKnown && r.EUVDKnown:
		if len(hot) == 0 {
			pr("%s", text(lang, "exploited.none"))
		}
	case len(hot) > 0:
		pr("")
		pr(text(lang, "exploited.part"), missingSources(r, lang))
	default:
		pr(text(lang, "exploited.gap"), missingSources(r, lang))
	}
	if r.KEVKnown && r.KEVAsOf != "" {
		pr("")
		pr(text(lang, "asof.kev"), md(r.KEVAsOf, 40))
	}
	if r.EUVDKnown && r.EUVDAsOf != "" {
		pr("")
		pr(text(lang, "asof.euvd"), md(r.EUVDAsOf, 40))
	}
	pr("")

	pr("### %s", text(lang, "h.severity"))
	pr("")
	if len(r.Findings) == 0 {
		pr("%s", text(lang, "severity.none"))
	} else {
		counts := map[string]int{}
		for _, f := range r.Findings {
			s := strings.ToLower(f.Severity)
			if !contains(severities, s) {
				s = "other"
			}
			counts[s]++
		}
		pr("%s", text(lang, "severity.head"))
		pr("|---|---|---|---|---|")
		pr("| %d | %d | %d | %d | %d |", counts["critical"], counts["high"], counts["medium"], counts["low"], counts["other"])
	}
	pr("")

	pr("### %s", text(lang, "h.quality"))
	pr("")
	var gaps []string
	q := r.Quality
	for _, g := range []struct {
		n   int
		key string
	}{{q.Unchecked, "q.unchecked"}, {q.NoVersion, "q.noversion"}, {q.NoPURL, "q.nopurl"}, {q.NoSupplier, "q.nosupplier"}} {
		if g.n > 0 {
			gaps = append(gaps, fmt.Sprintf(text(lang, g.key), g.n))
		}
	}
	if q.Relationships == 0 {
		gaps = append(gaps, text(lang, "q.norel"))
	}
	if q.Timestamp == "" {
		gaps = append(gaps, text(lang, "q.notime"))
	}
	if q.Tool == "" {
		gaps = append(gaps, text(lang, "q.notool"))
	}
	if len(gaps) == 0 {
		pr("%s", text(lang, "q.clean"))
	}
	for _, g := range gaps {
		pr("- %s", g)
	}
	pr("")

	pr("### %s", text(lang, "h.checklist"))
	pr("")
	for _, c := range r.Checklist {
		status := ""
		if key, ok := statusKeys[c.Status]; ok {
			status = "**" + text(lang, key) + "**: "
		}
		pr("- %s%s (%s)", status, md(c.Text, 1000), md(c.Source, 100))
		if c.Reason != "" {
			pr("  - %s", md(c.Reason, 300))
		}
	}
	pr("")

	if len(r.Matchers) > 0 {
		pr("### %s", text(lang, "h.matchers"))
		pr("")
		for _, m := range r.Matchers {
			switch {
			case !m.Ran:
				pr("- "+text(lang, "matcher.not"), md(m.Name, 60), md(m.Reason, 200))
			case m.AgeHours == nil:
				pr("- "+text(lang, "matcher.ran"), md(m.Name, 60))
			case m.Reason == "":
				pr("- "+text(lang, "feed.copy"), md(m.Name, 60), md(m.FetchedAt, 40), *m.AgeHours)
			default:
				pr("- "+text(lang, "feed.note"), md(m.Name, 60), md(m.FetchedAt, 40), *m.AgeHours, md(m.Reason, 200))
			}
		}
		pr("")
	}

	if len(r.SecurityPolicies) > 0 {
		pr("### %s", text(lang, "h.policy"))
		pr("")
		for _, p := range r.SecurityPolicies {
			switch {
			case !p.Found && p.Reason == "":
				pr("%s", text(lang, "policy.no.url"))
			case !p.Found:
				pr(text(lang, "policy.none"), md(p.Reason, 200))
			default:
				pr(text(lang, "policy.found"), md(p.URL, 200))
				if p.Linted && len(p.Findings) == 0 {
					pr("")
					pr("%s", text(lang, "policy.no.find"))
				}
				if len(p.Findings) > 0 {
					pr("")
				}
				for _, f := range p.Findings {
					pr("- %s: %s", md(f.Level, 20), md(f.Text, 300))
				}
			}
			pr("")
		}
	}

	pr("%s", text(lang, "legal"))
	if closing != "" {
		pr("")
		pr("%s", closing)
	}
}

func findingLine(f Finding, lang string) string {
	return findingText(f, lang, md, "**")
}

// findingText writes a finding in lang, each text from the SBOM or the advisory passed through esc with its length
// limit, the ID between two marks.
func findingText(f Finding, lang string, esc func(string, int) string, mark string) string {
	s := mark + esc(f.ID, 60) + mark
	if len(f.Aliases) > 0 {
		var a []string
		for _, x := range f.Aliases {
			a = append(a, esc(x, 60))
		}
		sort.Strings(a)
		s += " (" + strings.Join(a, ", ") + ")"
	}
	if sev := strings.ToLower(f.Severity); sev != "" {
		s += ", " + esc(sev, 20)
	}
	s += ": " + esc(f.Component.Name, 100)
	if f.Component.Version != "" {
		s += " " + esc(f.Component.Version, 50)
	}
	if f.Summary != "" {
		s += ". " + esc(f.Summary, 200)
	}
	if len(f.Fixed) > 0 {
		var fx []string
		for _, x := range f.Fixed {
			fx = append(fx, esc(x, 50))
		}
		s += fmt.Sprintf(text(lang, "fixed"), strings.Join(fx, ", "))
	}
	if f.EPSS != nil {
		s += fmt.Sprintf(text(lang, "epss"), *f.EPSS)
	}
	return s
}

func missingSources(r *Report, lang string) string {
	switch {
	case !r.KEVKnown && !r.EUVDKnown:
		return text(lang, "lists.both")
	case !r.KEVKnown:
		return text(lang, "lists.kev")
	}
	return text(lang, "lists.euvd")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// md makes text that came from an SBOM or an advisory safe in Markdown: control characters become spaces, the
// characters Markdown or HTML would read are escaped, and it is cut to max characters.
func md(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, c := range s {
		if n == max {
			break
		}
		switch {
		case unicode.IsControl(c):
			b.WriteRune(' ')
		case strings.ContainsRune("\\`*_{}[]<>#|~&", c):
			b.WriteRune('\\')
			b.WriteRune(c)
		default:
			b.WriteRune(c)
		}
		n++
	}
	return strings.TrimSpace(b.String())
}
