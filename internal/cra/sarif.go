// SPDX-License-Identifier: Apache-2.0

package cra

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/catenahq/scanctl/internal/cra/cite"
	"github.com/catenahq/scanctl/internal/sarif"
)

// SARIFTool is the name of the one run of a scan's SARIF.
const SARIFTool = "scanctl-cra"

// SARIF is the report as one SARIF run: a result per finding, at level error when it is exploited and warning
// otherwise, and a result at level note per checklist gap, whose rule links its citation on EUR-Lex in lang. The texts
// are the report's, in lang. Every result is located at line 1 of artifact (see ArtifactURI): code scanning shows no
// result without a location.
func SARIF(r *Report, lang, artifact string) *sarif.Report {
	run := sarif.Run{
		Tool:    sarif.Tool{Driver: sarif.Driver{Name: SARIFTool, InformationURI: "https://github.com/catenahq/scanctl"}},
		Results: []sarif.Result{},
	}
	at := []sarif.Location{{PhysicalLocation: sarif.PhysicalLocation{ArtifactLocation: sarif.ArtifactLocation{URI: artifact},
		Region: &sarif.Region{StartLine: 1}}}}
	ruled := map[string]bool{}
	rule := func(rl sarif.Rule) {
		if !ruled[rl.ID] {
			ruled[rl.ID] = true
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, rl)
		}
	}
	for _, f := range r.Findings {
		level := sarif.LevelWarning
		if f.Exploited {
			level = sarif.LevelError
		}
		rule(sarif.Rule{ID: f.ID})
		res := sarif.Result{RuleID: f.ID, Level: level, Message: sarif.Message{Text: findingText(f, lang, plain, "")}, Locations: at}
		if f.Component.PURL != "" {
			res.Properties = map[string]any{"purl": f.Component.PURL}
		}
		run.Results = append(run.Results, res)
	}
	for _, c := range r.Checklist {
		if c.Status != StatusGap {
			continue
		}
		rule(sarif.Rule{ID: c.ID, HelpURI: cite.Link(c.Ref, lang)})
		run.Results = append(run.Results, sarif.Result{RuleID: c.ID, Level: sarif.LevelNote,
			Message: sarif.Message{Text: c.Text + " (" + c.Source + ")"}, Locations: at})
	}
	rep := sarif.New()
	rep.Runs = append(rep.Runs, run)
	return rep
}

// ArtifactURI is what the SARIF of a scan of input points at: the SBOM file written to sbomOut, else the input when
// it is on disk (the SBOM file read, or the directory), else the image reference under "image/". A relative path
// stays relative, which code scanning reads from the root of the repository; an absolute one is a file URI.
func ArtifactURI(input, sbomOut string) string {
	p := sbomOut
	if p == "" {
		if _, err := os.Stat(input); err != nil {
			return (&url.URL{Path: "image/" + input}).String()
		}
		p = input
	}
	if filepath.IsAbs(p) {
		return (&url.URL{Scheme: "file", Path: filepath.ToSlash(p)}).String()
	}
	return (&url.URL{Path: filepath.ToSlash(filepath.Clean(p))}).String()
}

// plain cuts text to max characters and turns control characters into spaces, for a SARIF message.
func plain(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, c := range s {
		if n == max {
			break
		}
		if unicode.IsControl(c) {
			c = ' '
		}
		b.WriteRune(c)
		n++
	}
	return strings.TrimSpace(b.String())
}
