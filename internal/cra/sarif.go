// SPDX-License-Identifier: Apache-2.0

package cra

import (
	"strings"
	"unicode"

	"github.com/catenahq/scanctl/internal/cra/cite"
	"github.com/catenahq/scanctl/internal/sarif"
)

// SARIFTool is the name of the one run of a scan's SARIF.
const SARIFTool = "scanctl-cra"

// SARIF is the report as one SARIF run: a result per finding, at level error when it is exploited and warning
// otherwise, and a result at level note per checklist gap, whose rule links its citation on EUR-Lex in lang. The texts
// are the report's, in lang.
func SARIF(r *Report, lang string) *sarif.Report {
	run := sarif.Run{
		Tool:    sarif.Tool{Driver: sarif.Driver{Name: SARIFTool, InformationURI: "https://github.com/catenahq/scanctl"}},
		Results: []sarif.Result{},
	}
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
		res := sarif.Result{RuleID: f.ID, Level: level, Message: sarif.Message{Text: findingText(f, lang, plain, "")}}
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
			Message: sarif.Message{Text: c.Text + " (" + c.Source + ")"}})
	}
	rep := sarif.New()
	rep.Runs = append(rep.Runs, run)
	return rep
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
