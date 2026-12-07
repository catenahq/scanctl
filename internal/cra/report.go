// SPDX-License-Identifier: Apache-2.0

package cra

import (
	"github.com/catenahq/scanctl/internal/cra/cite"
	"github.com/catenahq/scanctl/internal/sbom"
)

// Quality is what the SBOM says about its own completeness. Unchecked counts the components with no package URL or
// no version, which no vulnerability source can match.
type Quality struct {
	NoVersion     int    `json:"no_version"`
	NoPURL        int    `json:"no_purl"`
	NoSupplier    int    `json:"no_supplier"`
	Unchecked     int    `json:"unchecked"`
	Relationships int    `json:"relationships"`
	Timestamp     string `json:"timestamp"`
	Tool          string `json:"tool"`
}

// ChecklistItem is a duty of the checklist in one language; Source is its citation written out, Ref the citation as
// data.
type ChecklistItem struct {
	ID     string `json:"id"`
	Text   string `json:"text"`
	Source string `json:"source"`
	Ref    string `json:"-"`
}

// Finding is a known vulnerability matched to a component. EPSS is the exploit prediction score, nil when the score
// source did not know the vulnerability or could not be read.
type Finding struct {
	ID        string         `json:"id"`
	Aliases   []string       `json:"aliases"`
	Summary   string         `json:"summary"`
	Severity  string         `json:"severity"`
	Fixed     []string       `json:"fixed"`
	Component sbom.Component `json:"component"`
	Exploited bool           `json:"exploited"`
	EPSS      *float64       `json:"epss"`
}

// Matcher says whether a vulnerability matcher ran; Reason says why it did not.
type Matcher struct {
	Name   string `json:"name"`
	Ran    bool   `json:"ran"`
	Reason string `json:"reason,omitempty"`
}

// PolicyFinding is one thing found in a security policy file, its text written in the language of the report.
type PolicyFinding struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

// SecurityPolicy is the result of reading the product's security.txt. Found is false when there is none, and Reason
// then says why.
type SecurityPolicy struct {
	URL      string          `json:"url,omitempty"`
	Found    bool            `json:"found"`
	Reason   string          `json:"reason,omitempty"`
	Findings []PolicyFinding `json:"findings"`
}

// Report is the result of checking an SBOM. KEVAsOf and EUVDAsOf are the dates of the lists the exploited flags come
// from, empty when that list could not be read.
type Report struct {
	Format         string          `json:"format"`
	ProductName    string          `json:"product_name"`
	ProductVersion string          `json:"product_version"`
	ComponentCount int             `json:"component_count"`
	Quality        Quality         `json:"quality"`
	KEVKnown       bool            `json:"kev_known"`
	KEVAsOf        string          `json:"kev_as_of"`
	EUVDKnown      bool            `json:"euvd_known"`
	EUVDAsOf       string          `json:"euvd_as_of"`
	ExploitedCount int             `json:"exploited_count"`
	Findings       []Finding       `json:"findings"`
	Matchers       []Matcher       `json:"matchers"`
	SecurityPolicy *SecurityPolicy `json:"security_policy"`
	Checklist      []ChecklistItem `json:"checklist"`
}

// ChecklistIn is the checklist with its texts and citations written out in lang.
func ChecklistIn(lang string) []ChecklistItem {
	out := make([]ChecklistItem, 0, len(Checklist))
	for _, c := range Checklist {
		out = append(out, ChecklistItem{ID: c.ID, Text: c.Text(lang), Source: cite.Text(c.Source, lang), Ref: c.Source})
	}
	return out
}
