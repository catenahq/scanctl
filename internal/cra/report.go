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

// The statuses of a checklist item after a scan.
const (
	// StatusFound: the scan found what the item asks for.
	StatusFound = "found"
	// StatusPartlyFound: the scan found part of what the item asks for; the item's Reason says which part.
	StatusPartlyFound = "partly_found"
	// StatusGap: the scan looked for it and did not find it, or found what the item says must not be there.
	StatusGap = "gap"
	// StatusNotCheckable: a scan cannot show it.
	StatusNotCheckable = "not_checkable"
)

// ChecklistItem is a duty of the checklist in one language; Source is its citation written out, Ref the citation as
// data. Status is set by a scan, empty otherwise; Reason says, in the same language, why a status is what it is when
// the status alone does not.
type ChecklistItem struct {
	ID     string `json:"id"`
	Text   string `json:"text"`
	Source string `json:"source"`
	Ref    string `json:"-"`
	Status string `json:"status,omitempty"`
	Reason string `json:"reason,omitempty"`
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

// Matcher says whether a vulnerability matcher runs, or a feed has a usable copy; Reason says why not. For a feed with
// a copy, FetchedAt is the fetch time of the copy, AgeHours its age at the scan, AsOf the date the list gives itself
// (when it gives one), and Reason what keeps the copy from being a fresh one (offline, a failed refresh).
type Matcher struct {
	Name      string `json:"name"`
	Ran       bool   `json:"ran"`
	Reason    string `json:"reason,omitempty"`
	FetchedAt string `json:"fetched_at,omitempty"`
	AgeHours  *int   `json:"age_hours,omitempty"`
	AsOf      string `json:"as_of,omitempty"`
}

// PolicyFinding is one thing found in a security policy file, its text written in the language of the report.
type PolicyFinding struct {
	Level string `json:"level"`
	Text  string `json:"text"`
}

// SecurityPolicy is the result of looking for one security policy file of the product (a SECURITY.md or a
// security.txt): URL is its path or address. Found is false when there is none, and Reason then says why. Linted is
// set for a file checked against RFC 9116, Findings then holding what the check finds.
type SecurityPolicy struct {
	URL      string          `json:"url,omitempty"`
	Found    bool            `json:"found"`
	Reason   string          `json:"reason,omitempty"`
	Linted   bool            `json:"linted"`
	Findings []PolicyFinding `json:"findings"`
}

// Report is the result of checking an SBOM. KEVAsOf and EUVDAsOf are the dates of the lists the exploited flags come
// from, empty when that list could not be read.
type Report struct {
	Format           string           `json:"format"`
	ProductName      string           `json:"product_name"`
	ProductVersion   string           `json:"product_version"`
	ComponentCount   int              `json:"component_count"`
	Quality          Quality          `json:"quality"`
	KEVKnown         bool             `json:"kev_known"`
	KEVAsOf          string           `json:"kev_as_of"`
	EUVDKnown        bool             `json:"euvd_known"`
	EUVDAsOf         string           `json:"euvd_as_of"`
	ExploitedCount   int              `json:"exploited_count"`
	Findings         []Finding        `json:"findings"`
	Matchers         []Matcher        `json:"matchers"`
	SecurityPolicies []SecurityPolicy `json:"security_policies"`
	Checklist        []ChecklistItem  `json:"checklist"`
}

// ChecklistIn is the checklist with its texts and citations written out in lang.
func ChecklistIn(lang string) []ChecklistItem {
	out := make([]ChecklistItem, 0, len(Checklist))
	for _, c := range Checklist {
		out = append(out, ChecklistItem{ID: c.ID, Text: c.Text(lang), Source: cite.Text(c.Source, lang), Ref: c.Source})
	}
	return out
}
