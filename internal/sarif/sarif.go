// Package sarif holds the minimal subset of the SARIF 2.1.0 schema that
// scanctl needs to parse per-tool reports and emit one merged report.
// Tools that emit SARIF natively (trivy, gosec, gitleaks, osv-scanner) are
// read straight into Report; the short tail that does not gets converted into
// these types by a small adapter in the runner.
package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	version = "2.1.0"
	schema  = "https://json.schemastore.org/sarif-2.1.0.json"
)

// Report is a full SARIF document.
type Report struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run is one tool's worth of results.
type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
	// AutomationDetails files the run under a code-scanning category; nil
	// leaves it to the upload's default.
	AutomationDetails *AutomationDetails `json:"automationDetails,omitempty"`
}

// AutomationDetails is SARIF's runAutomationDetails. Code scanning reads its
// id as "category/run-id", so an id ending in "/" names a category alone.
type AutomationDetails struct {
	ID string `json:"id"`
}

// Category is what code scanning tracks a run's alerts under: its tool, and
// its automationDetails id ("" for the upload's default).
type Category struct {
	Tool, ID string
}

// Category returns the tool and category r is filed under.
func (r Run) Category() Category {
	c := Category{Tool: r.Tool.Driver.Name}
	if r.AutomationDetails != nil {
		c.ID = r.AutomationDetails.ID
	}
	return c
}

// Tool names the producing scanner.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver carries the tool name (and, when known, the rules).
type Driver struct {
	Name           string `json:"name"`
	InformationURI string `json:"informationUri,omitempty"`
	Rules          []Rule `json:"rules,omitempty"`
}

// Rule is a finding category. Properties carries SARIF rule metadata, notably
// "security-severity" (a CVSS-style 0-10 score) which the gate prefers over the
// coarse result level. It MUST round-trip the merge so that score reaches the
// gate and downstream consumers (GitHub, DefectDojo).
type Rule struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	// HelpURI is the address of the rule's documentation.
	HelpURI    string         `json:"helpUri,omitempty"`
	Properties map[string]any `json:"properties,omitempty"`
}

// RulesByID indexes this run's rule metadata by rule id (empty when the tool
// emits no rule catalog).
func (r Run) RulesByID() map[string]Rule {
	m := make(map[string]Rule, len(r.Tool.Driver.Rules))
	for _, rule := range r.Tool.Driver.Rules {
		m[rule.ID] = rule
	}
	return m
}

// SecuritySeverity reads the SARIF "security-severity" CVSS score (0-10) from a
// properties bag. GitHub and trivy/codeql/gosec encode it as a string; some
// tools use a number. ok is false when the field is absent or unparseable.
func SecuritySeverity(props map[string]any) (float64, bool) {
	v, ok := props["security-severity"]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(n), 64)
		if err != nil {
			return 0, false
		}
		return f, true
	case float64:
		return n, true
	default:
		return 0, false
	}
}

// Result is a single finding.
type Result struct {
	RuleID    string     `json:"ruleId,omitempty"`
	Level     string     `json:"level,omitempty"`
	Message   Message    `json:"message"`
	Locations []Location `json:"locations,omitempty"`
	// Suppressions carries a tool's in-source suppressions (e.g. a semgrep
	// `nosemgrep` comment). It MUST round-trip through the merge: GitHub code
	// scanning reads it to create the alert in the dismissed state, and the
	// gate ignores suppressed findings. Dropping it would resurface every
	// nosemgrep'd finding as an open alert.
	Suppressions []Suppression `json:"suppressions,omitempty"`
	// Properties may carry a per-result "security-severity" score (some tools
	// put it here instead of on the rule) and other metadata. Preserved.
	Properties map[string]any `json:"properties,omitempty"`
	// PartialFingerprints is the SARIF dedup key. Preserved so baseline diff
	// and downstream consumers can match a finding across runs.
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

// Suppression marks a result the producing tool suppressed. Kind is "inSource"
// (e.g. nosemgrep) or "external" (scanctl's own); Justification says which of
// scanctl's reasons applied (AcceptedInBaseline, PresentBefore, NoFixedVersion).
type Suppression struct {
	Kind          string `json:"kind,omitempty"`
	Justification string `json:"justification,omitempty"`
}

// Justifications scanctl records on its external suppressions.
const (
	// AcceptedInBaseline: listed in the committed baseline: accepted until its date, or for good when a tree entry has none.
	AcceptedInBaseline = "accepted in the committed scanctl baseline"
	// PresentBefore: an image finding the commit before the change already had.
	PresentBefore = "present before this change"
	// NoFixedVersion: an image finding with no fixed version, on a run that
	// grades no change.
	NoFixedVersion = "image finding with no fixed version on a run that grades no change"
)

// Suppressed reports whether this result is suppressed (in source or by a
// baseline match). Suppressed findings are preserved in the output but never
// gate the build.
func (r Result) Suppressed() bool { return len(r.Suppressions) > 0 }

// Fingerprint returns a stable identifier for a finding, used by baseline diff.
// A dependency vulnerability is identified by what it is (see vulnIdentity).
// Any other finding prefers the SARIF partialFingerprints primary-location hash
// and otherwise synthesizes one from tool + rule + primary location + message.
// The same function is applied to baseline and current findings, so the two
// shapes never need to agree -- only be self-consistent.
func Fingerprint(tool string, r Result) string {
	if id, ok := vulnIdentity(tool, r); ok {
		sum := sha256.Sum256([]byte(id))
		return hex.EncodeToString(sum[:])
	}
	if h := r.PartialFingerprints["primaryLocationLineHash"]; h != "" {
		return tool + ":" + r.RuleID + ":" + h
	}
	sum := sha256.Sum256([]byte(tool + "\x00" + r.RuleID + "\x00" + r.primaryLoc() + "\x00" + r.Message.Text))
	return hex.EncodeToString(sum[:])
}

// ImageProperty is the result property naming the third-party container image
// an image-scan finding came from (the full ref, tag included).
const ImageProperty = "image"

// OwnImageProperty names, instead, an image the repo builds itself (the
// -own-image flag). Its findings are fixable by a change to the repo, so no
// base-commit scan suppresses them.
const OwnImageProperty = "ownImage"

// ImageCategoryPrefix prefixes the code-scanning category of a third-party
// image's scans.
const ImageCategoryPrefix = "images/"

// ImageCategory names the code-scanning category of one third-party image's
// scans: "images/<repository>/", the trailing slash making the whole string the
// category (code scanning reads automationDetails.id as "category/run-id").
// An analysis of a tool and category closes every alert of that tool and
// category it does not report, and leaves the alerts of a category it does not
// carry as they were. One category per image, so a scan of one image closes
// only that image's alerts and a failed scan of another leaves them alone.
// The repository, not the ref, keeps the category across a tag bump.
func ImageCategory(ref string) string {
	return ImageCategoryPrefix + ImageRepo(ref) + "/"
}

// IsImageCategory reports whether id is a third-party image category.
func IsImageCategory(id string) bool {
	return strings.HasPrefix(id, ImageCategoryPrefix)
}

// ImageTool is the tool name a written report gives the runs in an image
// category. Code scanning compares a pull request's upload with its base tool
// by tool, and under a tool of their own the image findings leave trivy's
// comparison whole. In memory those runs keep the driver "trivy".
const ImageTool = "trivy-image"

// UploadTool returns the tool name the run is uploaded under: ImageTool for a
// run in an image category, the driver name otherwise.
func (r Run) UploadTool() string {
	if r.AutomationDetails != nil && IsImageCategory(r.AutomationDetails.ID) {
		return ImageTool
	}
	return r.Tool.Driver.Name
}

// vulnIdentity names a dependency vulnerability by advisory, package, and where
// the package sits: the image repository for an image-scan finding, the
// manifest or lockfile otherwise. The installed version is left out. An image or
// lockfile bump that still ships the same advisory in the same package carries
// the same vulnerability, and both the message text and an in-image path (a jar
// named for its version) change with the version.
func vulnIdentity(tool string, r Result) (string, bool) {
	pkg, ok := vulnPackage(tool, r.Message.Text)
	if !ok {
		return "", false
	}
	where := ""
	if len(r.Locations) > 0 {
		where = r.Locations[0].PhysicalLocation.ArtifactLocation.URI
	}
	if img, ok := r.Properties[ImageProperty].(string); ok && img != "" {
		where = "image:" + ImageRepo(img)
	}
	if img, ok := r.Properties[OwnImageProperty].(string); ok && img != "" {
		where = "own-image:" + ImageRepo(img)
	}
	return tool + "\x00" + r.RuleID + "\x00" + pkg + "\x00" + where, true
}

// vulnPackage reads the vulnerable package's name out of a trivy or osv-scanner
// vulnerability message:
//
//	trivy:       "Package: libssl3\nInstalled Version: 3.5.7-r0\n..."
//	osv-scanner: "Package 'golang.org/x/net@0.20.0' is vulnerable to 'CVE-...' ..."
func vulnPackage(tool, msg string) (string, bool) {
	switch tool {
	case "trivy":
		first, rest, ok := strings.Cut(msg, "\n")
		if !ok || !strings.HasPrefix(rest, "Installed Version: ") {
			return "", false
		}
		name, ok := strings.CutPrefix(first, "Package: ")
		return name, ok && name != ""
	case "osv-scanner":
		rest, ok := strings.CutPrefix(msg, "Package '")
		if !ok {
			return "", false
		}
		spec, _, ok := strings.Cut(rest, "' is vulnerable to ")
		if !ok {
			return "", false
		}
		at := strings.LastIndex(spec, "@")
		if at <= 0 {
			return "", false
		}
		return spec[:at], true
	}
	return "", false
}

// FixedVersion reads the "Fixed Version: " line of a trivy vulnerability
// message. It is "" for any other tool, and for a message with no such line or
// an empty value (a secret finding).
func FixedVersion(tool string, r Result) string {
	if tool != "trivy" {
		return ""
	}
	for _, line := range strings.Split(r.Message.Text, "\n") {
		if v, ok := strings.CutPrefix(line, "Fixed Version: "); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ImageRepo is an image ref without its tag or digest: the name an image keeps
// across a bump.
func ImageRepo(ref string) string {
	if at := strings.Index(ref, "@"); at >= 0 {
		ref = ref[:at]
	}
	if c := strings.LastIndex(ref, ":"); c > strings.LastIndex(ref, "/") {
		ref = ref[:c]
	}
	return ref
}

// primaryLoc renders the first physical location as "uri:line" (or "" when the
// result has none), for fingerprint synthesis.
func (r Result) primaryLoc() string {
	if len(r.Locations) == 0 {
		return ""
	}
	pl := r.Locations[0].PhysicalLocation
	if pl.ArtifactLocation.URI == "" {
		return ""
	}
	if pl.Region != nil && pl.Region.StartLine > 0 {
		return fmt.Sprintf("%s:%d", pl.ArtifactLocation.URI, pl.Region.StartLine)
	}
	return pl.ArtifactLocation.URI
}

// Message is the human-readable finding text.
type Message struct {
	Text string `json:"text"`
}

// Location points at the offending file/line.
type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation is the file + region of a finding.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// ArtifactLocation is the file path of a finding.
type ArtifactLocation struct {
	URI string `json:"uri"`
}

// Region is the line span of a finding.
type Region struct {
	StartLine int `json:"startLine,omitempty"`
}

// SARIF levels, highest-severity first. Order matters for gate comparisons.
const (
	LevelError   = "error"
	LevelWarning = "warning"
	LevelNote    = "note"
	LevelNone    = "none"
)

// New returns an empty, well-formed report.
func New() *Report {
	return &Report{Schema: schema, Version: version, Runs: []Run{}}
}

// Load reads a SARIF document from path: an externally-produced SARIF (e.g.
// CodeQL) to fold into the merge, a committed baseline, or a written report.
// A run named ImageTool takes the in-memory driver name "trivy".
func Load(path string) (*Report, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- operator-provided SARIF path
	if err != nil {
		return nil, err
	}
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("sarif: parse %s: %w", path, err)
	}
	for i := range rep.Runs {
		if rep.Runs[i].Tool.Driver.Name == ImageTool {
			rep.Runs[i].Tool.Driver.Name = "trivy"
		}
	}
	return &rep, nil
}

// Merge appends every run of src to dst: one run per scan, each keeping the
// rules its own scan reported, which the gate grades its findings against.
// The written report joins them per tool and category (OneRunPerCategory).
func (dst *Report) Merge(src *Report) {
	if src == nil {
		return
	}
	dst.Runs = append(dst.Runs, src.Runs...)
}

// OneRunPerCategory returns a copy of r holding one run per tool and category,
// in the order each first appears: trivy's fs scan and own-image scans join
// one trivy run, and each third-party image keeps its own, in its
// ImageCategory. That is the shape code scanning takes: codeql-action
// upload-sarif refuses a file holding two runs of one tool and
// automationDetails.id, and code scanning rejects a file of more than 20 runs,
// so report.WriteUploadSet splits the runs across files. A rule id several runs
// share keeps the first run's rule; an image scan's rule ids name its image, so
// each image keeps its own rule. The runs of r stay as they are.
func (r *Report) OneRunPerCategory() *Report {
	out := &Report{Schema: r.Schema, Version: r.Version, Runs: []Run{}}
	index := map[Category]int{}
	rules := map[Category]map[string]bool{}
	for _, run := range r.Runs {
		key := run.Category()
		i, seen := index[key]
		if !seen {
			i = len(out.Runs)
			index[key] = i
			rules[key] = map[string]bool{}
			driver := run.Tool.Driver
			driver.Rules = nil
			out.Runs = append(out.Runs, Run{Tool: Tool{Driver: driver}, Results: []Result{}, AutomationDetails: run.AutomationDetails})
		}
		joined := &out.Runs[i]
		for _, rule := range run.Tool.Driver.Rules {
			if !rules[key][rule.ID] {
				rules[key][rule.ID] = true
				joined.Tool.Driver.Rules = append(joined.Tool.Driver.Rules, rule)
			}
		}
		joined.Results = append(joined.Results, run.Results...)
	}
	return out
}

// Normalize guarantees the document validates against the SARIF schema before
// marshaling: every run's Results must be an array, never null. A tool or
// converter that leaves Results nil would otherwise emit "results": null, which
// downstream consumers (GitHub code scanning, DefectDojo) reject.
func (r *Report) Normalize() {
	if r.Runs == nil {
		r.Runs = []Run{}
	}
	for i := range r.Runs {
		if r.Runs[i].Results == nil {
			r.Runs[i].Results = []Result{}
		}
	}
}

// ResultCount totals findings across all runs.
func (r *Report) ResultCount() int {
	n := 0
	for _, run := range r.Runs {
		n += len(run.Results)
	}
	return n
}
