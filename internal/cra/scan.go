// SPDX-License-Identifier: Apache-2.0

package cra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/catenahq/scanctl/internal/exploited"
	"github.com/catenahq/scanctl/internal/runner"
	"github.com/catenahq/scanctl/internal/sbom"
	"github.com/catenahq/scanctl/internal/securitytxt"
)

// ErrNoMatcher is a scan in which no vulnerability matcher ran: its report would say nothing about vulnerabilities.
var ErrNoMatcher = errors.New("no vulnerability matcher ran")

// Options are the inputs of a scan.
type Options struct {
	// Input is a directory, an SBOM file, or an image reference.
	Input string
	// Offline reads only the cache: no scanner database, feed or security.txt is fetched.
	Offline bool
	// Domain is a host whose /.well-known/security.txt is read; "" for none.
	Domain string
	// Lang is the language of the report's texts, "en" or "fr".
	Lang string
	// SBOMOut, when set, is where the SBOM the scan used is written.
	SBOMOut string
	// CacheRoot holds the scanner databases (trivy/, osv/) and the feeds (feeds/).
	CacheRoot string
	// Now is the time an Expires date of a security.txt and the age of the feeds are read against.
	Now time.Time
	// Bin returns the path of the binary of a matcher, "trivy" or "osv-scanner".
	Bin func(ctx context.Context, tool string) (string, error)
	// SBOM writes a CycloneDX JSON SBOM of source, a directory or an image reference, to out.
	SBOM func(ctx context.Context, source, out string) error
	// Feeds is where the exploited-vulnerability lists and the EPSS scores are read from.
	Feeds *exploited.Client
	// HTTP fetches the security.txt of Domain, sent with UserAgent.
	HTTP      *http.Client
	UserAgent string
}

// Scan checks the input: its SBOM (read, or made with Options.SBOM), the vulnerabilities trivy and osv-scanner match
// in it, which of them the KEV and EUVD lists say are exploited, the security policy files, and the checklist. The
// SBOM goes to the matchers on this machine only. A matcher that did not run and a feed with no usable copy are listed
// with their reason in Matchers. The error is an input that cannot be read, a domain that makes no address, or
// ErrNoMatcher.
func Scan(ctx context.Context, o Options) (*Report, error) {
	fi, statErr := os.Stat(o.Input)
	dir := ""
	if statErr == nil && fi.IsDir() {
		dir = o.Input
	}
	policies, cvdFound, contactFound, looked, err := readPolicies(ctx, o, dir)
	if err != nil {
		return nil, err
	}

	work, err := os.MkdirTemp("", "scanctl-cra-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	data, err := readSBOM(ctx, o, statErr == nil && fi.Mode().IsRegular(), work)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", o.Input, err)
	}
	s, err := sbom.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", o.Input, err)
	}
	if o.SBOMOut != "" {
		// #nosec G306 -- an SBOM lists package names and versions; 0644 is intentional
		if err := os.WriteFile(o.SBOMOut, data, 0o644); err != nil {
			return nil, err
		}
	}
	// osv-scanner tells an SBOM from a lockfile by its file name.
	name := "sbom.cdx.json"
	if s.Format == sbom.FormatSPDX {
		name = "sbom.spdx.json"
	}
	sbomPath := filepath.Join(work, name)
	if err := os.WriteFile(sbomPath, data, 0o600); err != nil {
		return nil, err
	}

	var raws []rawFinding
	var matchers []Matcher
	var reasons []string
	for _, m := range []func(context.Context, Options, string, string) ([]rawFinding, Matcher){runTrivy, runOSV} {
		found, matcher := m(ctx, o, sbomPath, work)
		raws = append(raws, found...)
		matchers = append(matchers, matcher)
		if !matcher.Ran {
			reasons = append(reasons, matcher.Name+": "+matcher.Reason)
		}
	}
	if len(reasons) == len(matchers) {
		return nil, fmt.Errorf("%w: %s", ErrNoMatcher, strings.Join(reasons, "; "))
	}

	feeds := exploited.Load(ctx, o.Feeds, filepath.Join(o.CacheRoot, "feeds"), o.Offline, o.Now)
	for _, f := range []struct {
		name string
		st   exploited.State
	}{{"CISA KEV", feeds.KEV.State}, {"ENISA EUVD", feeds.EUVD.State}, {"FIRST EPSS", feeds.EPSS.State}} {
		m := Matcher{Name: f.name, Ran: f.st.Known}
		if !f.st.Known && f.st.Err != nil {
			m.Reason = f.st.Err.Error()
		}
		matchers = append(matchers, m)
	}

	q := sbom.Quality(s)
	r := &Report{
		Format:         s.Format,
		ProductName:    s.Product.Name,
		ProductVersion: s.Product.Version,
		ComponentCount: len(s.Components),
		Quality: Quality{NoVersion: q.NoVersion, NoPURL: q.NoPURL, NoSupplier: q.NoSupplier, Relationships: q.Relationships,
			Timestamp: q.Timestamp, Tool: q.Tool},
		KEVKnown:         feeds.KEV.Known,
		EUVDKnown:        feeds.EUVD.Known,
		Findings:         merge(raws, s.Components, feeds),
		Matchers:         matchers,
		SecurityPolicies: policies,
		Checklist:        ChecklistIn(o.Lang),
	}
	for _, c := range s.Components {
		if c.PURL == "" || c.Version == "" {
			r.Quality.Unchecked++
		}
	}
	if feeds.KEV.Known && !feeds.KEV.AsOf.IsZero() {
		r.KEVAsOf = feeds.KEV.AsOf.UTC().Format(time.RFC3339)
	}
	if feeds.EUVD.Known {
		r.EUVDAsOf = feeds.EUVD.FetchedAt.UTC().Format(time.RFC3339)
	}
	for _, f := range r.Findings {
		if f.Exploited {
			r.ExploitedCount++
		}
	}
	for i := range r.Checklist {
		switch r.Checklist[i].ID {
		case "cvd_policy":
			r.Checklist[i].Status = status(cvdFound, looked)
		case "contact":
			r.Checklist[i].Status = status(contactFound, looked)
		case "no_known_vulns":
			r.Checklist[i].Status = status(false, len(r.Findings) > 0)
		default:
			r.Checklist[i].Status = StatusNotCheckable
		}
	}
	return r, nil
}

// status is StatusFound when found, else StatusGap when the scan looked, else StatusNotCheckable.
func status(found, looked bool) string {
	switch {
	case found:
		return StatusFound
	case looked:
		return StatusGap
	}
	return StatusNotCheckable
}

// readSBOM returns the SBOM of the input. A file that starts as JSON or XML, or is empty, is read as an SBOM; a
// directory, any other file and anything else go to Options.SBOM.
func readSBOM(ctx context.Context, o Options, isFile bool, work string) ([]byte, error) {
	if isFile {
		f, err := os.Open(o.Input) // #nosec G304 -- the file the user asked to scan
		if err != nil {
			return nil, err
		}
		head := make([]byte, 512)
		n, err := io.ReadFull(f, head)
		_ = f.Close()
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if t := bytes.TrimSpace(head[:n]); len(t) == 0 || t[0] == '{' || t[0] == '<' {
			return os.ReadFile(o.Input) // #nosec G304 -- the file the user asked to scan
		}
	}
	out := filepath.Join(work, "syft.cdx.json")
	if err := o.SBOM(ctx, o.Input, out); err != nil {
		return nil, err
	}
	return os.ReadFile(out) // #nosec G304 -- our own temporary file
}

// readPolicies looks for the security policy files: SECURITY.md and security.txt in dir (when the input is one), and
// the security.txt of Options.Domain. cvdFound is a SECURITY.md or a security.txt Policy field, contactFound a
// security.txt Contact field; looked is whether the scan could look for them at all.
func readPolicies(ctx context.Context, o Options, dir string) (policies []SecurityPolicy, cvdFound, contactFound, looked bool, err error) {
	policies = []SecurityPolicy{}
	read := func(url string, lint securitytxt.Report) {
		p := SecurityPolicy{URL: url, Found: true, Linted: true, Findings: []PolicyFinding{}}
		for _, f := range lint.Findings {
			p.Findings = append(p.Findings, PolicyFinding{Level: f.Level, Text: securitytxt.Describe(o.Lang, f)})
		}
		policies = append(policies, p)
		cvdFound = cvdFound || lint.Has("policy")
		contactFound = contactFound || lint.Has("contact")
	}
	if dir != "" {
		looked = true
		md := SecurityPolicy{Reason: text(o.Lang, "policy.no.md"), Findings: []PolicyFinding{}}
		for _, rel := range []string{"SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"} {
			if fi, err := os.Stat(filepath.Join(dir, rel)); err == nil && fi.Mode().IsRegular() {
				md = SecurityPolicy{URL: rel, Found: true, Findings: []PolicyFinding{}}
				cvdFound = true
				break
			}
		}
		policies = append(policies, md)
		txt := false
		for _, rel := range []string{".well-known/security.txt", "security.txt"} {
			body, err := readHead(filepath.Join(dir, rel), securitytxt.MaxBody)
			if err == nil {
				// A file on disk has no Content-Type: it is read as the one RFC 9116 asks for.
				read(rel, securitytxt.Lint(body, "", "text/plain; charset=utf-8", o.Now))
				txt = true
				break
			}
		}
		if !txt {
			policies = append(policies, SecurityPolicy{Reason: text(o.Lang, "policy.no.txt"), Findings: []PolicyFinding{}})
		}
	}
	if o.Domain == "" {
		return policies, cvdFound, contactFound, looked, nil
	}
	addr := "https://" + o.Domain + "/.well-known/security.txt"
	if o.Offline {
		policies = append(policies, SecurityPolicy{URL: addr, Reason: fmt.Sprintf(text(o.Lang, "policy.offline"), addr), Findings: []PolicyFinding{}})
		return policies, cvdFound, contactFound, looked, nil
	}
	f, err := securitytxt.Fetch(ctx, o.HTTP, o.Domain, o.UserAgent)
	if err != nil {
		return nil, false, false, false, fmt.Errorf("domain %q: %w", o.Domain, err)
	}
	if f.URL == "" {
		f.URL = addr
	}
	switch f.Kind {
	case securitytxt.KindOK:
		looked = true
		read(f.URL, securitytxt.Check(o.Domain, f, o.Now))
	case securitytxt.KindNotFound:
		looked = true
		policies = append(policies, SecurityPolicy{URL: f.URL, Reason: fmt.Sprintf(text(o.Lang, "policy.absent"), f.URL), Findings: []PolicyFinding{}})
	default:
		policies = append(policies, SecurityPolicy{URL: f.URL, Reason: fmt.Sprintf(text(o.Lang, "policy.unreach"), f.URL), Findings: []PolicyFinding{}})
	}
	return policies, cvdFound, contactFound, looked, nil
}

// readHead reads at most limit bytes of the regular file at path.
func readHead(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a fixed name inside the directory the user asked to scan
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// rawFinding is one vulnerability a matcher reported for one package: its IDs (the advisory and its aliases).
type rawFinding struct {
	ids                 []string
	summary, severity   string
	fixed               []string
	name, version, purl string
}

// runTrivy matches the SBOM with trivy sbom; its database sits in the cache root's trivy/.
func runTrivy(ctx context.Context, o Options, sbomPath, work string) ([]rawFinding, Matcher) {
	m := Matcher{Name: "trivy"}
	out := filepath.Join(work, "trivy.json")
	db := filepath.Join(o.CacheRoot, "trivy")
	args := runner.TrivyArgs("sbom", "--quiet", "--format", "json", "--output", out, "--cache-dir", db)
	if o.Offline {
		args = append(args, "--skip-db-update", "--offline-scan")
	}
	data, reason := runMatcher(ctx, o, "trivy", append(args, sbomPath), nil, out, db, 0)
	if reason != "" {
		m.Reason = reason
		return nil, m
	}
	var doc struct {
		Results []struct {
			Vulnerabilities []struct {
				VulnerabilityID  string
				VendorIDs        []string
				PkgName          string
				PkgIdentifier    struct{ PURL string }
				InstalledVersion string
				FixedVersion     string
				Title            string
				Severity         string
			}
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		m.Reason = "unreadable output: " + err.Error()
		return nil, m
	}
	var found []rawFinding
	for _, res := range doc.Results {
		for _, v := range res.Vulnerabilities {
			f := rawFinding{ids: append([]string{v.VulnerabilityID}, v.VendorIDs...), summary: v.Title, severity: v.Severity,
				name: v.PkgName, version: v.InstalledVersion, purl: v.PkgIdentifier.PURL}
			for _, x := range strings.Split(v.FixedVersion, ",") {
				if x = strings.TrimSpace(x); x != "" {
					f.fixed = append(f.fixed, x)
				}
			}
			found = append(found, f)
		}
	}
	m.Ran = true
	return found, m
}

// runOSV matches the SBOM with osv-scanner against its offline database in the cache root's osv/, which it
// downloads when online: the package list is never sent to the OSV API. Withdrawn advisories are left out.
func runOSV(ctx context.Context, o Options, sbomPath, work string) ([]rawFinding, Matcher) {
	m := Matcher{Name: "osv-scanner"}
	out := filepath.Join(work, "osv.json")
	db := filepath.Join(o.CacheRoot, "osv")
	args := []string{"scan", "source", "-L", sbomPath, "--format", "json", "--output", out}
	if o.Offline {
		args = append(args, "--offline")
	} else {
		args = append(args, "--offline-vulnerabilities", "--download-offline-databases")
	}
	// Exit 1 is osv-scanner's "vulnerabilities found".
	data, reason := runMatcher(ctx, o, "osv-scanner", args, []string{"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=" + db}, out, db, 1)
	if reason != "" {
		m.Reason = reason
		return nil, m
	}
	var doc struct {
		Results []struct {
			Packages []struct {
				Package struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					PURL    string `json:"purl"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID        string   `json:"id"`
					Aliases   []string `json:"aliases"`
					Summary   string   `json:"summary"`
					Withdrawn string   `json:"withdrawn"`
					Affected  []struct {
						Package struct {
							Name string `json:"name"`
						} `json:"package"`
						Ranges []struct {
							Events []struct {
								Fixed string `json:"fixed"`
							} `json:"events"`
						} `json:"ranges"`
					} `json:"affected"`
					DatabaseSpecific map[string]any `json:"database_specific"`
				} `json:"vulnerabilities"`
				Groups []struct {
					IDs         []string `json:"ids"`
					MaxSeverity string   `json:"max_severity"`
				} `json:"groups"`
			} `json:"packages"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		m.Reason = "unreadable output: " + err.Error()
		return nil, m
	}
	var found []rawFinding
	for _, res := range doc.Results {
		for _, p := range res.Packages {
			for _, v := range p.Vulnerabilities {
				if v.Withdrawn != "" {
					continue
				}
				f := rawFinding{ids: append([]string{v.ID}, v.Aliases...), summary: v.Summary,
					name: p.Package.Name, version: p.Package.Version, purl: p.Package.PURL}
				if s, ok := v.DatabaseSpecific["severity"].(string); ok {
					f.severity = s
				}
				for _, g := range p.Groups {
					if f.severity == "" && contains(g.IDs, v.ID) {
						f.severity = cvssWord(g.MaxSeverity)
					}
				}
				for _, a := range v.Affected {
					if a.Package.Name != "" && a.Package.Name != p.Package.Name {
						continue
					}
					for _, r := range a.Ranges {
						for _, e := range r.Events {
							if e.Fixed != "" {
								f.fixed = append(f.fixed, e.Fixed)
							}
						}
					}
				}
				found = append(found, f)
			}
		}
	}
	m.Ran = true
	return found, m
}

// cvssWord is the severity word of a CVSS score; "" when score is no number.
func cvssWord(score string) string {
	n, err := strconv.ParseFloat(strings.TrimSpace(score), 64)
	switch {
	case err != nil:
		return ""
	case n >= 9:
		return "critical"
	case n >= 7:
		return "high"
	case n >= 4:
		return "medium"
	case n > 0:
		return "low"
	}
	return ""
}

// runMatcher runs the matcher tool with args (and env added to scanctl's) and returns its output file. An exit status
// above okExit, or no output, is a failure; reason then says why.
func runMatcher(ctx context.Context, o Options, tool string, args, env []string, out, db string, okExit int) ([]byte, string) {
	bin, err := o.Bin(ctx, tool)
	if err != nil {
		return nil, err.Error()
	}
	if err := os.MkdirAll(db, 0o750); err != nil {
		return nil, err.Error()
	}
	// #nosec G204 -- bin is the pinned matcher; args are fixed flags and paths of our own
	cmd := exec.CommandContext(ctx, bin, args...)
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	diag, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !(errors.As(err, &exit) && exit.ExitCode() > 0 && exit.ExitCode() <= okExit) {
		return nil, fmt.Sprintf("%v: %s", err, lastLine(diag))
	}
	data, err := os.ReadFile(out) // #nosec G304 -- our own temporary file
	if err != nil {
		return nil, fmt.Sprintf("no output: %s", lastLine(diag))
	}
	return data, ""
}

// lastLine is the last line of a tool's output that is not blank, where tools put the reason they stopped.
func lastLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// severityRank orders severities, most severe first; any other severity comes last.
var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "moderate": 2, "low": 3}

func rank(severity string) int {
	if n, ok := severityRank[severity]; ok {
		return n
	}
	return len(severities)
}

// componentKey names a component across the SBOM and the matchers: its package URL without version and qualifiers,
// else its name, followed by its version.
func componentKey(purl, name, version string) string {
	if b := sbom.BasePURL(purl); b != "" {
		return b + "@" + version
	}
	return strings.ToLower(name) + "@" + version
}

// merge joins the raw findings of one component that share an ID into one finding, flags the exploited ones from the
// KEV and EUVD lists, scores them from EPSS, and sorts them: exploited first, then by severity, then by ID.
func merge(raws []rawFinding, components []sbom.Component, feeds exploited.Feeds) []Finding {
	type group struct {
		ids  map[string]bool
		raws []rawFinding
	}
	byKey := map[string][]*group{}
	var keys []string
	for _, r := range raws {
		key := componentKey(r.purl, r.name, r.version)
		if _, ok := byKey[key]; !ok {
			keys = append(keys, key)
		}
		joined := &group{ids: map[string]bool{}, raws: []rawFinding{r}}
		for _, id := range r.ids {
			if id != "" {
				joined.ids[id] = true
			}
		}
		var rest []*group
		for _, g := range byKey[key] {
			shared := false
			for id := range g.ids {
				shared = shared || joined.ids[id]
			}
			if !shared {
				rest = append(rest, g)
				continue
			}
			for id := range g.ids {
				joined.ids[id] = true
			}
			joined.raws = append(g.raws, joined.raws...)
		}
		byKey[key] = append(rest, joined)
	}

	sbomComponents := map[string]sbom.Component{}
	for _, c := range components {
		sbomComponents[componentKey(c.PURL, c.Name, c.Version)] = c
	}
	out := []Finding{}
	for _, key := range keys {
		for _, g := range byKey[key] {
			out = append(out, finding(g.ids, g.raws, sbomComponents[key], feeds))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case a.Exploited != b.Exploited:
			return a.Exploited
		case rank(a.Severity) != rank(b.Severity):
			return rank(a.Severity) < rank(b.Severity)
		case a.ID != b.ID:
			return a.ID < b.ID
		case a.Component.Name != b.Component.Name:
			return a.Component.Name < b.Component.Name
		}
		return a.Component.Version < b.Component.Version
	})
	return out
}

// finding is one merged finding: a CVE ID when the group has one, the other IDs as aliases, the highest severity, the
// first summary, every fixed version, and the SBOM's component (the matcher's own when the SBOM has none to match).
func finding(ids map[string]bool, raws []rawFinding, c sbom.Component, feeds exploited.Feeds) Finding {
	all := make([]string, 0, len(ids))
	for id := range ids {
		all = append(all, id)
	}
	sort.Strings(all)
	primary := all[0]
	for _, id := range all {
		if strings.HasPrefix(id, "CVE-") {
			primary = id
			break
		}
	}
	f := Finding{ID: primary, Aliases: []string{}, Fixed: []string{}, Component: c}
	for _, id := range all {
		if id != primary {
			f.Aliases = append(f.Aliases, id)
		}
	}
	if f.Component.Name == "" {
		f.Component = sbom.Component{Name: raws[0].name, Version: raws[0].version, PURL: raws[0].purl}
	}
	fixed := map[string]bool{}
	for _, r := range raws {
		if s := strings.ToLower(r.severity); s != "" && (f.Severity == "" || rank(s) < rank(f.Severity)) {
			f.Severity = s
		}
		if f.Summary == "" {
			f.Summary = r.summary
		}
		for _, x := range r.fixed {
			if !fixed[x] {
				fixed[x] = true
				f.Fixed = append(f.Fixed, x)
			}
		}
	}
	if f.Severity == "moderate" {
		f.Severity = "medium"
	}
	sort.Strings(f.Fixed)
	f.Exploited = exploited.Listed(f.ID, f.Aliases, feeds.KEV, feeds.EUVD)
	for _, id := range all {
		if s, ok := feeds.EPSS.Lookup(id); ok && (f.EPSS == nil || s.EPSS > *f.EPSS) {
			score := s.EPSS
			f.EPSS = &score
		}
	}
	return f
}
