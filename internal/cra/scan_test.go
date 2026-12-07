// SPDX-License-Identifier: Apache-2.0

package cra

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/catenahq/scanctl/internal/exploited"
)

var scanNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// feedServer serves the KEV and EUVD lists and the EPSS scores, and counts the requests.
func feedServer(t *testing.T) (*exploited.Client, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/kev.json", func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		fmt.Fprint(w, `{"dateReleased":"2026-12-06T09:30:00Z","vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`)
	})
	mux.HandleFunc("/api/search", func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		fmt.Fprint(w, `{"items":[{"id":"EUVD-2026-1","aliases":"CVE-2026-0002\n"}]}`)
	})
	mux.HandleFunc("/epss.csv.gz", func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		gz.Write([]byte("cve,epss,percentile\nCVE-2026-0001,0.25000,0.90000\n"))
		gz.Close()
		w.Write(buf.Bytes())
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c := exploited.NewClient(srv.URL+"/kev.json", srv.URL)
	c.EPSSBulkURL = srv.URL + "/epss.csv.gz"
	return c, &n
}

// matcher writes a script standing in for a matcher binary: it appends its argv and its database directory to argv,
// copies the testdata file out (none when "") to the path after --output, prints "last words" on stderr and exits with
// exit.
func matcher(t *testing.T, out string, exit int) (bin, argv string) {
	t.Helper()
	dir := t.TempDir()
	bin, argv = filepath.Join(dir, "matcher"), filepath.Join(dir, "argv")
	cp := ""
	if out != "" {
		src, err := filepath.Abs(filepath.Join("testdata", "scan", out))
		if err != nil {
			t.Fatal(err)
		}
		cp = "cp '" + src + "' \"$o\"\n"
	}
	script := "#!/bin/sh\necho \"$@\" >> '" + argv + "'\necho \"db=$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY\" >> '" + argv + "'\n" +
		"for a; do [ \"$prev\" = --output ] && o=$a; prev=$a; done\n" + cp +
		"echo starting >&2\necho 'last words' >&2\nexit " + fmt.Sprint(exit) + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- a test stand-in for a matcher
		t.Fatal(err)
	}
	return bin, argv
}

func readArgv(t *testing.T, argv string) string {
	t.Helper()
	b, err := os.ReadFile(argv) // #nosec G304 -- under the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// options scans input with the two matchers given (a path, or "" for one that cannot be fetched), the feeds served by
// feedServer and a fresh cache.
func options(t *testing.T, input, trivy, osv string) Options {
	t.Helper()
	feeds, _ := feedServer(t)
	return Options{
		Input:     input,
		Lang:      "en",
		CacheRoot: t.TempDir(),
		Now:       scanNow,
		Bin: func(_ context.Context, tool string) (string, error) {
			bin := map[string]string{"trivy": trivy, "osv-scanner": osv}[tool]
			if bin == "" {
				return "", fmt.Errorf("%s fetch: no network", tool)
			}
			return bin, nil
		},
		SBOM: func(_ context.Context, _, out string) error {
			data, err := os.ReadFile("testdata/scan/sbom.cdx.json")
			if err != nil {
				return err
			}
			return os.WriteFile(out, data, 0o600)
		},
		Feeds:     feeds,
		HTTP:      http.DefaultClient,
		UserAgent: "scanctl/test",
	}
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const securityTxt = "Contact: mailto:security@acme.example\nExpires: 2027-03-01T00:00:00Z\nPolicy: https://acme.example/disclosure\n"

func statuses(r *Report) map[string]string {
	m := map[string]string{}
	for _, c := range r.Checklist {
		m[c.ID] = c.Status
	}
	return m
}

func TestScanGolden(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	osv, _ := matcher(t, "osv.json", 1)
	dir := writeTree(t, map[string]string{"docs/SECURITY.md": "# Security\n", ".well-known/security.txt": securityTxt})
	for _, lang := range []string{"en", "fr"} {
		o := options(t, dir, trivy, osv)
		o.Lang = lang
		r, err := Scan(context.Background(), o)
		if err != nil {
			t.Fatal(err)
		}
		var md bytes.Buffer
		ScanMarkdown(&md, r, lang)
		golden(t, "scan/report."+lang+".md", md.Bytes())
		if lang != "en" {
			continue
		}
		golden(t, "scan/report.json", indented(t, r))
		golden(t, "scan/report.sarif", indented(t, SARIF(r, lang, "sbom.cdx.json")))

		var ids []string
		for _, f := range r.Findings {
			ids = append(ids, f.ID+"/"+strings.Join(f.Aliases, ","))
		}
		if want := "CVE-2026-0001/GHSA-aaaa-bbbb-cccc CVE-2026-0002/GHSA-mmmm-mmmm-mmmm OSV-2026-1/ CVE-2026-0004/"; strings.Join(ids, " ") != want {
			t.Errorf("findings = %v, want %s: one per advisory group and component, exploited first, then by severity", ids, want)
		}
		if r.ExploitedCount != 2 || !r.KEVKnown || !r.EUVDKnown || r.KEVAsOf != "2026-12-06T09:30:00Z" || r.EUVDAsOf != "2026-12-07T12:00:00Z" {
			t.Errorf("exploited %d, kev %v %s, euvd %v %s", r.ExploitedCount, r.KEVKnown, r.KEVAsOf, r.EUVDKnown, r.EUVDAsOf)
		}
		if s := statuses(r); s["cvd_policy"] != StatusFound || s["contact"] != StatusPartlyFound || s["no_known_vulns"] != StatusGap || s["vuln_record"] != StatusNotCheckable {
			t.Errorf("statuses = %v", s)
		}
		for _, m := range r.Matchers[2:] {
			if !m.Ran || m.FetchedAt != "2026-12-07T12:00:00Z" || m.AgeHours == nil || *m.AgeHours != 0 || m.Reason != "" {
				t.Errorf("feed %+v, want a fresh copy and its time", m)
			}
		}
		if m := r.Matchers[2]; m.AsOf != "2026-12-06T09:30:00Z" {
			t.Errorf("KEV as of %q, want the catalogue's date", m.AsOf)
		}
	}
}

func indented(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func TestScanAsksTheMatchersForNoNetworkUseBeyondTheirDatabases(t *testing.T) {
	trivy, trivyArgv := matcher(t, "trivy.json", 0)
	osv, osvArgv := matcher(t, "osv.json", 0)
	o := options(t, "testdata/scan/sbom.cdx.json", trivy, osv)
	if _, err := Scan(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	tv := readArgv(t, trivyArgv)
	if !strings.HasPrefix(tv, "sbom --skip-version-check --disable-telemetry ") || !strings.Contains(tv, "--format json") ||
		!strings.Contains(tv, "--cache-dir "+filepath.Join(o.CacheRoot, "trivy")) || strings.Contains(tv, "--skip-db-update") {
		t.Errorf("trivy argv = %q", tv)
	}
	ov := readArgv(t, osvArgv)
	if !strings.HasPrefix(ov, "scan source -L ") || !strings.Contains(ov, "sbom.cdx.json --format json") ||
		!strings.Contains(ov, "--offline-vulnerabilities --download-offline-databases") || !strings.Contains(ov, "db="+filepath.Join(o.CacheRoot, "osv")) {
		t.Errorf("osv-scanner argv = %q", ov)
	}
}

func TestScanOfflineWithNoCacheSaysTheFeedsWereNotChecked(t *testing.T) {
	trivy, trivyArgv := matcher(t, "trivy.json", 0)
	osv, osvArgv := matcher(t, "osv.json", 1)
	o := options(t, "testdata/scan/sbom.cdx.json", trivy, osv)
	feeds, requests := feedServer(t)
	o.Feeds, o.Offline, o.Domain = feeds, true, "acme.example"
	r, err := Scan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d feed requests offline", n)
	}
	if tv := readArgv(t, trivyArgv); !strings.Contains(tv, "--skip-db-update --offline-scan") {
		t.Errorf("trivy argv = %q", tv)
	}
	if ov := readArgv(t, osvArgv); !strings.Contains(ov, " --offline\n") || strings.Contains(ov, "download") {
		t.Errorf("osv-scanner argv = %q", ov)
	}
	if r.KEVKnown || r.EUVDKnown || r.ExploitedCount != 0 || r.KEVAsOf != "" || r.EUVDAsOf != "" {
		t.Errorf("kev %v, euvd %v, exploited %d", r.KEVKnown, r.EUVDKnown, r.ExploitedCount)
	}
	for _, m := range r.Matchers[2:] {
		if m.Ran || !strings.Contains(m.Reason, "offline and no usable copy") {
			t.Errorf("feed %+v, want not checked with its reason", m)
		}
	}
	if len(r.SecurityPolicies) != 1 || r.SecurityPolicies[0].Found || !strings.Contains(r.SecurityPolicies[0].Reason, "offline") {
		t.Errorf("policies = %+v, want the domain not fetched offline", r.SecurityPolicies)
	}
	for _, c := range r.Checklist[4:6] {
		if c.Status != StatusNotCheckable || !strings.Contains(c.Reason, "The security.txt of the domain was not read: offline") {
			t.Errorf("%s: %s %q, want not checkable with the reason", c.ID, c.Status, c.Reason)
		}
	}
	var md bytes.Buffer
	ScanMarkdown(&md, r, "en")
	for _, want := range []string{"could not be fetched, so this is not evidence", "CISA KEV: not run, offline and no usable copy"} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("Markdown lacks %q:\n%s", want, md.String())
		}
	}
}

func TestScanKeepsTheResultsOfTheMatcherThatRan(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	osv, _ := matcher(t, "", 127)
	r, err := Scan(context.Background(), options(t, "testdata/scan/sbom.cdx.json", trivy, osv))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 2 || r.Findings[0].ID != "CVE-2026-0001" || len(r.Findings[0].Aliases) != 1 {
		t.Errorf("findings = %+v, want trivy's", r.Findings)
	}
	if m := r.Matchers[1]; m.Name != "osv-scanner" || m.Ran || !strings.Contains(m.Reason, "exit status 127: last words") {
		t.Errorf("osv-scanner = %+v, want not run with its reason", m)
	}
}

func TestScanWithNoMatcherIsAnError(t *testing.T) {
	osv, _ := matcher(t, "", 2)
	_, err := Scan(context.Background(), options(t, "testdata/scan/sbom.cdx.json", "", osv))
	if !errors.Is(err, ErrNoMatcher) || !strings.Contains(err.Error(), "trivy: trivy fetch: no network") ||
		!strings.Contains(err.Error(), "osv-scanner: exit status 2") {
		t.Errorf("err = %v", err)
	}
}

func TestScanWithoutAPolicyFileReportsGaps(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	r, err := Scan(context.Background(), options(t, writeTree(t, map[string]string{"README.md": "x"}), trivy, ""))
	if err != nil {
		t.Fatal(err)
	}
	if s := statuses(r); s["cvd_policy"] != StatusGap || s["contact"] != StatusGap {
		t.Errorf("statuses = %v", s)
	}
	if len(r.SecurityPolicies) != 2 || r.SecurityPolicies[0].Found || r.SecurityPolicies[1].Found ||
		!strings.Contains(r.SecurityPolicies[0].Reason, "SECURITY.md") || !strings.Contains(r.SecurityPolicies[1].Reason, "security.txt") {
		t.Errorf("policies = %+v", r.SecurityPolicies)
	}
}

func TestScanLintsTheSecurityTxtOfTheDirectory(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	o := options(t, writeTree(t, map[string]string{"security.txt": "Contact: http://acme.example/report\n"}), trivy, "")
	o.Lang = "fr"
	r, err := Scan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	p := r.SecurityPolicies[1]
	var texts []string
	for _, f := range p.Findings {
		texts = append(texts, f.Level+": "+f.Text)
	}
	got := strings.Join(texts, "\n")
	if !p.Found || p.URL != "security.txt" || !strings.Contains(got, "error: Une adresse web de Contact doit utiliser https") ||
		!strings.Contains(got, "error: Le fichier n'a pas de champ Expires") || strings.Contains(got, "text/plain") {
		t.Errorf("policy %+v, findings:\n%s", p, got)
	}
	if s := statuses(r); s["cvd_policy"] != StatusGap || s["contact"] != StatusPartlyFound {
		t.Errorf("statuses = %v: a Contact field and no policy", s)
	}
	if c := r.Checklist[5]; c.ID != "contact" || !strings.Contains(c.Reason, "Contact de sécurité trouvé ; le point de contact unique") {
		t.Errorf("contact %+v, want the part a scan cannot check", c)
	}
}

func TestScanCountsOnlyASecurityMdThatIsNotBlank(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	r, err := Scan(context.Background(), options(t, writeTree(t, map[string]string{"SECURITY.md": " \n\t\n", "docs/SECURITY.md": ""}), trivy, ""))
	if err != nil {
		t.Fatal(err)
	}
	if s := statuses(r); s["cvd_policy"] != StatusGap || r.SecurityPolicies[0].Found || r.SecurityPolicies[0].Reason != "docs/SECURITY.md is empty" {
		t.Errorf("statuses %v, policy %+v", s, r.SecurityPolicies[0])
	}
}

// A domain asked for and not read leaves the items it would show not checkable, never a gap.
func TestScanOfADirectoryWithAnUnreadDomainHasNoPolicyGap(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := strings.TrimPrefix(srv.URL, "http://")
	srv.Close()
	for name, o := range map[string]Options{"offline": options(t, t.TempDir(), trivy, ""), "unreachable": options(t, t.TempDir(), trivy, "")} {
		o.Domain, o.Offline = addr, name == "offline"
		r, err := Scan(context.Background(), o)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range r.Checklist[4:6] {
			if c.Status != StatusNotCheckable || !strings.HasPrefix(c.Reason, "The security.txt of the domain was not read: ") {
				t.Errorf("%s: %s %s %q", name, c.ID, c.Status, c.Reason)
			}
		}
	}
}

func TestScanOfAMissingPathIsAnErrorAndAnImageGoesToSyft(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	for _, input := range []string{"./none.json", "../none", "/none/sbom.json", "~/sbom.json", "testdata/none.json"} {
		o := options(t, input, trivy, "")
		o.SBOM = func(context.Context, string, string) error { return errors.New("syft must not run for a path") }
		if _, err := Scan(context.Background(), o); !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), "no such file or directory") {
			t.Errorf("%s: err = %v", input, err)
		}
	}
	for _, input := range []string{"alpine", "ghcr.io/acme/app:1.0", "registry.example:5000/acme/app@sha256:" + strings.Repeat("a", 64)} {
		o := options(t, input, trivy, "")
		var got string
		sbom := o.SBOM
		o.SBOM = func(ctx context.Context, source, out string) error { got = source; return sbom(ctx, source, out) }
		if _, err := Scan(context.Background(), o); err != nil || got != input {
			t.Errorf("%s: syft got %q, err %v", input, got, err)
		}
	}
}

func TestScanOfflineReadsAnImageOnlyFromDisk(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	o := options(t, "ghcr.io/acme/app:1.0", trivy, "")
	o.Offline = true
	o.SBOM = func(context.Context, string, string) error {
		return errors.New("syft must not run offline for an image reference")
	}
	_, err := Scan(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "offline scans read an image saved to disk") ||
		!strings.Contains(err.Error(), "docker save -o image.tar ghcr.io/acme/app:1.0") {
		t.Errorf("err = %v", err)
	}
	archive := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(archive, []byte("\x00tar"), 0o600); err != nil {
		t.Fatal(err)
	}
	o = options(t, archive, trivy, "")
	o.Offline = true
	if _, err := Scan(context.Background(), o); err != nil {
		t.Errorf("an image archive offline: %v", err)
	}
}

func TestScanOfflineSaysTheFeedsAreCachedCopies(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	o := options(t, "testdata/scan/sbom.cdx.json", trivy, "")
	o.Now = scanNow.Add(-5 * time.Hour)
	if _, err := Scan(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	o.Now, o.Offline, o.Lang = scanNow, true, "fr"
	r, err := Scan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range r.Matchers[2:] {
		if !m.Ran || m.FetchedAt != "2026-12-07T07:00:00Z" || *m.AgeHours != 5 || m.Reason != "hors ligne, non actualisée" {
			t.Errorf("feed %+v", m)
		}
	}
	var md bytes.Buffer
	ScanMarkdown(&md, r, "fr")
	if want := "- CISA KEV : copie récupérée le 2026-12-07T07:00:00Z, âge 5 h (hors ligne, non actualisée)."; !strings.Contains(md.String(), want) {
		t.Errorf("Markdown lacks %q:\n%s", want, md.String())
	}
}

func TestScanReadsTheSecurityTxtOfTheDomain(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, securityTxt)
	}))
	t.Cleanup(srv.Close)
	trivy, _ := matcher(t, "trivy.json", 0)
	o := options(t, "testdata/scan/sbom.cdx.json", trivy, "")
	o.Domain, o.HTTP = strings.TrimPrefix(srv.URL, "https://"), srv.Client()
	r, err := Scan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.SecurityPolicies) != 1 || !r.SecurityPolicies[0].Found || r.SecurityPolicies[0].URL != srv.URL+"/.well-known/security.txt" {
		t.Errorf("policies = %+v", r.SecurityPolicies)
	}
	if s := statuses(r); s["cvd_policy"] != StatusFound || s["contact"] != StatusPartlyFound {
		t.Errorf("statuses = %v", s)
	}
	o.Domain = "a/b"
	if _, err := Scan(context.Background(), o); err == nil {
		t.Error("a domain that makes no address is an error")
	}
}

func TestScanOfAnSBOMFileCannotCheckThePolicyAndWritesTheSBOMUsed(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	o := options(t, "testdata/scan/sbom.cdx.json", trivy, "")
	o.SBOMOut = filepath.Join(t.TempDir(), "out.json")
	o.SBOM = func(context.Context, string, string) error { return errors.New("syft must not run for an SBOM file") }
	r, err := Scan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if s := statuses(r); s["cvd_policy"] != StatusNotCheckable || s["contact"] != StatusNotCheckable || len(r.SecurityPolicies) != 0 {
		t.Errorf("statuses %v, policies %+v", s, r.SecurityPolicies)
	}
	in, _ := os.ReadFile("testdata/scan/sbom.cdx.json")
	if out, err := os.ReadFile(o.SBOMOut); err != nil || !bytes.Equal(in, out) {
		t.Errorf("-sbom wrote %q, %v", out, err)
	}
	if r.ComponentCount != 3 || r.Quality.Unchecked != 1 || r.ProductName != "acme-app" {
		t.Errorf("count %d, unchecked %d, product %q", r.ComponentCount, r.Quality.Unchecked, r.ProductName)
	}
}

func TestScanHandsAnythingButAnSBOMFileToSyft(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	archive := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(archive, []byte("\x00tar"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"alpine:3.21", archive} {
		o := options(t, input, trivy, "")
		var got string
		sbom := o.SBOM
		o.SBOM = func(ctx context.Context, source, out string) error { got = source; return sbom(ctx, source, out) }
		if _, err := Scan(context.Background(), o); err != nil || got != input {
			t.Errorf("%s: syft got %q, err %v", input, got, err)
		}
	}
}

func TestScanOfAnUnreadableSBOMIsAnError(t *testing.T) {
	trivy, _ := matcher(t, "trivy.json", 0)
	bad := filepath.Join(t.TempDir(), "bom.json")
	if err := os.WriteFile(bad, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Scan(context.Background(), options(t, bad, trivy, "")); err == nil || !strings.Contains(err.Error(), "unsupported spec version") {
		t.Errorf("err = %v", err)
	}
	o := options(t, "alpine:3.21", trivy, "")
	o.SBOM = func(context.Context, string, string) error { return errors.New("syft scan: no such image") }
	if _, err := Scan(context.Background(), o); err == nil || !strings.Contains(err.Error(), "no such image") {
		t.Errorf("err = %v", err)
	}
}

func TestSARIFLevelsAndCitations(t *testing.T) {
	r := &Report{
		Findings:  []Finding{{ID: "CVE-1", Exploited: true}, {ID: "CVE-2"}, {ID: "CVE-2"}},
		Checklist: ChecklistIn("fr"),
	}
	r.Checklist[0].Status = StatusGap
	r.Checklist[1].Status = StatusFound
	run := SARIF(r, "fr", "sbom.cdx.json").Runs[0]
	var levels []string
	for _, res := range run.Results {
		levels = append(levels, res.RuleID+"="+res.Level)
		if len(res.Locations) != 1 || res.Locations[0].PhysicalLocation.ArtifactLocation.URI != "sbom.cdx.json" {
			t.Errorf("%s: locations %+v, want the artifact", res.RuleID, res.Locations)
		}
	}
	if got := strings.Join(levels, " "); run.Tool.Driver.Name != "scanctl-cra" || got != "CVE-1=error CVE-2=warning CVE-2=warning vuln_record=note" {
		t.Errorf("%s: %s", run.Tool.Driver.Name, got)
	}
	if rules := run.Tool.Driver.Rules; len(rules) != 3 || rules[2].HelpURI != "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/fra#anx_I" {
		t.Errorf("rules = %+v", rules)
	}
}

func TestArtifactURI(t *testing.T) {
	abs, err := filepath.Abs("testdata/scan/sbom.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ input, sbomOut, want string }{
		{"testdata/scan/sbom.cdx.json", "", "testdata/scan/sbom.cdx.json"},
		{"./testdata/scan/", "", "testdata/scan"},
		{abs, "", "file://" + filepath.ToSlash(abs)},
		{"alpine:3.21", "", "image/alpine:3.21"},
		{"alpine:3.21", "out/my sbom.json", "out/my%20sbom.json"},
		{"testdata", "a:b.json", "./a:b.json"},
	} {
		if got := ArtifactURI(c.input, c.sbomOut); got != c.want {
			t.Errorf("ArtifactURI(%q, %q) = %q, want %q", c.input, c.sbomOut, got, c.want)
		}
	}
}
