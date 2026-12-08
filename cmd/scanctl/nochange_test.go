package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/catenahq/scanctl/internal/config"
	"github.com/catenahq/scanctl/internal/gate"
	"github.com/catenahq/scanctl/internal/runner"
	"github.com/catenahq/scanctl/internal/sarif"
)

// fakeRegistry serves tags per repository and a creation time per ref (zero,
// which counts as aged, when unset); err fails every call.
type fakeRegistry struct {
	tags    map[string][]string
	created map[string]time.Time
	err     error
	calls   int
}

func (f *fakeRegistry) Tags(_ context.Context, repo string) ([]string, error) {
	f.calls++
	return f.tags[repo], f.err
}

func (f *fakeRegistry) Created(_ context.Context, ref string) (time.Time, error) {
	f.calls++
	return f.created[ref], f.err
}

func useRegistry(t *testing.T, f *fakeRegistry) {
	t.Helper()
	old := pinRegistry
	pinRegistry = f
	t.Cleanup(func() { pinRegistry = old })
}

// useScan makes the candidate scan report, for each image it is asked to
// scan, the findings found holds under that ref; failed is its Failed map.
// It returns the images each call scanned.
func useScan(t *testing.T, found map[string][]sarif.Result, failed map[string]string) *[][]string {
	t.Helper()
	var calls [][]string
	old := scanCandidates
	scanCandidates = func(_ context.Context, _ string, cfg config.Config, _ runner.Lock) (*runner.Outcome, error) {
		if len(cfg.ImagePins) > 0 || len(cfg.OwnImages) > 0 {
			t.Errorf("candidate scan got pins %v or own images %v", cfg.ImagePins, cfg.OwnImages)
		}
		calls = append(calls, cfg.Images)
		out := &runner.Outcome{Report: sarif.New(), Skipped: map[string]string{}, Failed: map[string]string{},
			Incomplete: map[sarif.Category]bool{}}
		for k, v := range failed {
			out.Failed[k] = v
		}
		for _, ref := range cfg.Images {
			if out.Failed[ref] != "" {
				continue
			}
			out.Report.Runs = append(out.Report.Runs, imageRun(ref, found[ref]...))
		}
		return out, nil
	}
	t.Cleanup(func() { scanCandidates = old })
	return &calls
}

// vuln is a trivy image vulnerability in pkg with a fixed version, under the
// rule id an image scan gives it, from image under prop.
func vuln(cve, pkg, score, prop, image string) sarif.Result {
	return sarif.Result{
		RuleID:  cve + "/" + sarif.ImageRepo(image),
		Level:   sarif.LevelError,
		Message: sarif.Message{Text: fmt.Sprintf("Package: %s\nInstalled Version: 1\nVulnerability %s\nSeverity: HIGH\nFixed Version: 2\nLink: x", pkg, cve)},
		Properties: map[string]any{
			"security-severity": score,
			prop:                image,
		},
	}
}

func imageRun(ref string, results ...sarif.Result) sarif.Run {
	for i := range results {
		results[i].Properties[sarif.ImageProperty] = ref
	}
	return sarif.Run{
		Tool:              sarif.Tool{Driver: sarif.Driver{Name: "trivy"}},
		Results:           append([]sarif.Result{}, results...),
		AutomationDetails: &sarif.AutomationDetails{ID: sarif.ImageCategory(ref)},
	}
}

const (
	pin  = "postgres:18.7-trixie"
	cand = "postgres:18.8-trixie"
)

// pinReport holds the pin's two gating findings, CVE-1 and CVE-2.
func pinReport() *sarif.Report {
	rep := sarif.New()
	rep.Runs = append(rep.Runs, imageRun(pin,
		vuln("CVE-1", "libssl3", "8.0", sarif.ImageProperty, pin),
		vuln("CVE-2", "libc6", "8.0", sarif.ImageProperty, pin)))
	return rep
}

func lineRegistry() *fakeRegistry {
	return &fakeRegistry{tags: map[string][]string{"postgres": {"18.6-trixie", "18.7-trixie", "18.8-trixie", "19.0-trixie"}}}
}

func justifications(rep *sarif.Report) map[string]string {
	got := map[string]string{}
	for _, run := range rep.Runs {
		for _, r := range run.Results {
			j := ""
			if len(r.Suppressions) > 0 {
				j = r.Suppressions[0].Justification
			}
			got[r.RuleID] = j
		}
	}
	return got
}

func grade(t *testing.T, rep *sarif.Report) (noChange, map[string]string) {
	t.Helper()
	failed := map[string]string{}
	return gradeNoChange(context.Background(), rep, config.Default(), runner.Lock{}, failed), failed
}

func TestAPinBehindAFixedTagGatesOnTheFixedFinding(t *testing.T) {
	useRegistry(t, lineRegistry())
	calls := useScan(t, map[string][]sarif.Result{cand: {vuln("CVE-2", "libc6", "8.0", sarif.ImageProperty, cand)}}, nil)
	rep := pinReport()
	g, failed := grade(t, rep)
	if len(failed) != 0 {
		t.Fatalf("failed = %v", failed)
	}
	if len(*calls) != 1 || len((*calls)[0]) != 1 || (*calls)[0][0] != cand {
		t.Errorf("scanned %v, want the one candidate %s", *calls, cand)
	}
	if len(g.behind) != 1 || g.behind[0] != (behind{pin: pin, candidate: cand, fixed: 1}) {
		t.Errorf("behind = %+v", g.behind)
	}
	j := justifications(rep)
	if j["CVE-1/postgres"] != "" || j["CVE-2/postgres"] != sarif.NoChangeToGrade {
		t.Errorf("justifications = %v, want CVE-1 gating and CVE-2 reported", j)
	}
	if v := gate.Evaluate(rep, config.Default()); v.Gating != 1 {
		t.Errorf("gating = %d, want 1", v.Gating)
	}
	if rep.ResultCount() != 2 {
		t.Errorf("the report holds %d results, want the pin's 2: candidate results leaked in", rep.ResultCount())
	}
}

func TestAPinIsNotBehind(t *testing.T) {
	for name, found := range map[string][]sarif.Result{
		"the candidate still has every finding": {
			vuln("CVE-1", "libssl3", "8.0", sarif.ImageProperty, cand),
			vuln("CVE-2", "libc6", "8.0", sarif.ImageProperty, cand)},
		"the candidate adds a high finding": {
			vuln("CVE-2", "libc6", "8.0", sarif.ImageProperty, cand),
			vuln("CVE-3", "zlib1g", "7.5", sarif.ImageProperty, cand)},
	} {
		t.Run(name, func(t *testing.T) {
			useRegistry(t, lineRegistry())
			useScan(t, map[string][]sarif.Result{cand: found}, nil)
			rep := pinReport()
			g, failed := grade(t, rep)
			if len(failed) != 0 || len(g.behind) != 0 || g.reported != 2 {
				t.Errorf("failed = %v, behind = %v, reported = %d; want 2 reported", failed, g.behind, g.reported)
			}
			if v := gate.Evaluate(rep, config.Default()); v.Gating != 0 {
				t.Errorf("gating = %d, want 0", v.Gating)
			}
		})
	}
}

func TestACandidateThatAddsOnlyFindingsUnderTheFloorStillFixes(t *testing.T) {
	useRegistry(t, lineRegistry())
	useScan(t, map[string][]sarif.Result{cand: {
		vuln("CVE-2", "libc6", "8.0", sarif.ImageProperty, cand),
		vuln("CVE-3", "zlib1g", "5.0", sarif.ImageProperty, cand)}}, nil)
	if g, _ := grade(t, pinReport()); len(g.behind) != 1 {
		t.Errorf("behind = %v, want the pin: a medium finding is under the floor", g.behind)
	}
}

func TestNoCandidateIsNotBehind(t *testing.T) {
	for name, tc := range map[string]struct {
		ref  string
		tags []string
	}{
		"no newer tag":           {pin, []string{"18.6-trixie", "18.7-trixie", "19.0-trixie"}},
		"a newer tag under soak": {pin, []string{"18.8-trixie"}},
		"a floating tag":         {"postgres:latest", []string{"18.8-trixie"}},
	} {
		t.Run(name, func(t *testing.T) {
			reg := &fakeRegistry{tags: map[string][]string{"postgres": tc.tags},
				created: map[string]time.Time{cand: time.Now().Add(-24 * time.Hour)}}
			useRegistry(t, reg)
			calls := useScan(t, nil, nil)
			rep := sarif.New()
			rep.Runs = append(rep.Runs, imageRun(tc.ref, vuln("CVE-1", "libssl3", "8.0", sarif.ImageProperty, tc.ref)))
			g, failed := grade(t, rep)
			if len(failed) != 0 || len(g.behind) != 0 || len(*calls) != 0 {
				t.Errorf("failed = %v, behind = %v, scans = %v", failed, g.behind, *calls)
			}
			if j := justifications(rep)["CVE-1/postgres"]; j != sarif.NoChangeToGrade {
				t.Errorf("justification = %q, want NoChangeToGrade", j)
			}
			if tc.ref == "postgres:latest" && reg.calls != 0 {
				t.Errorf("a floating tag called the registry %d time(s)", reg.calls)
			}
		})
	}
}

func TestARegistryOrScanFailureFailsThePin(t *testing.T) {
	for name, tc := range map[string]struct {
		reg    *fakeRegistry
		failed map[string]string
	}{
		"tag listing":    {&fakeRegistry{err: errors.New("registry down")}, nil},
		"candidate scan": {lineRegistry(), map[string]string{cand: "exited non-zero without a report"}},
		"trivy missing":  {lineRegistry(), map[string]string{"trivy-image": "unpinned in tools.lock"}},
	} {
		t.Run(name, func(t *testing.T) {
			useRegistry(t, tc.reg)
			useScan(t, nil, tc.failed)
			_, failed := grade(t, pinReport())
			if !strings.HasPrefix(failed[pin], "newer tag") {
				t.Errorf("failed = %v, want the pin failed", failed)
			}
		})
	}
}

func TestOwnImageAndTreeFindingsAreNeverSuppressed(t *testing.T) {
	useRegistry(t, lineRegistry())
	useScan(t, nil, nil)
	rep := sarif.New()
	tree := vuln("CVE-4", "openssl", "8.0", "other", "")
	delete(tree.Properties, "other")
	tree.RuleID = "CVE-4"
	rep.Runs = append(rep.Runs, sarif.Run{Tool: sarif.Tool{Driver: sarif.Driver{Name: "trivy"}}, Results: []sarif.Result{
		vuln("CVE-5", "libssl3", "8.0", sarif.OwnImageProperty, "ghcr.io/x/app:1.0.0"),
		tree,
	}})
	if g, _ := grade(t, rep); g.reported != 0 {
		t.Errorf("reported = %d, want 0", g.reported)
	}
	if v := gate.Evaluate(rep, config.Default()); v.Gating != 2 {
		t.Errorf("gating = %d, want the own-image and tree findings", v.Gating)
	}
}

// noChangeRun is imageScan with the import holding the given runs.
func noChangeRun(t *testing.T, runs ...sarif.Run) (string, []string) {
	t.Helper()
	root, args := imageScan(t, "")
	data, err := json.Marshal(&sarif.Report{Version: "2.1.0", Runs: runs})
	if err != nil {
		t.Fatal(err)
	}
	for i, a := range args {
		if a == "-import" {
			if err := os.WriteFile(args[i+1], data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root, args
}

func TestARunWithAPinBehindFails(t *testing.T) {
	root, args := noChangeRun(t, pinReport().Runs...)
	useRegistry(t, lineRegistry())
	useScan(t, map[string][]sarif.Result{cand: {vuln("CVE-2", "libc6", "8.0", sarif.ImageProperty, cand)}}, nil)
	if code := runCmd(append(args, root)); code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}
	s := fileOf(t, args, "-summary")
	if !strings.Contains(s, "### Pins behind a fixed tag (1)") || !strings.Contains(s, "- "+pin+" -> "+cand+": 1 finding(s) fixed") ||
		!strings.Contains(s, "1 other third-party image finding(s) reported, not gated") {
		t.Errorf("summary:\n%s", s)
	}
	if out := fileOf(t, args, "-out"); strings.Contains(out, cand) {
		t.Errorf("the candidate reached the SARIF:\n%s", out)
	}
}

func TestARunWithAPinNotBehindPasses(t *testing.T) {
	root, args := noChangeRun(t, pinReport().Runs...)
	useRegistry(t, lineRegistry())
	useScan(t, map[string][]sarif.Result{cand: pinReport().Runs[0].Results}, nil)
	if code := runCmd(append(args, root)); code != 0 {
		t.Errorf("exit = %d, want 0", code)
	}
}

func TestARunWhoseRegistryFailsFails(t *testing.T) {
	root, args := noChangeRun(t, pinReport().Runs...)
	useRegistry(t, &fakeRegistry{err: errors.New("registry down")})
	if code := runCmd(append(args, root)); code != 1 {
		t.Errorf("exit = %d, want 1: an unknown is never not behind", code)
	}
	if s := fileOf(t, args, "-summary"); !strings.Contains(s, "- "+pin+": newer tag: registry down") {
		t.Errorf("summary does not name the pin:\n%s", s)
	}
}

func TestAPullRequestRunNeverCallsTheRegistry(t *testing.T) {
	root, sha := gitRepo(t)
	_, args := noChangeRun(t, pinReport().Runs...)
	reg := lineRegistry()
	useRegistry(t, reg)
	if code := runCmd(append(args, "-baseline-ref", sha, root)); code != 1 {
		t.Errorf("exit = %d, want 1: the base has no image, so the change adds both findings", code)
	}
	if reg.calls != 0 {
		t.Errorf("a pull request run called the registry %d time(s)", reg.calls)
	}
}

func TestARunWithNoChangeGatesAPublishedImageFinding(t *testing.T) {
	root, args := noChangeRun(t, sarif.Run{Tool: sarif.Tool{Driver: sarif.Driver{Name: "trivy"}}, Results: []sarif.Result{
		vuln("CVE-5", "libssl3", "8.0", sarif.OwnImageProperty, "ghcr.io/x/app:latest")}})
	if code := runCmd(append(args, root)); code != 1 {
		t.Errorf("exit = %d, want 1", code)
	}
}

// published adds a published image to the config unrunnableScan wrote.
func published(t *testing.T, args []string) {
	t.Helper()
	f, err := os.OpenFile(args[1], os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("published_images: [ghcr.io/x/app:latest]\n"); err != nil {
		t.Fatal(err)
	}
}

func TestOnlyARunWithNoChangeScansAPublishedImage(t *testing.T) {
	_, args := unrunnableScan(t)
	published(t, args)
	root, sha := gitRepo(t)
	runCmd(append(args, root))
	if s := fileOf(t, args, "-summary"); !strings.Contains(s, "- trivy-image: unpinned in tools.lock") {
		t.Errorf("a run with no change did not scan the published image:\n%s", s)
	}
	runCmd(append(args, "-baseline-ref", sha, root))
	if s := fileOf(t, args, "-summary"); strings.Contains(s, "trivy-image") {
		t.Errorf("a pull request run scanned the published image:\n%s", s)
	}
}
