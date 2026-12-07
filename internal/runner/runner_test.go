package runner

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/catenahq/scanctl/internal/config"
	"github.com/catenahq/scanctl/internal/detect"
	"github.com/catenahq/scanctl/internal/sarif"
)

func TestParseOutputUsesConverterSeam(t *testing.T) {
	// A JSON-only tool plugs in via convert: {"count":N} -> N SARIF results.
	td := toolDef{name: "fake-json", convert: func(raw []byte) (*sarif.Report, error) {
		var v struct {
			Count int `json:"count"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, err
		}
		run := sarif.Run{Tool: sarif.Tool{Driver: sarif.Driver{Name: "fake-json"}}}
		for i := 0; i < v.Count; i++ {
			run.Results = append(run.Results, sarif.Result{Level: sarif.LevelError, Message: sarif.Message{Text: "x"}})
		}
		return &sarif.Report{Runs: []sarif.Run{run}}, nil
	}}
	p := filepath.Join(t.TempDir(), "out.json")
	if err := os.WriteFile(p, []byte(`{"count":2}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep := parseOutput(td, p)
	if rep == nil || rep.ResultCount() != 2 {
		t.Fatalf("converter seam failed: %+v", rep)
	}
}

func TestParseOutputNativeSARIFWhenNoConverter(t *testing.T) {
	rep := parseOutput(toolDef{name: "gosec"}, "testdata/gosec.sarif")
	if rep == nil || rep.ResultCount() != 1 {
		t.Fatal("native SARIF parse path broken")
	}
}

func TestProfileAllows(t *testing.T) {
	clean := toolDef{name: "trivy"}
	restricted := toolDef{name: "semgrep-registry", fullOnly: true}

	if !profileAllows(clean, config.ProfileSellable) || !profileAllows(clean, config.ProfileFull) {
		t.Error("resale-clean tool should run under both profiles")
	}
	if profileAllows(restricted, config.ProfileSellable) {
		t.Error("full-only tool must not run under sellable")
	}
	if !profileAllows(restricted, config.ProfileFull) {
		t.Error("full-only tool should run under full")
	}
}

func TestSellableProfileExcludesFullOnly(t *testing.T) {
	// fullOnly tools (e.g. semgrep registry packs) must never run under sellable.
	for _, td := range registry {
		if td.fullOnly && profileAllows(td, config.ProfileSellable) {
			t.Errorf("fullOnly tool %q must not be allowed under the sellable profile", td.name)
		}
	}
	// The resale-clean core must stay sellable (not accidentally marked fullOnly).
	clean := map[string]bool{
		"trivy": true, "osv-scanner": true, "gitleaks": true,
		"gosec": true, "govulncheck": true, "zizmor": true,
	}
	for _, td := range registry {
		if clean[td.name] && td.fullOnly {
			t.Errorf("core tool %q must be resale-clean (not fullOnly)", td.name)
		}
	}
}

// noOutput runs the given system binary, which writes no SARIF file.
func noOutputTool() toolDef {
	return toolDef{name: "fake", invoke: func(bin, root, out string, _ detect.Result) invocation {
		return invocation{}
	}}
}

func TestRunToolCleanExitNoOutputIsEmptyReport(t *testing.T) {
	// `true` exits 0 and writes nothing -> ran clean, zero findings, no warning.
	bin, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true binary on PATH")
	}
	rep, warn := runTool(context.Background(), noOutputTool(), bin, ".", detect.Result{}, nil)
	if warn != "" {
		t.Errorf("clean exit should not warn: %q", warn)
	}
	if rep == nil || rep.ResultCount() != 0 {
		t.Fatalf("clean exit should yield an empty report, got %+v", rep)
	}
	if len(rep.Runs) != 1 || rep.Runs[0].Tool.Driver.Name != "fake" {
		t.Error("empty report should carry the tool name so it counts as ran")
	}
}

func TestRunToolFailureNoOutputWarns(t *testing.T) {
	// `false` exits 1 and writes nothing -> genuine failure: nil + warning.
	rep, warn := runTool(context.Background(), noOutputTool(), "/bin/false", ".", detect.Result{}, nil)
	if rep != nil {
		t.Error("failure with no output should be nil")
	}
	if warn == "" {
		t.Error("failure with no output should produce a warning")
	}
}

// fakeRegistry swaps the registry for one tool that exits 1 and writes
// nothing, for the length of the test.
func fakeRegistry(t *testing.T) {
	t.Helper()
	saved := registry
	t.Cleanup(func() { registry = saved })
	registry = []toolDef{{
		name:    "fake",
		applies: func(detect.Result) bool { return true },
		ensure:  func(context.Context, LockEntry, string) (string, error) { return "/bin/false", nil },
		invoke:  func(bin, root, out string, _ detect.Result) invocation { return invocation{} },
	}}
}

// A blocking scanner that produced no report fails the run: a gate passing
// without it would pass on findings nobody looked for. In report mode it
// stays a warning.
func TestABlockingScannerThatDoesNotRunIsFailed(t *testing.T) {
	fakeRegistry(t)
	lock := Lock{Tools: map[string]LockEntry{"fake": {Version: "1"}}}
	for mode, want := range map[config.Mode]bool{config.ModeBlock: true, config.ModeReport: false} {
		cfg := config.Config{Tools: map[string]config.ToolConfig{"fake": {Enabled: true, Mode: mode}}}
		out, err := Run(context.Background(), t.TempDir(), cfg, lock)
		if err != nil {
			t.Fatal(err)
		}
		if _, got := out.Failed["fake"]; got != want {
			t.Errorf("mode %s: Failed = %v, want fake listed: %v", mode, out.Failed, want)
		}
		if len(out.Warnings) == 0 {
			t.Errorf("mode %s: no warning says why the scanner failed", mode)
		}
	}
}

// Every tool's fetch and scan is timed, a failed scan's too.
func TestEachFetchAndScanReportsItsDuration(t *testing.T) {
	fakeRegistry(t)
	lock := Lock{Tools: map[string]LockEntry{"fake": {Version: "1"}}}
	cfg := config.Config{Tools: map[string]config.ToolConfig{"fake": {Enabled: true, Mode: config.ModeReport}}}
	out, err := Run(context.Background(), t.TempDir(), cfg, lock)
	if err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, tm := range out.Timings {
		steps = append(steps, tm.Step)
	}
	if want := []string{"fetch fake", "scan fake"}; !slices.Equal(steps, want) {
		t.Errorf("timings = %v, want %v", steps, want)
	}
}

func TestAnUnpinnedBlockingScannerIsFailed(t *testing.T) {
	fakeRegistry(t)
	cfg := config.Config{Tools: map[string]config.ToolConfig{"fake": {Enabled: true, Mode: config.ModeBlock}}}
	out, err := Run(context.Background(), t.TempDir(), cfg, Lock{Tools: map[string]LockEntry{}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Failed["fake"] == "" {
		t.Errorf("Failed = %v, want the unpinned scanner listed", out.Failed)
	}
}

func TestWithSkipsInjectsPerToolDirExcludes(t *testing.T) {
	ignore := []string{"node_modules", ".venv"}

	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "trivy",
			in:   []string{"fs", "--format", "sarif", "/root"},
			want: []string{"fs", "--format", "sarif",
				"--skip-dirs", "**/node_modules", "--skip-dirs", "**/.venv", "/root"},
		},
		{
			name: "gosec",
			in:   []string{"-fmt", "sarif", "-out", "o", "./..."},
			want: []string{"-fmt", "sarif", "-out", "o",
				"-exclude-dir", "node_modules", "-exclude-dir", ".venv", "./..."},
		},
		{
			name: "semgrep",
			in:   []string{"scan", "--config", "p/owasp-top-ten", "/root"},
			want: []string{"scan", "--config", "p/owasp-top-ten",
				"--exclude", "node_modules", "--exclude", ".venv", "/root"},
		},
		{
			name: "osv-scanner",
			in:   []string{"scan", "source", "--recursive", "/root"},
			want: []string{"scan", "source", "--recursive",
				"--x-exclude", "node_modules", "--x-exclude", ".venv", "/root"},
		},
	}
	for _, c := range cases {
		got := withSkips(c.name, c.in, ignore)
		if len(got) != len(c.want) {
			t.Fatalf("%s: len %d != %d (%v)", c.name, len(got), len(c.want), got)
		}
		for i := range c.want {
			if got[i] != c.want[i] {
				t.Errorf("%s: arg[%d] = %q, want %q", c.name, i, got[i], c.want[i])
			}
		}
	}

	// A tool with no dir-exclude flag is passed through unchanged.
	in := []string{"scan", "source", "/root"}
	if got := withSkips("govulncheck", in, ignore); len(got) != len(in) {
		t.Errorf("govulncheck should be unchanged, got %v", got)
	}
	// No ignore globs -> no change.
	if got := withSkips("trivy", in, nil); len(got) != len(in) {
		t.Errorf("empty ignore should be a no-op, got %v", got)
	}
}

func TestParseRealSARIFFixture(t *testing.T) {
	rep := parseIfPresent("testdata/gosec.sarif")
	if rep == nil {
		t.Fatal("fixture failed to parse")
	}
	if rep.ResultCount() != 1 {
		t.Fatalf("result count = %d, want 1", rep.ResultCount())
	}
	if rep.Runs[0].Results[0].RuleID != "G401" {
		t.Errorf("ruleId = %q, want G401", rep.Runs[0].Results[0].RuleID)
	}
}

func TestParseMissingFileIsNil(t *testing.T) {
	if parseIfPresent("testdata/does-not-exist.sarif") != nil {
		t.Error("missing file should parse as nil (zero findings)")
	}
}

func TestTagDriverNormalizesName(t *testing.T) {
	rep := parseIfPresent("testdata/gosec.sarif")
	tagDriver(rep, "gosec-canonical")
	if rep.Runs[0].Tool.Driver.Name != "gosec-canonical" {
		t.Errorf("driver name = %q, want gosec-canonical", rep.Runs[0].Tool.Driver.Name)
	}
}

func TestParseLock(t *testing.T) {
	lock, err := ParseLock([]byte("tools:\n  trivy:\n    repo: aquasecurity/trivy\n    version: 0.71.0\n"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := lock.Version("trivy")
	if err != nil || v != "0.71.0" {
		t.Errorf("version = %q (err %v), want 0.71.0", v, err)
	}
	if _, err := lock.Version("nope"); err == nil {
		t.Error("expected error for unpinned tool")
	}
	pinned, err := ParseLock([]byte("tools:\n  trivy:\n    repo: aquasecurity/trivy\n    version: 0.71.0\n    sha256:\n      v0.71.0/trivy_0.71.0_Linux-64bit.tar.gz: " + strings.Repeat("a", 64) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := pinned.Tools["trivy"].SHA256["v0.71.0/trivy_0.71.0_Linux-64bit.tar.gz"]; got != strings.Repeat("a", 64) {
		t.Errorf("sha256 = %q, want the pinned digest", got)
	}
	if _, err := ParseLock([]byte("tools: {}\n")); err == nil {
		t.Error("expected error for empty lock")
	}
}

func TestGuarddogVerifiesGoModules(t *testing.T) {
	// GuardDog's malicious-package coverage must include Go (go.mod) -- this is
	// what replaces Socket for Go repos. pypi/npm are also expected.
	want := map[string]string{
		"pypi": "requirements.txt",
		"npm":  "package-lock.json",
		"go":   "go.mod",
	}
	got := map[string]string{}
	for _, m := range guarddogManifests {
		got[m.ecosystem] = m.manifest
	}
	for eco, manifest := range want {
		if got[eco] != manifest {
			t.Errorf("guarddogManifests[%q] = %q, want %q", eco, got[eco], manifest)
		}
	}
}

func TestAppliesPredicates(t *testing.T) {
	goRepo := detect.Result{Ecosystems: map[detect.Ecosystem]bool{detect.Go: true}, HasLockfile: true}
	nonGo := detect.Result{Ecosystems: map[detect.Ecosystem]bool{detect.Python: true}}
	byName := map[string]toolDef{}
	for _, td := range registry {
		byName[td.name] = td
	}
	if !byName["gosec"].applies(goRepo) {
		t.Error("gosec should apply to a Go repo")
	}
	if byName["gosec"].applies(nonGo) {
		t.Error("gosec should not apply to a non-Go repo")
	}
	if !byName["osv-scanner"].applies(goRepo) {
		t.Error("osv-scanner should apply when a lockfile exists")
	}
	if byName["osv-scanner"].applies(nonGo) {
		t.Error("osv-scanner should not apply without a lockfile")
	}
	if !byName["trivy"].applies(nonGo) {
		t.Error("trivy fs should always apply")
	}
}
