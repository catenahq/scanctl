// Package runner is the orchestrator: it detects the repo's ecosystems, fetches
// the matched scanners (lazy, pinned), runs each as a subprocess, and merges
// their SARIF into one report. Subprocess isolation is deliberate -- it keeps
// LGPL/copyleft tools at arm's length and leaves scanctl's own code unbound.
package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/catenahq/scanctl/internal/config"
	"github.com/catenahq/scanctl/internal/detect"
	"github.com/catenahq/scanctl/internal/sarif"
)

// Outcome is the result of a full run.
type Outcome struct {
	Report   *sarif.Report
	Ran      []string
	Skipped  map[string]string // tool -> reason
	Warnings []string
	// Failed names each scan whose findings would block and that produced no
	// report (tool, or image ref -> reason). A gate that passes without them
	// would pass on findings nobody looked for, so the run fails on them.
	Failed map[string]string
	// Incomplete names each tool and category a scan of which produced no
	// report, whatever the tool's mode. Written, its run would close the alerts
	// of everything that scan did not cover, so the SARIF leaves it out. A
	// third-party image has a category of its own, so only that image's run is
	// left out: the other images' alerts still update, and the unscanned
	// image's alerts stay as they were. The trivy default category is shared by
	// the fs scan and the repo's own images, so a failed one of those leaves the
	// whole category out.
	Incomplete map[sarif.Category]bool
	// Timings is how long each fetch and scan took, in the order they ran.
	Timings []Timing
}

// Timing is the duration of one named step, such as "fetch trivy" or
// "scan trivy-image nginx:1.31".
type Timing struct {
	Step     string
	Duration time.Duration
}

func newOutcome() *Outcome {
	return &Outcome{Report: sarif.New(), Skipped: map[string]string{}, Failed: map[string]string{},
		Incomplete: map[sarif.Category]bool{}}
}

// timed records the time since start under step.
func (o *Outcome) timed(step string, start time.Time) {
	o.Timings = append(o.Timings, Timing{Step: step, Duration: time.Since(start)})
}

// failedScan records that the scan named key, whose findings belong in
// category, produced no report. The category is left out of the written SARIF,
// because the scans that did report into it cover only part of it. It fails the
// run only when its findings would block; a report-mode scan stays a warning.
func (o *Outcome) failedScan(cfg config.Config, category sarif.Category, key, reason string) {
	o.Incomplete[category] = true
	if cfg.Tools[category.Tool].Mode == config.ModeBlock {
		o.Failed[key] = reason
	}
}

// ImagesIncomplete reports whether any third-party image scan produced no
// report. A run that did not scan every image cannot judge an image baseline
// entry stale.
func (o *Outcome) ImagesIncomplete() bool {
	for c := range o.Incomplete {
		if sarif.IsImageCategory(c.ID) {
			return true
		}
	}
	return false
}

// Run detects, fetches, and executes the enabled+applicable tools, returning a
// merged report. A tool that fails is recorded with its reason and the run
// carries on, so one broken scanner does not hide what the others found;
// Failed then fails the run for every blocking scan among them.
func Run(ctx context.Context, root string, cfg config.Config, lock Lock) (*Outcome, error) {
	det, err := detect.Detect(root, cfg.Ignore)
	if err != nil {
		return nil, fmt.Errorf("detect: %w", err)
	}
	out := newOutcome()

	for _, td := range registry {
		tc, configured := cfg.Tools[td.name]
		if !configured || !tc.Enabled {
			out.Skipped[td.name] = "disabled"
			continue
		}
		if !profileAllows(td, cfg.Profile) {
			out.Skipped[td.name] = "requires the full profile"
			continue
		}
		if !td.applies(det) {
			out.Skipped[td.name] = "not applicable to this repo"
			continue
		}
		entry, err := lock.Entry(td.name)
		if err != nil {
			out.Warnings = append(out.Warnings, err.Error())
			out.Skipped[td.name] = "unpinned"
			out.failedScan(cfg, sarif.Category{Tool: td.name}, td.name, "unpinned in tools.lock")
			continue
		}
		start := time.Now()
		bin, err := td.ensure(ctx, entry, root)
		out.timed("fetch "+td.name, start)
		if err != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("%s: fetch failed: %v", td.name, err))
			out.Skipped[td.name] = "fetch failed"
			out.failedScan(cfg, sarif.Category{Tool: td.name}, td.name, "fetch failed")
			continue
		}
		if td.name == "trivy" {
			start = time.Now()
			if err := downloadTrivyDB(ctx, bin); err != nil {
				out.Warnings = append(out.Warnings, fmt.Sprintf("trivy-db: download failed: %v", err))
			}
			out.timed("fetch trivy-db", start)
		}
		start = time.Now()
		rep, warn := runTool(ctx, td, bin, root, det, cfg.Ignore)
		out.timed("scan "+td.name, start)
		if warn != "" {
			out.Warnings = append(out.Warnings, warn)
		}
		if rep == nil {
			out.Skipped[td.name] = "no output"
			out.failedScan(cfg, sarif.Category{Tool: td.name}, td.name, "exited non-zero without a report")
			continue
		}
		tagDriver(rep, td.name)
		out.Report.Merge(rep)
		out.Ran = append(out.Ran, td.name)
	}

	// Steps whose shape the detect-driven registry does not fit (per-manifest,
	// per-image) run after the loop and merge into the same report, recording
	// their failures the same way. imageStep returns an error only for an
	// image_pins entry that resolves to nothing: that is a broken config, not a
	// scan that went wrong.
	guarddogStep(ctx, cfg, lock, root, out)
	licenseStep(ctx, cfg, lock, root, out)
	if err := imageStep(ctx, cfg, lock, root, trivyIgnoreFile(root), out); err != nil {
		return nil, err
	}

	return out, nil
}

// ScanImages runs only the image scan of cfg's images and image pins under
// root: the half of a run a base-commit diff compares. It applies no trivy
// ignore file, so the base side holds every CVE its images carry, and a
// suppression the change removes does not read as CVEs the change brought in.
func ScanImages(ctx context.Context, root string, cfg config.Config, lock Lock) (*Outcome, error) {
	out := newOutcome()
	if err := imageStep(ctx, cfg, lock, root, "", out); err != nil {
		return nil, err
	}
	return out, nil
}

// runTool executes one scanner and parses its SARIF. A non-zero exit is NOT an
// error by itself -- scanners signal "findings present" that way. The outcomes:
//   - parseable report          -> findings (or zero) from the tool
//   - no report, clean exit      -> tool ran and found nothing (some tools, e.g.
//     gosec, write no file when clean): an empty report, no warning
//   - no report, non-zero exit   -> a genuine failure: nil + a warning
func runTool(ctx context.Context, td toolDef, bin, root string, det detect.Result, ignore []string) (*sarif.Report, string) {
	outFile, err := os.CreateTemp("", "scanctl-"+td.name+"-*.sarif")
	if err != nil {
		return nil, fmt.Sprintf("%s: temp file: %v", td.name, err)
	}
	outPath := outFile.Name()
	_ = outFile.Close()
	defer os.Remove(outPath)

	inv := td.invoke(bin, root, outPath, det)
	if inv.cleanup != nil {
		defer inv.cleanup()
	}
	inv.args = withSkips(td.name, inv.args, ignore)
	// #nosec G204 -- bin and args come from the internal tool registry + pinned
	// tools.lock, never from the scanned repo or user input
	cmd := exec.CommandContext(ctx, bin, inv.args...)
	cmd.Dir = inv.workdir
	if inv.env != nil {
		cmd.Env = append(os.Environ(), inv.env...)
	}

	var diag string
	var runErr error
	if inv.stdoutToOut {
		f, err := os.Create(outPath) // #nosec G304 -- outPath is our own CreateTemp file
		if err != nil {
			return nil, fmt.Sprintf("%s: %v", td.name, err)
		}
		cmd.Stdout = f
		diag, runErr = captureStderr(cmd)
		_ = f.Close()
	} else {
		var combined []byte
		combined, runErr = cmd.CombinedOutput()
		diag = string(combined)
	}

	if rep := parseOutput(td, outPath); rep != nil {
		return rep, ""
	}
	if runErr == nil {
		return emptyReport(td.name), "" // ran clean, no findings, no file written
	}
	return nil, fmt.Sprintf("%s: no SARIF produced: %v\n%s", td.name, runErr, diag)
}

// withSkips threads the configured ignore globs into the tools that walk the
// whole tree and accept a directory-exclusion flag, so vendored / dependency
// trees (node_modules, .venv, vendored ansible collections, ...) stop
// producing findings against upstream files the repo does not own. Detection
// already honors `ignore`, but trivy's misconfig/secret pass, gosec, and
// semgrep traverse the filesystem independently and would otherwise flag a
// Dockerfile shipped inside node_modules or a test .go file inside a vendored
// collection. gitleaks takes no flag: its --config is swapped for one that
// extends it with a path allowlist. osv-scanner takes --x-exclude, which
// matches a directory name. Tools without a dir-exclude flag (govulncheck
// reasons over Go packages, zizmor audits a single workflow dir) are passed
// through unchanged.
//
// Each skip flag is inserted immediately before the final positional argument
// (the scan target / `./...`), which is the correct slot for all three tools.
func withSkips(name string, args, ignore []string) []string {
	if len(ignore) == 0 || len(args) == 0 {
		return args
	}
	var skip []string
	switch name {
	case "gitleaks":
		out := append([]string(nil), args...)
		for i, a := range out {
			if a == "--config" && i+1 < len(out) {
				if cfg := gitleaksIgnoreConfig(out[i+1], ignore); cfg != "" {
					out[i+1] = cfg
				}
			}
		}
		return out
	case "trivy":
		for _, d := range ignore {
			skip = append(skip, "--skip-dirs", "**/"+d)
		}
	case "gosec":
		for _, d := range ignore {
			skip = append(skip, "-exclude-dir", d)
		}
	case "semgrep":
		for _, d := range ignore {
			skip = append(skip, "--exclude", d)
		}
	case "osv-scanner":
		for _, d := range ignore {
			skip = append(skip, "--x-exclude", d)
		}
	default:
		return args
	}
	n := len(args)
	out := make([]string, 0, n+len(skip))
	out = append(out, args[:n-1]...)
	out = append(out, skip...)
	out = append(out, args[n-1])
	return out
}

// mergeSARIFRun executes cmd for a non-registry step, reads SARIF from outPath
// (or from stdout when stdoutToOut), tags it driver=driver, and merges it into
// out.Report. It returns whether a report merged, so the caller can record the
// step in out.Ran exactly once, and a failure reason when the command exited
// non-zero without one (recorded as a warning too; the caller decides whether
// it fails the run). driver controls gate mapping: image findings are tagged
// "trivy" so they inherit trivy's block/report mode.
func mergeSARIFRun(driver string, cmd *exec.Cmd, outPath string, stdoutToOut bool, out *Outcome) (bool, string) {
	var runErr error
	var diag string
	if stdoutToOut {
		f, err := os.Create(outPath) // #nosec G304 -- outPath is our own CreateTemp file
		if err != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("%s: %v", driver, err))
			return false, err.Error()
		}
		cmd.Stdout = f
		diag, runErr = captureStderr(cmd)
		_ = f.Close()
	} else {
		var combined []byte
		combined, runErr = cmd.CombinedOutput()
		diag = string(combined)
	}
	rep := parseIfPresent(outPath)
	if rep == nil {
		if runErr != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("%s: no SARIF produced: %v\n%s", driver, runErr, diag))
			return false, "exited non-zero without a report"
		}
		return false, ""
	}
	tagDriver(rep, driver)
	out.Report.Merge(rep)
	return true, ""
}

// trivyEnsure returns the pinned trivy binary, reusing the registry entry's
// fetch closure so the fs scan and image scan share one download.
func trivyEnsure(ctx context.Context, e LockEntry) (string, error) {
	for _, td := range registry {
		if td.name == "trivy" {
			return td.ensure(ctx, e, "")
		}
	}
	return "", fmt.Errorf("trivy not in registry")
}

// parseOutput turns a tool's output file into SARIF: directly for SARIF-native
// tools, or through the tool's convert adapter for JSON-only tools. Returns nil
// when the file is absent/empty/unparseable (treated as "no findings").
func parseOutput(td toolDef, outPath string) *sarif.Report {
	if td.convert == nil {
		return parseIfPresent(outPath)
	}
	data, err := os.ReadFile(outPath) // #nosec G304 -- outPath is our own CreateTemp file
	if err != nil || len(data) == 0 {
		return nil
	}
	rep, err := td.convert(data)
	if err != nil {
		return nil
	}
	return rep
}

// emptyReport is a zero-finding report carrying the tool's identity, so a clean
// tool still shows up as having run.
func emptyReport(name string) *sarif.Report {
	return &sarif.Report{Runs: []sarif.Run{{
		Tool:    sarif.Tool{Driver: sarif.Driver{Name: name}},
		Results: []sarif.Result{}, // must be [] not null to be valid SARIF
	}}}
}

// captureStderr runs cmd (whose Stdout is already wired) capturing stderr.
func captureStderr(cmd *exec.Cmd) (string, error) {
	var buf stderrBuf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// parseIfPresent reads outPath and parses SARIF, returning nil when the file is
// absent, empty, or unparseable (treated as "no findings" by the caller).
func parseIfPresent(outPath string) *sarif.Report {
	data, err := os.ReadFile(outPath) // #nosec G304 -- outPath is our own CreateTemp file

	if err != nil || len(data) == 0 {
		return nil
	}
	var rep sarif.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil
	}
	return &rep
}

// tagDriver normalizes every run's tool name to the canonical id so the gate
// and any upload can map findings back to their config entry.
func tagDriver(rep *sarif.Report, name string) {
	for i := range rep.Runs {
		rep.Runs[i].Tool.Driver.Name = name
	}
}

// stderrBuf is a tiny bounded-growth buffer for stderr capture.
type stderrBuf struct{ b []byte }

func (s *stderrBuf) Write(p []byte) (int, error) {
	s.b = append(s.b, p...)
	return len(p), nil
}
func (s *stderrBuf) String() string { return string(s.b) }
