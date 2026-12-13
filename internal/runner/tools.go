package runner

import (
	"context"
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/catenahq/scanctl/internal/config"
	"github.com/catenahq/scanctl/internal/detect"
	"github.com/catenahq/scanctl/internal/sarif"
)

// invocation describes how to run a tool: the argv, the working directory
// (empty = current), variables added to scanctl's environment, and whether the
// SARIF lands on stdout (captured to the out file) rather than being written by
// the tool itself. cleanup, when set, removes files the invocation wrote.
type invocation struct {
	args        []string
	workdir     string
	env         []string
	stdoutToOut bool
	cleanup     func()
}

// toolDef is a single scanner: when it applies, how to fetch it, how to run it.
type toolDef struct {
	name string
	// scanType is the DefectDojo parser id, recorded for the P2 upload phase.
	scanType string
	// fullOnly marks a tool that is resale-restricted (e.g. Semgrep registry
	// rules, deps.dev): it runs only under the "full" profile. The default core
	// is resale-clean and runs in both profiles.
	fullOnly bool
	applies  func(detect.Result) bool
	ensure   func(ctx context.Context, e LockEntry, root string) (binPath string, err error)
	// invoke builds the argv. det is passed so a tool can shape its invocation
	// from what was detected (e.g. semgrep selects rule packs per ecosystem);
	// tools that do not need it ignore the arg.
	invoke func(binPath, root, outPath string, det detect.Result) invocation
	// convert is the adapter seam for tools that do NOT emit SARIF: it turns the
	// tool's native output bytes into a SARIF report. nil means the tool already
	// writes SARIF (the v1 core). This is how JSON-only scanners (GuardDog,
	// Scorecard, libyear, ...) plug in without touching the runner.
	convert func(raw []byte) (*sarif.Report, error)
}

// profileAllows reports whether td may run under the given profile.
func profileAllows(td toolDef, profile string) bool {
	return !td.fullOnly || profile == config.ProfileFull
}

// registry is the v1 core: all resale-clean, all SARIF-native.
var registry = []toolDef{
	{
		name:     "trivy",
		scanType: "Trivy Scan",
		applies:  func(r detect.Result) bool { return true }, // fs scan always useful
		ensure:   releaseEnsure("trivy"),
		invoke: func(bin, root, out string, _ detect.Result) invocation {
			// License scanning is intentionally omitted here: permissive-license
			// notices are noise, and license *policy* is owned by Dependency-Track
			// (P3), which reasons over the full SBOM rather than per-file matches.
			// --offline-scan: Maven Central blocks shared CI addresses, and trivy
			// ends with no report on its 429. trivy then resolves only what a pom
			// states itself; osv-scanner resolves the full tree through deps.dev.
			args := TrivyArgs("fs", "--quiet", "--format", "sarif", "--output", out,
				"--scanners", "vuln,misconfig,secret", "--ignore-unfixed", "--offline-scan")
			// The same ignore file the image scan honours. trivy reads neither
			// on its own, so without this a repo's suppressions apply to its
			// images and not to its tree -- one file, two answers, and no way
			// to tell from the output which half took effect.
			if ign := trivyIgnoreFile(root); ign != "" {
				args = append(args, "--ignorefile", ign)
			}
			return invocation{args: append(args, root)}
		},
	},
	{
		name:     "osv-scanner",
		scanType: "OSV Scan",
		applies:  func(r detect.Result) bool { return r.HasLockfile },
		ensure:   releaseEnsure("osv-scanner"),
		invoke: func(bin, root, out string, _ detect.Result) invocation {
			return invocation{args: []string{
				"scan", "source", "--recursive", "--format", "sarif", "--output", out, root,
			}}
		},
	},
	{
		name:     "gitleaks",
		scanType: "Gitleaks Scan",
		applies:  func(r detect.Result) bool { return true },
		ensure:   releaseEnsure("gitleaks"),
		invoke: func(bin, root, out string, _ detect.Result) invocation {
			args := []string{"detect", "--source", root, "--report-format", "sarif",
				"--report-path", out, "--redact"}
			if cfg := gitleaksConfigPath(root); cfg != "" {
				args = append(args, "--config", cfg)
			}
			// Scan the history of the commit being scanned when root is a
			// repo; otherwise scan files. Other branches are scanned when they
			// are pushed.
			if _, err := os.Stat(filepath.Join(root, ".git")); err == nil {
				args = append(args, "--log-opts=HEAD")
			} else {
				args = append(args, "--no-git")
			}
			return invocation{args: args}
		},
	},
	{
		name:     "gosec",
		scanType: "Gosec Scanner",
		applies:  func(r detect.Result) bool { return r.Has(detect.Go) },
		ensure:   releaseEnsure("gosec"),
		invoke: func(bin, root, out string, _ detect.Result) invocation {
			// G101 (hardcoded credentials) reads names such as settings keys
			// and env-var names as secrets. gitleaks owns secrets, over the
			// whole history.
			return invocation{
				args:    []string{"-fmt", "sarif", "-out", out, "-quiet", "-no-fail", "-exclude=G101", "./..."},
				workdir: root,
			}
		},
	},
	{
		name:     "govulncheck",
		scanType: "Govulncheck Scanner",
		applies:  func(r detect.Result) bool { return r.Has(detect.Go) },
		ensure: func(ctx context.Context, e LockEntry, root string) (string, error) {
			return goInstall(ctx, "golang.org/x/vuln", "cmd/govulncheck", e.Version, root)
		},
		invoke: func(bin, root, out string, _ detect.Result) invocation {
			inv := invocation{
				args:        []string{"-C", root, "-format", "sarif", "./..."},
				stdoutToOut: true,
			}
			// govulncheck grades the standard library of `go env GOVERSION` and
			// loads packages with that go. Both run under the toolchain that
			// built it, the one the module selects (goInstall): under a
			// runner's GOTOOLCHAIN=local, go is whichever comes first on PATH.
			// A module whose go line is older than that toolchain is loaded
			// through a go.mod with the go line raised (graderModfile), so the
			// newer standard library type-checks.
			if bi, err := buildinfo.ReadFile(bin); err == nil {
				inv.env = []string{"GOTOOLCHAIN=" + bi.GoVersion}
				if flags, cleanup := graderModfile(context.Background(), root, bi.GoVersion, out); flags != "" {
					inv.env = append(inv.env, flags)
					inv.cleanup = cleanup
				}
			}
			return inv
		},
	},
	{
		// semgrep SAST. fullOnly: the registry rule packs (p/...) are resale-
		// restricted, so it runs only under the "full" profile. Packs are
		// auto-selected from the detected ecosystems (mirrors the per-repo
		// --config choices the standalone semgrep workflows used). --error is
		// omitted: scanctl's severity gate decides blocking, not semgrep's exit
		// code (runTool treats non-zero + SARIF as findings, not failure).
		name:     "semgrep",
		scanType: "Semgrep JSON Report",
		fullOnly: true,
		applies:  func(r detect.Result) bool { return r.Has(detect.Go) || r.Has(detect.Node) || r.Has(detect.Python) },
		ensure: func(ctx context.Context, e LockEntry, _ string) (string, error) {
			return pyInstall(ctx, "semgrep", e.Version, "semgrep")
		},
		invoke: func(bin, root, out string, det detect.Result) invocation {
			args := []string{"scan", "--metrics=off", "--sarif-output", out, "--quiet"}
			for _, cfg := range semgrepConfigs(det) {
				args = append(args, "--config", cfg)
			}
			args = append(args, root)
			return invocation{args: args}
		},
	},
	{
		// zizmor: GitHub Actions workflow audit (Rust binary, SARIF-native).
		// Resale-clean (MIT/Apache). Some audits call the GitHub API; we honor
		// GH_TOKEN when present and run --offline otherwise so a tokenless run
		// still produces the static-analysis findings.
		name:     "zizmor",
		scanType: "SARIF",
		applies:  func(r detect.Result) bool { return r.HasWorkflows },
		ensure:   releaseEnsure("zizmor"),
		invoke: func(bin, root, out string, _ detect.Result) invocation {
			args := []string{"--format", "sarif", "--persona", "regular"}
			// Bundled policy: first-party catenahq/* may ref-pin (intentional
			// @main reusable workflow), third-party must hash-pin. --config is
			// safe here because scanctl audits a single input source (root).
			if cfgPath, err := zizmorConfigPath(); err == nil {
				args = append(args, "--config", cfgPath)
			}
			if os.Getenv("GH_TOKEN") == "" {
				args = append(args, "--offline")
			}
			args = append(args, root)
			return invocation{args: args, stdoutToOut: true}
		},
	},
}

// semgrepConfigs maps detected ecosystems to semgrep registry rule packs. The
// OWASP Top Ten pack always runs; language packs are added per detected
// ecosystem. Order is stable for testability; the root pack is implicit (none).
func semgrepConfigs(det detect.Result) []string {
	cfgs := []string{"p/owasp-top-ten"}
	if det.Has(detect.Go) {
		cfgs = append(cfgs, "p/golang")
	}
	if det.Has(detect.Python) {
		cfgs = append(cfgs, "p/python")
	}
	if det.Has(detect.Node) {
		cfgs = append(cfgs, "p/javascript", "p/typescript")
	}
	if det.Has(detect.Docker) {
		cfgs = append(cfgs, "p/dockerfile")
	}
	if det.Has(detect.Terraform) {
		cfgs = append(cfgs, "p/terraform")
	}
	return cfgs
}

// TrivyArgs builds a trivy argv from its subcommand and the rest of its flags,
// with the two flags that stop trivy reporting its install id, command and flags
// to its maker (version check and telemetry) placed right after the subcommand.
func TrivyArgs(subcommand string, rest ...string) []string {
	return append([]string{subcommand, "--skip-version-check", "--disable-telemetry"}, rest...)
}

// downloadTrivyDB fetches trivy's vulnerability database into its cache without
// scanning, so the time it takes is its own step. The scans that follow find it
// there, and fetch it themselves when this fails.
func downloadTrivyDB(ctx context.Context, bin string) error {
	// #nosec G204 -- bin is the pinned trivy; the args are fixed flags
	cmd := exec.CommandContext(ctx, bin, TrivyArgs("image", "--download-db-only", "--quiet")...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	return nil
}

// releaseTool describes a scanner distributed as a GitHub release file: the
// file's name for a version and platform ("" when the release holds none for
// it), and the binary inside it when the file is a .tar.gz ("" when the file is
// the binary).
type releaseTool struct {
	asset func(version, goos, goarch string) string
	bin   string
}

// platformFiles builds the asset func of a scanner from the release file name
// of each platform, keyed "<goos>/<goarch>", with "%s" standing for the version.
func platformFiles(files map[string]string) func(version, goos, goarch string) string {
	return func(version, goos, goarch string) string {
		return strings.ReplaceAll(files[goos+"/"+goarch], "%s", version)
	}
}

// releasePlatforms are the platforms release scanners are pinned for, in the
// order tools.lock lists their files.
var releasePlatforms = [][2]string{{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"}}

// releaseTools holds the scanners fetched from a GitHub release, keyed by the
// name tools.lock pins them under. Both the fetch and `scanctl refresh-digests`
// read it.
var releaseTools = map[string]releaseTool{
	"trivy": {
		asset: platformFiles(map[string]string{
			"linux/amd64":  "trivy_%s_Linux-64bit.tar.gz",
			"linux/arm64":  "trivy_%s_Linux-ARM64.tar.gz",
			"darwin/amd64": "trivy_%s_macOS-64bit.tar.gz",
			"darwin/arm64": "trivy_%s_macOS-ARM64.tar.gz",
		}),
		bin: "trivy",
	},
	"osv-scanner": {
		asset: platformFiles(map[string]string{
			"linux/amd64":  "osv-scanner_linux_amd64",
			"linux/arm64":  "osv-scanner_linux_arm64",
			"darwin/amd64": "osv-scanner_darwin_amd64",
			"darwin/arm64": "osv-scanner_darwin_arm64",
		}),
	},
	"gitleaks": {
		asset: platformFiles(map[string]string{
			"linux/amd64":  "gitleaks_%s_linux_x64.tar.gz",
			"linux/arm64":  "gitleaks_%s_linux_arm64.tar.gz",
			"darwin/amd64": "gitleaks_%s_darwin_x64.tar.gz",
			"darwin/arm64": "gitleaks_%s_darwin_arm64.tar.gz",
		}),
		bin: "gitleaks",
	},
	"gosec": {
		asset: platformFiles(map[string]string{
			"linux/amd64":  "gosec_%s_linux_amd64.tar.gz",
			"linux/arm64":  "gosec_%s_linux_arm64.tar.gz",
			"darwin/amd64": "gosec_%s_darwin_amd64.tar.gz",
			"darwin/arm64": "gosec_%s_darwin_arm64.tar.gz",
		}),
		bin: "gosec",
	},
	"syft": {
		asset: platformFiles(map[string]string{
			"linux/amd64":  "syft_%s_linux_amd64.tar.gz",
			"linux/arm64":  "syft_%s_linux_arm64.tar.gz",
			"darwin/amd64": "syft_%s_darwin_amd64.tar.gz",
			"darwin/arm64": "syft_%s_darwin_arm64.tar.gz",
		}),
		bin: "syft",
	},
	"zizmor": {
		asset: platformFiles(map[string]string{
			"linux/amd64":  "zizmor-x86_64-unknown-linux-gnu.tar.gz",
			"linux/arm64":  "zizmor-aarch64-unknown-linux-gnu.tar.gz",
			"darwin/amd64": "zizmor-x86_64-apple-darwin.tar.gz",
			"darwin/arm64": "zizmor-aarch64-apple-darwin.tar.gz",
		}),
		bin: "zizmor",
	},
}

// hostOS and hostArch are the platform release files are fetched for.
var hostOS, hostArch = runtime.GOOS, runtime.GOARCH

// releaseEnsure returns an ensure func for a releaseTools scanner: the release
// file checked against the sha256 tools.lock pins for it (see releaseFile), then
// made executable (a plain binary) or with its binary extracted from it afresh
// (a .tar.gz). The check and extraction run once per tool version per process.
func releaseEnsure(tool string) func(context.Context, LockEntry, string) (string, error) {
	return func(ctx context.Context, e LockEntry, _ string) (string, error) {
		return releaseBin(ctx, tool, e, true)
	}
}

// releaseBin is the binary releaseEnsure returns; without fetch it comes from
// the cache alone (see releaseFile).
func releaseBin(ctx context.Context, tool string, e LockEntry, fetch bool) (string, error) {
	rt, ok := releaseTools[tool]
	if !ok {
		return "", fmt.Errorf("%s: not a release tool", tool)
	}
	name := rt.asset(e.Version, hostOS, hostArch)
	if name == "" {
		return "", fmt.Errorf("%s: release scanners are pinned for linux and darwin on amd64 and arm64, not %s/%s", tool, hostOS, hostArch)
	}
	return checkedOnce(tool, e, func() (string, error) {
		file, err := releaseFile(ctx, tool, e, name, fetch)
		if err != nil {
			return "", err
		}
		if rt.bin == "" {
			if err := os.Chmod(file, 0o755); err != nil { // #nosec G302 -- a scanner binary must be executable
				return "", err
			}
			return file, nil
		}
		dest := filepath.Join(filepath.Dir(file), hostOS+"-"+hostArch, tool)
		if err := extractTarGz(file, rt.bin, dest); err != nil {
			return "", err
		}
		return dest, nil
	})
}

// ReleaseBin returns the path of the pinned release binary of tool (trivy,
// osv-scanner, syft, ...), fetched and checked as releaseEnsure does. Offline,
// only a cached file whose sha256 matches the pin is used, and any other is
// ErrNotCached.
func ReleaseBin(ctx context.Context, lock Lock, tool string, offline bool) (string, error) {
	entry, err := lock.Entry(tool)
	if err != nil {
		return "", err
	}
	bin, err := releaseBin(ctx, tool, entry, !offline)
	if errors.Is(err, ErrNotCached) {
		return "", err
	}
	if err != nil {
		return "", fmt.Errorf("%s fetch: %w", tool, err)
	}
	return bin, nil
}
