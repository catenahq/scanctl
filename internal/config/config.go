// Package config loads scanctl.yml: which tools are enabled, whether each one
// blocks or only reports, the global gate severity floor, and ignore globs.
// When no file is present the built-in defaults apply, so `scanctl run .` works
// with zero configuration.
package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Mode controls whether a tool's findings affect the exit code.
type Mode string

const (
	// ModeBlock: findings at/above the gate floor fail the run.
	ModeBlock Mode = "block"
	// ModeReport: findings surface in the report but never fail the run.
	ModeReport Mode = "report"
)

// Severity is the gate floor, ordered low to high by Rank.
type Severity string

const (
	SevNone     Severity = "none"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

// Rank maps a severity to a comparable integer (higher = more severe).
func (s Severity) Rank() int {
	switch s {
	case SevCritical:
		return 4
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	default:
		return 0
	}
}

// ToolConfig is the per-tool knob set.
type ToolConfig struct {
	Enabled bool `yaml:"enabled"`
	Mode    Mode `yaml:"mode"`
}

// Config is the whole scanctl.yml.
type Config struct {
	// Profile is "sellable" (default) or "full". It gates profile-restricted
	// tools (e.g. Semgrep registry rules / deps.dev are full-only). See Profile*.
	Profile string `yaml:"profile"`
	// Gate.Floor: a blocking tool fails the run on a finding at/above this.
	Gate GateConfig `yaml:"gate"`
	// Tools keyed by canonical tool name (osv-scanner, trivy, gitleaks, ...).
	Tools map[string]ToolConfig `yaml:"tools"`
	// Ignore globs, applied during detection and passed to tools that accept them.
	Ignore []string `yaml:"ignore"`
	// Images are container refs to scan with trivy image (in addition to the fs
	// scan). Empty = no image scan; only repos that ship images set this.
	Images []string `yaml:"images"`
	// ImagePins read the refs to scan out of the repo's own source files, so a
	// pin is scanned where it is declared rather than copied into this config.
	ImagePins []ImagePin `yaml:"image_pins"`
	// OwnImages are images the repo builds itself, set by the -own-image flag
	// (the ref exists only once the workflow has built it). Their findings gate
	// on every run, like the tree's.
	OwnImages []string `yaml:"-"`
	// PublishedImages are images the repo publishes. A run with no change to
	// grade scans them as own images, so their findings gate; a pull request
	// or push run does not scan them.
	PublishedImages []string `yaml:"published_images"`
	// License tunes the trivy-license pass.
	License LicenseConfig `yaml:"license"`
	// Upload targets the aggregation plane (P2/P3); empty = serverless (v1).
	Upload UploadConfig `yaml:"upload"`
}

// Profile values.
const (
	ProfileSellable = "sellable"
	ProfileFull     = "full"
)

// ImagePin locates container refs inside one of the repo's own files. The pin
// a host actually runs already lives somewhere -- a Go catalog, an Ansible
// role default, a compose file -- and a literal `images:` entry would be a
// second copy of it, kept in step by hand and wrong the day it is not.
//
// Pattern needs exactly one capturing group. EVERY match in the file is
// scanned, so one entry covers a file that pins several images. A pattern is
// narrower than a bare `<repo>:<tag>` grep on purpose: prose in a nearby
// comment matches that shape too, and the scan would then chase a ref no host
// runs.
//
// Repo says what the captured group is. Empty (the usual case) means the group
// is a whole `<repo>:<tag>`, as written by a Go catalog or a compose `image:`
// line. Set, it means the group is the TAG alone and the ref is
// `<Repo>:<group>` -- which is how an Ansible role default has to be read,
// since it splits the two:
//
//	keycloak_image_tag: "26.6.4"
//	keycloak_image: >-
//	  {{ ('quay.io/phasetwo/phasetwo-keycloak:' ~ keycloak_image_tag) | ... }}
//
// The tag line is the one to match. Matching the `_image:` line resolves to
// the literal Jinja expression instead.
//
// Because File is read from the tree being scanned, a --baseline-ref run
// resolves the merge-base's pins from its worktree and the diff gate compares
// the image this change proposes against the image it replaces.
type ImagePin struct {
	File    string `yaml:"file"`
	Pattern string `yaml:"pattern"`
	Repo    string `yaml:"repo"`
}

// GateConfig holds the global severity floor.
type GateConfig struct {
	Floor Severity `yaml:"floor"`
}

// LicenseConfig tunes the trivy-license pass. Ignored is a list of license
// identifiers (e.g. LGPL-3.0-or-later) the repo has reviewed and accepted;
// they are dropped from the scan entirely (trivy --ignored-licenses) instead
// of surfacing as restricted-license findings on every run.
type LicenseConfig struct {
	Ignored []string `yaml:"ignored"`
}

// UploadConfig points scanctl at the aggregation plane. A target is active only
// when its URL is set AND its credential env var is present; otherwise it is
// skipped with a warning (robustness: a misconfigured dashboard never fails the
// scan itself).
type UploadConfig struct {
	DefectDojo      DefectDojoConfig      `yaml:"defectdojo"`
	DependencyTrack DependencyTrackConfig `yaml:"dependency_track"`
}

// DefectDojoConfig: findings dashboard. Token from env DEFECTDOJO_TOKEN.
type DefectDojoConfig struct {
	URL            string `yaml:"url"`
	ProductName    string `yaml:"product_name"`
	EngagementName string `yaml:"engagement_name"`
}

// DependencyTrackConfig: SBOM portfolio. API key from env DEPENDENCYTRACK_APIKEY.
type DependencyTrackConfig struct {
	URL            string `yaml:"url"`
	ProjectName    string `yaml:"project_name"`
	ProjectVersion string `yaml:"project_version"`
}

// Default returns the zero-config baseline: sellable profile, high floor, and
// every scanner whose findings a change to the repo can fix in block mode --
// dependency CVEs (osv, trivy, govulncheck), SAST (gosec, semgrep), secrets
// (gitleaks), workflow supply chain (zizmor), malicious packages (guarddog).
// zizmor's one known false positive, unpinned first-party @main
// reusable-workflow refs, is exempted by the bundled policy (catenahq/* may
// ref-pin; third-party must hash-pin; see runner/zizmor.go). trivy-license
// reports: a copyleft license is a policy question, not a vulnerability.
// semgrep is fullOnly, so it only actually runs under the "full" profile
// (catena's internal scanctl.yml sets that).
func Default() Config {
	return Config{
		Profile: ProfileSellable,
		Gate:    GateConfig{Floor: SevHigh},
		Tools: map[string]ToolConfig{
			"osv-scanner":   {Enabled: true, Mode: ModeBlock},
			"trivy":         {Enabled: true, Mode: ModeBlock},
			"govulncheck":   {Enabled: true, Mode: ModeBlock},
			"gosec":         {Enabled: true, Mode: ModeBlock},
			"gitleaks":      {Enabled: true, Mode: ModeBlock},
			"semgrep":       {Enabled: true, Mode: ModeBlock},
			"zizmor":        {Enabled: true, Mode: ModeBlock},
			"guarddog":      {Enabled: true, Mode: ModeBlock},
			"trivy-license": {Enabled: true, Mode: ModeReport},
		},
		Ignore: []string{".git", "vendor", "node_modules", "testdata", ".venv"},
	}
}

// Load reads scanctl.yml at path, layering it over Default. A missing file is
// not an error: defaults are returned. Unknown tools in the file are kept (the
// runner ignores ones it has no definition for).
func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path) // #nosec G304 -- path is the operator-provided scanctl.yml

	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("read %s: %w", path, err)
	}
	var fromFile Config
	if err := yaml.Unmarshal(data, &fromFile); err != nil {
		return cfg, fmt.Errorf("parse %s: %w", path, err)
	}
	if fromFile.Profile != "" {
		cfg.Profile = fromFile.Profile
	}
	if fromFile.Gate.Floor != "" {
		cfg.Gate.Floor = fromFile.Gate.Floor
	}
	for name, tc := range fromFile.Tools {
		cfg.Tools[name] = tc
	}
	if fromFile.Ignore != nil {
		cfg.Ignore = fromFile.Ignore
	}
	if fromFile.Images != nil {
		cfg.Images = fromFile.Images
	}
	if fromFile.ImagePins != nil {
		cfg.ImagePins = fromFile.ImagePins
	}
	if fromFile.PublishedImages != nil {
		cfg.PublishedImages = fromFile.PublishedImages
	}
	if fromFile.License.Ignored != nil {
		cfg.License = fromFile.License
	}
	cfg.Upload = fromFile.Upload
	switch cfg.Profile {
	case ProfileSellable, ProfileFull:
	default:
		return cfg, fmt.Errorf("invalid profile %q (want %q or %q)", cfg.Profile, ProfileSellable, ProfileFull)
	}
	return cfg, nil
}
