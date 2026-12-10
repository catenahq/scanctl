package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultEnablesCoreTools(t *testing.T) {
	d := Default()
	for _, name := range []string{"osv-scanner", "trivy", "gitleaks", "gosec", "govulncheck", "semgrep", "zizmor", "guarddog", "trivy-license"} {
		tc, ok := d.Tools[name]
		if !ok || !tc.Enabled {
			t.Errorf("default should enable %s", name)
		}
	}
	if d.Profile != "sellable" {
		t.Errorf("default profile = %q, want sellable", d.Profile)
	}
	if d.Gate.Floor != SevHigh {
		t.Errorf("default floor = %q, want high", d.Gate.Floor)
	}
}

// What a change to the repo can fix blocks by default: dependency CVEs, SAST,
// secrets, workflow findings, malicious packages. Licenses stay advisory.
func TestDefaultsBlockOnEverythingACodeChangeFixes(t *testing.T) {
	d := Default()
	for _, n := range []string{"osv-scanner", "trivy", "govulncheck", "gosec", "gitleaks", "semgrep", "zizmor", "guarddog"} {
		if d.Tools[n].Mode != ModeBlock {
			t.Errorf("%s defaults to %q, want block", n, d.Tools[n].Mode)
		}
	}
	if d.Tools["trivy-license"].Mode != ModeReport {
		t.Error("trivy-license should stay report-mode")
	}
}

func TestLoadMissingFileReturnsDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "does-not-exist.yml"))
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if cfg.Profile != "sellable" {
		t.Errorf("expected defaults, got profile %q", cfg.Profile)
	}
}

func TestLoadOverlaysFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scanctl.yml")
	yml := `
gate:
  floor: critical
tools:
  gitleaks:
    enabled: true
    mode: block
`
	if err := os.WriteFile(path, []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Gate.Floor != SevCritical {
		t.Errorf("floor = %q, want critical", cfg.Gate.Floor)
	}
	if cfg.Tools["gitleaks"].Mode != ModeBlock {
		t.Errorf("gitleaks mode = %q, want block", cfg.Tools["gitleaks"].Mode)
	}
	// Untouched defaults survive the overlay.
	if !cfg.Tools["trivy"].Enabled {
		t.Errorf("trivy should remain enabled after overlay")
	}
}

func TestLoadImagesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scanctl.yml")
	yml := "images:\n  - ghcr.io/x/app:1.2.3\n  - docker.io/library/nginx:1.27\n"
	if err := os.WriteFile(path, []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Images) != 2 || cfg.Images[0] != "ghcr.io/x/app:1.2.3" {
		t.Errorf("images = %v, want the two configured refs", cfg.Images)
	}
}

func TestLoadPublishedImages(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scanctl.yml")
	if err := os.WriteFile(path, []byte("published_images:\n  - ghcr.io/x/app:latest\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.PublishedImages) != 1 || cfg.PublishedImages[0] != "ghcr.io/x/app:latest" || len(cfg.Images) != 0 {
		t.Errorf("published = %v, images = %v; want the one published ref only", cfg.PublishedImages, cfg.Images)
	}
}

func TestLoadImagePinsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scanctl.yml")
	yml := "image_pins:\n" +
		"  - file: payload/engines/tier1/catalog.go\n" +
		"    pattern: 'c\\.\\w+Image = \"([^\"]+)\"'\n"
	if err := os.WriteFile(path, []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ImagePins) != 1 {
		t.Fatalf("image_pins = %v, want the one configured pin", cfg.ImagePins)
	}
	if cfg.ImagePins[0].File != "payload/engines/tier1/catalog.go" {
		t.Errorf("file = %q", cfg.ImagePins[0].File)
	}
	if cfg.ImagePins[0].Pattern == "" {
		t.Error("pattern did not survive the round trip")
	}
}

func TestLoadLicenseIgnored(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scanctl.yml")
	yml := "license:\n  ignored:\n    - LGPL-3.0-or-later\n"
	if err := os.WriteFile(path, []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.License.Ignored) != 1 || cfg.License.Ignored[0] != "LGPL-3.0-or-later" {
		t.Errorf("license.ignored = %v, want [LGPL-3.0-or-later]", cfg.License.Ignored)
	}
	// Absent key keeps the empty default.
	if d := Default(); len(d.License.Ignored) != 0 {
		t.Errorf("default license.ignored = %v, want empty", d.License.Ignored)
	}
}

func TestLoadRejectsInvalidProfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scanctl.yml")
	if err := os.WriteFile(path, []byte("profile: bogus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("expected error for invalid profile")
	}
}

func TestSeverityRankOrder(t *testing.T) {
	if !(SevCritical.Rank() > SevHigh.Rank() &&
		SevHigh.Rank() > SevMedium.Rank() &&
		SevMedium.Rank() > SevLow.Rank() &&
		SevLow.Rank() > SevNone.Rank()) {
		t.Error("severity ranks are not strictly ordered")
	}
}
