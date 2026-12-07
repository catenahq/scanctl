package runner

import (
	"context"
	"fmt"
	"os"
	"os/exec"
)

// GenerateSBOM writes a CycloneDX JSON SBOM of source, a directory or an image
// reference, to outPath using syft, the pinned release (lazy-fetched). syft
// writes a bill of materials for Dependency-Track and for scanctl cra, outside
// the SARIF registry.
func GenerateSBOM(ctx context.Context, source string, lock Lock, outPath string) error {
	bin, err := ReleaseBin(ctx, lock, "syft")
	if err != nil {
		return err
	}
	// #nosec G204 -- bin is the pinned syft; source is the scan target path or image reference
	cmd := exec.CommandContext(ctx, bin, "scan", source, "-o", "cyclonedx-json="+outPath, "-q")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("syft scan: %w\n%s", err, out)
	}
	if fi, err := os.Stat(outPath); err != nil || fi.Size() == 0 {
		return fmt.Errorf("syft produced no SBOM at %s", outPath)
	}
	return nil
}
