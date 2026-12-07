package runner

import (
	"context"
	"fmt"
	"os"
	"os/exec"
)

// syftLocalSources are the syft sources an offline scan reads an image from:
// image archives and OCI layout folders on disk, never a registry or a daemon
// (a daemon pulls an image it lacks).
const syftLocalSources = "docker-archive,oci-archive,oci-dir"

// GenerateSBOM writes a CycloneDX 1.6 JSON SBOM of source, a directory or an
// image reference, to outPath using syft, the pinned release (lazy-fetched;
// offline, from the cache only). syft writes a bill of materials for
// Dependency-Track and for scanctl cra, outside the SARIF registry.
func GenerateSBOM(ctx context.Context, source string, lock Lock, outPath string, offline bool) error {
	bin, err := ReleaseBin(ctx, lock, "syft", offline)
	if err != nil {
		return err
	}
	if out, err := syftCommand(ctx, bin, source, outPath, offline).CombinedOutput(); err != nil {
		return fmt.Errorf("syft scan: %w\n%s", err, out)
	}
	if fi, err := os.Stat(outPath); err != nil || fi.Size() == 0 {
		return fmt.Errorf("syft produced no SBOM at %s", outPath)
	}
	return nil
}

// syftCommand is syft scan of source to outPath, with its update check off.
// Offline, a source that is not on disk is read from syftLocalSources only.
func syftCommand(ctx context.Context, bin, source, outPath string, offline bool) *exec.Cmd {
	args := []string{"scan", source, "-o", "cyclonedx-json@1.6=" + outPath, "-q"}
	if _, err := os.Stat(source); offline && err != nil {
		args = append(args, "--from", syftLocalSources)
	}
	// #nosec G204 -- bin is the pinned syft; source is the scan target path or image reference
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "SYFT_CHECK_FOR_APP_UPDATE=false")
	return cmd
}
