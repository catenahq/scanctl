package runner

import (
	"context"
	"os"
	"os/exec"
	"testing"
)

// releaseHostEnv turns on the test that downloads the release scanners of the
// host from GitHub; ci/run macos sets it.
const releaseHostEnv = "SCANCTL_RELEASE_HOST"

// The pinned trivy, osv-scanner and syft of the host platform are downloaded,
// checked against their pins and run.
func TestReleaseScannersOfTheHostRun(t *testing.T) {
	if os.Getenv(releaseHostEnv) == "" {
		t.Skipf("%s is not set: no release scanner is downloaded", releaseHostEnv)
	}
	t.Setenv("SCANCTL_CACHE", t.TempDir())
	lock, err := LoadLock(committedLock)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"trivy", "osv-scanner", "syft"} {
		t.Run(tool, func(t *testing.T) {
			e, err := lock.Entry(tool)
			if err != nil {
				t.Fatal(err)
			}
			bin, err := releaseEnsure(tool)(context.Background(), e, "")
			if err != nil {
				t.Fatal(err)
			}
			// #nosec G204 -- bin is a pinned scanner of the test's own cache
			if out, err := exec.Command(bin, "--version").CombinedOutput(); err != nil {
				t.Fatalf("%s --version: %v\n%s", tool, err, out)
			}
		})
	}
}
