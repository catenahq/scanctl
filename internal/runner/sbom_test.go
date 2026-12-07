package runner

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// syft writes CycloneDX 1.6 without its update check; offline, an input that is not on disk is read from image
// archives and OCI layout folders only, and a directory or file is read as it is.
func TestSyftCommand(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "sbom.json")
	for _, c := range []struct {
		source  string
		offline bool
		from    bool
	}{{"alpine:3.21", false, false}, {"alpine:3.21", true, true}, {dir, true, false}} {
		cmd := syftCommand(context.Background(), "syft", c.source, out, c.offline)
		args := strings.Join(cmd.Args[1:], " ")
		want := "scan " + c.source + " -o cyclonedx-json@1.6=" + out + " -q"
		if c.from {
			want += " --from docker-archive,oci-archive,oci-dir"
		}
		if args != want {
			t.Errorf("args = %q, want %q", args, want)
		}
		if !slices.Contains(cmd.Env, "SYFT_CHECK_FOR_APP_UPDATE=false") {
			t.Errorf("%s: env lacks SYFT_CHECK_FOR_APP_UPDATE=false", c.source)
		}
	}
}
