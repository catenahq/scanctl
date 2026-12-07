// SPDX-License-Identifier: Apache-2.0

package cra

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/catenahq/scanctl/internal/exploited"
	"github.com/catenahq/scanctl/internal/runner"
)

// lodashLock is an npm lockfile of lodash 4.17.20, which CVE-2021-23337 affects.
const lodashLock = `{
  "name": "fixture",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {"name": "fixture", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}},
    "node_modules/lodash": {"version": "4.17.20", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}
  }
}
`

// The pinned syft, trivy and osv-scanner of the host are downloaded and scan a directory holding a known
// vulnerability: online, which fills the scanner databases, then offline from them. SCANCTL_RELEASE_HOST turns it on;
// ci/run macos sets it. The feeds are left unreachable: they have tests of their own.
func TestScanWithTheReleaseScanners(t *testing.T) {
	if os.Getenv("SCANCTL_RELEASE_HOST") == "" {
		t.Skip("SCANCTL_RELEASE_HOST is not set: no release scanner is downloaded")
	}
	root := t.TempDir()
	t.Setenv("SCANCTL_CACHE", root)
	lock, err := runner.LoadLock("../../tools.lock")
	if err != nil {
		t.Fatal(err)
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	feeds := exploited.NewClient(closed.URL+"/kev.json", closed.URL)
	feeds.EPSSBulkURL = closed.URL + "/epss.csv.gz"
	o := Options{
		Input:     writeTree(t, map[string]string{"package-lock.json": lodashLock}),
		Lang:      "en",
		CacheRoot: root,
		Now:       time.Now(),
		Feeds:     feeds,
		HTTP:      http.DefaultClient,
	}
	for _, offline := range []bool{false, true} {
		o.Offline = offline
		o.Bin = func(ctx context.Context, tool string) (string, error) {
			return runner.ReleaseBin(ctx, lock, tool, offline)
		}
		o.SBOM = func(ctx context.Context, source, out string) error {
			return runner.GenerateSBOM(ctx, source, lock, out, offline)
		}
		r, err := Scan(context.Background(), o)
		if err != nil {
			t.Fatalf("offline %v: %v", offline, err)
		}
		for _, m := range r.Matchers[:2] {
			if !m.Ran {
				t.Errorf("offline %v: %s did not run: %s", offline, m.Name, m.Reason)
			}
		}
		found := false
		for _, f := range r.Findings {
			found = found || f.Component.Name == "lodash" && (f.ID == "CVE-2021-23337" || slices.Contains(f.Aliases, "CVE-2021-23337"))
		}
		if !found {
			t.Errorf("offline %v: CVE-2021-23337 in lodash not found: %+v", offline, r.Findings)
		}
	}
}
