package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/catenahq/scanctl/internal/exploited"
	"github.com/catenahq/scanctl/internal/runner"
)

const craSBOM = "../../internal/cra/testdata/scan/sbom.cdx.json"

// stubCra puts scripts in place of trivy and osv-scanner that report the testdata findings (none when failing), and a
// KEV list that names CVE-2026-0001, in a fresh cache.
func stubCra(t *testing.T, failing bool) {
	t.Helper()
	t.Setenv("SCANCTL_CACHE", t.TempDir())
	dir := t.TempDir()
	for tool, out := range map[string]string{"trivy": "trivy.json", "osv-scanner": "osv.json"} {
		src, err := filepath.Abs("../../internal/cra/testdata/scan/" + out)
		if err != nil {
			t.Fatal(err)
		}
		script := "#!/bin/sh\nfor a; do [ \"$prev\" = --output ] && o=$a; prev=$a; done\ncp '" + src + "' \"$o\"\n"
		if failing {
			script = "#!/bin/sh\nexit 3\n"
		}
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0o700); err != nil { // #nosec G306 -- a test stand-in for a matcher
			t.Fatal(err)
		}
	}
	savedBin, savedFeeds := craBin, craFeeds
	t.Cleanup(func() { craBin, craFeeds = savedBin, savedFeeds })
	craBin = func(_ context.Context, _ runner.Lock, tool string, _ bool) (string, error) {
		return filepath.Join(dir, tool), nil
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev.json":
			fmt.Fprint(w, `{"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	craFeeds = func() *exploited.Client {
		c := exploited.NewClient(srv.URL+"/kev.json", srv.URL)
		c.EPSSBulkURL = srv.URL + "/epss.csv.gz"
		return c
	}
}

func TestCraUsageErrors(t *testing.T) {
	stubCra(t, false)
	for name, args := range map[string][]string{
		"no input":     {},
		"two inputs":   {craSBOM, craSBOM},
		"language":     {"-lang", "de", craSBOM},
		"unknown flag": {"-gate", craSBOM},
		"missing lock": {"-lock", filepath.Join(t.TempDir(), "none.lock"), craSBOM},
	} {
		var out bytes.Buffer
		if code := craCmd(args, &out); code != 2 || out.Len() != 0 {
			t.Errorf("%s: exit %d, stdout %q; want 2 and no report", name, code, out.String())
		}
	}
}

func TestCraWritesTheReportAndExitsZero(t *testing.T) {
	stubCra(t, false)
	dir := t.TempDir()
	jsonOut, sarifOut, sbomOut := filepath.Join(dir, "r.json"), filepath.Join(dir, "r.sarif"), filepath.Join(dir, "sbom.json")
	var out bytes.Buffer
	if code := craCmd([]string{"-lang", "fr", "-json", jsonOut, "-sarif", sarifOut, "-sbom", sbomOut, craSBOM}, &out); code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	if md := out.String(); !strings.HasPrefix(md, "## Analyse CRA\n") ||
		!strings.HasSuffix(md, "https://app.ukemi.dev/login?utm_source=scanctl&utm_campaign=cra\n") {
		t.Errorf("stdout:\n%s", md)
	}
	var rep struct {
		ExploitedCount int `json:"exploited_count"`
	}
	var sar struct {
		Runs []struct {
			Tool struct{ Driver struct{ Name string } }
		}
	}
	for path, v := range map[string]any{jsonOut: &rep, sarifOut: &sar} {
		data, err := os.ReadFile(path) // #nosec G304 -- under the test's temp dir
		if err != nil || json.Unmarshal(data, v) != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	if rep.ExploitedCount != 1 || len(sar.Runs) != 1 || sar.Runs[0].Tool.Driver.Name != "scanctl-cra" {
		t.Errorf("json exploited %d, sarif runs %+v", rep.ExploitedCount, sar.Runs)
	}
	if _, err := os.Stat(sbomOut); err != nil {
		t.Errorf("-sbom: %v", err)
	}
}

func TestCraFailsOnAnExploitedFindingOnlyWhenAsked(t *testing.T) {
	stubCra(t, false)
	var out bytes.Buffer
	if code := craCmd([]string{"-fail-on-exploited", craSBOM}, &out); code != 1 || !strings.Contains(out.String(), "CVE-2026-0001") {
		t.Errorf("exit %d, want 1 with the report written:\n%s", code, out.String())
	}
	// Offline with an empty cache the lists are unknown: the check cannot complete, and the report says so.
	out.Reset()
	t.Setenv("SCANCTL_CACHE", t.TempDir())
	var code int
	stderr := craStderr(t, func() { code = craCmd([]string{"-offline", "-fail-on-exploited", craSBOM}, &out) })
	if code != 2 || !strings.Contains(stderr, "exploited check could not complete") || !strings.Contains(out.String(), "could not be fetched") {
		t.Errorf("offline: exit %d, stderr %q, want 2 after the report:\n%s", code, stderr, out.String())
	}
	out.Reset()
	if code := craCmd([]string{"-offline", craSBOM}, &out); code != 0 {
		t.Errorf("offline without -fail-on-exploited: exit %d, want 0", code)
	}
}

// craStderr runs f with os.Stderr going to a file, and returns what f wrote there.
func craStderr(t *testing.T, f func()) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = file
	f()
	os.Stderr = saved
	_ = file.Close()
	data, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestCraPrintsTheReportBeforeAFileItCannotWrite(t *testing.T) {
	stubCra(t, false)
	var out bytes.Buffer
	var code int
	stderr := craStderr(t, func() {
		code = craCmd([]string{"-json", filepath.Join(t.TempDir(), "none", "r.json"), craSBOM}, &out)
	})
	if code != 2 || !strings.HasPrefix(out.String(), "## CRA scan\n") || !strings.Contains(stderr, "r.json") {
		t.Errorf("exit %d, stderr %q, stdout:\n%s", code, stderr, out.String())
	}
}

func TestCraOfflineOfAnImageReferenceIsExitTwo(t *testing.T) {
	stubCra(t, false)
	var out bytes.Buffer
	var code int
	stderr := craStderr(t, func() { code = craCmd([]string{"-offline", "alpine:3.21"}, &out) })
	if code != 2 || out.Len() != 0 || !strings.Contains(stderr, "docker save -o image.tar alpine:3.21") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestCraOfAMissingPathIsAnErrorNotAnImage(t *testing.T) {
	stubCra(t, false)
	for _, input := range []string{"./none.json", filepath.Join(t.TempDir(), "none.json"), "~/none"} {
		var out bytes.Buffer
		var code int
		stderr := craStderr(t, func() { code = craCmd([]string{input}, &out) })
		if code != 2 || out.Len() != 0 || !strings.Contains(stderr, "no such file or directory") {
			t.Errorf("%s: exit %d, stderr %q", input, code, stderr)
		}
	}
}

func TestCraExitsTwoWithoutAMatcherOrAReadableInput(t *testing.T) {
	stubCra(t, true)
	var out bytes.Buffer
	if code := craCmd([]string{craSBOM}, &out); code != 2 || out.Len() != 0 {
		t.Errorf("no matcher: exit %d, stdout %q", code, out.String())
	}
	stubCra(t, false)
	craBin = func(context.Context, runner.Lock, string, bool) (string, error) { return "", errors.New("no network") }
	if code := craCmd([]string{craSBOM}, &out); code != 2 {
		t.Errorf("no binary: exit %d", code)
	}
	stubCra(t, false)
	bad := filepath.Join(t.TempDir(), "bom.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := craCmd([]string{bad}, &out); code != 2 || out.Len() != 0 {
		t.Errorf("unreadable SBOM: exit %d", code)
	}
}
