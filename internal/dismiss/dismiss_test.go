package dismiss

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/catenahq/scanctl/internal/baseline"
	"github.com/catenahq/scanctl/internal/sarif"
)

func result(tool, rule, path string, line int, suppressed bool) sarif.Result {
	r := sarif.Result{
		RuleID: rule,
		Locations: []sarif.Location{{PhysicalLocation: sarif.PhysicalLocation{
			ArtifactLocation: sarif.ArtifactLocation{URI: path},
			Region:           &sarif.Region{StartLine: line},
		}}},
	}
	if suppressed {
		r.Suppressions = []sarif.Suppression{{Kind: "external", Justification: sarif.AcceptedInBaseline}}
	}
	_ = tool
	return r
}

func report(tool string, results ...sarif.Result) *sarif.Report {
	rep := sarif.New()
	rep.Runs = append(rep.Runs, sarif.Run{
		Tool:    sarif.Tool{Driver: sarif.Driver{Name: tool}},
		Results: results,
	})
	return rep
}

func TestDismissMatchesAndSkipsUnsuppressed(t *testing.T) {
	var dismissed []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/code-scanning/alerts"):
			if r.URL.Query().Get("state") != "open" {
				t.Errorf("state = %q, want open", r.URL.Query().Get("state"))
			}
			fmt.Fprint(w, `[
				{"number": 55, "rule": {"id": "renovate-missing-minimum-release-age"}, "tool": {"name": "semgrep"}, "most_recent_instance": {"location": {"path": "renovate.json", "start_line": 1}}},
				{"number": 60, "rule": {"id": "CVE-2026-1"}, "tool": {"name": "trivy"}, "most_recent_instance": {"location": {"path": "package-lock.json", "start_line": 4}}}
			]`)
		case r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/code-scanning/alerts/"):
			var n int
			fmt.Sscanf(r.URL.Path, "/repos/o/r/code-scanning/alerts/%d", &n)
			dismissed = append(dismissed, n)
			auth := r.Header.Get("Authorization")
			if auth != "Bearer secret" {
				t.Errorf("auth = %q", auth)
			}
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()

	// Only the semgrep/renovate.json:1 result is baseline-suppressed; the
	// trivy result at a DIFFERENT line is not, and must not be touched even
	// though an open alert with the same rule/tool/file exists at a
	// different line.
	rep := report("semgrep", result("semgrep", "renovate-missing-minimum-release-age", "renovate.json", 1, true))
	rep.Merge(report("trivy", result("trivy", "CVE-2026-1", "package-lock.json", 9, false)))

	c := Client{BaseURL: srv.URL, Owner: "o", Repo: "r", Token: "secret", HTTPClient: srv.Client()}
	n, err := c.Dismiss(context.Background(), rep)
	if err != nil {
		t.Fatalf("dismiss: %v", err)
	}
	if n != 1 {
		t.Errorf("dismissed count = %d, want 1", n)
	}
	if len(dismissed) != 1 || dismissed[0] != 55 {
		t.Errorf("dismissed alerts = %v, want [55]", dismissed)
	}
}

// The alerts API names the tool "Trivy" for an upload named "trivy", and an
// image run is uploaded as "trivy-image".
func TestDismissMatchesToolNamesInAnyCaseAndByUploadName(t *testing.T) {
	var dismissed []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `[
				{"number": 1, "rule": {"id": "CVE-1"}, "tool": {"name": "Trivy"}, "most_recent_instance": {"location": {"path": "go.mod", "start_line": 3}}},
				{"number": 2, "rule": {"id": "CVE-2/redis"}, "tool": {"name": "trivy-image"}, "most_recent_instance": {"location": {"path": "usr/bin/x", "start_line": 1}}},
				{"number": 3, "rule": {"id": "CVE-2/redis"}, "tool": {"name": "Trivy"}, "most_recent_instance": {"location": {"path": "usr/bin/x", "start_line": 1}}}
			]`)
			return
		}
		var n int
		fmt.Sscanf(r.URL.Path, "/repos/o/r/code-scanning/alerts/%d", &n)
		dismissed = append(dismissed, n)
	}))
	defer srv.Close()

	rep := report("trivy", result("trivy", "CVE-1", "go.mod", 3, true))
	image := report("trivy", result("trivy", "CVE-2/redis", "usr/bin/x", 1, true))
	image.Runs[0].AutomationDetails = &sarif.AutomationDetails{ID: sarif.ImageCategory("redis:8.10.1")}
	rep.Merge(image)

	c := Client{BaseURL: srv.URL, Owner: "o", Repo: "r", Token: "secret", HTTPClient: srv.Client()}
	n, err := c.Dismiss(context.Background(), rep)
	if err != nil {
		t.Fatalf("dismiss: %v", err)
	}
	if n != 2 || len(dismissed) != 2 || dismissed[0] != 1 || dismissed[1] != 2 {
		t.Errorf("dismissed %d alerts %v, want [1 2]: the image finding matches the trivy-image alert only", n, dismissed)
	}
}

func TestDismissNoOpWhenNothingSuppressed(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()

	rep := report("trivy", result("trivy", "CVE-2026-1", "package-lock.json", 9, false))
	c := Client{BaseURL: srv.URL, Owner: "o", Repo: "r", Token: "secret", HTTPClient: srv.Client()}
	n, err := c.Dismiss(context.Background(), rep)
	if err != nil {
		t.Fatalf("dismiss: %v", err)
	}
	if n != 0 {
		t.Errorf("dismissed count = %d, want 0", n)
	}
	if called {
		t.Error("should not call the API when nothing is baseline-suppressed")
	}
}

// A finding the base commit already had is suppressed for the gate, but
// nobody accepted it: its alert stays open.
func TestDismissLeavesAFindingSuppressedOnlyByTheDiffOpen(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	defer srv.Close()

	for _, why := range []string{sarif.PresentBefore, sarif.NoChangeToGrade} {
		r := result("trivy", "CVE-2026-1", "oauth2-proxy/oauth2-proxy", 1, false)
		r.Suppressions = []sarif.Suppression{{Kind: "external", Justification: why}}
		c := Client{BaseURL: srv.URL, Owner: "o", Repo: "r", Token: "secret", HTTPClient: srv.Client()}
		if n, err := c.Dismiss(context.Background(), report("trivy", r)); err != nil || n != 0 {
			t.Errorf("%s: dismissed %d (err %v), want 0", why, n, err)
		}
	}
	if called {
		t.Error("called the alerts API for findings no baseline accepted")
	}
}

// An alert scanctl dismissed reopens when the baseline no longer accepts its
// finding; one a person dismissed, or one the baseline still accepts, stays as
// it is.
func TestReopenReopensOnlyAlertsScanctlDismissedForAFindingNoLongerAccepted(t *testing.T) {
	var reopened []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Query().Get("state") != "dismissed" {
				t.Errorf("state = %q, want dismissed", r.URL.Query().Get("state"))
			}
			fmt.Fprintf(w, `[
				{"number": 1, "dismissed_comment": %q, "rule": {"id": "CVE-1/redis"}, "tool": {"name": "trivy-image"}, "most_recent_instance": {"location": {"path": "usr/bin/x", "start_line": 1}}},
				{"number": 2, "dismissed_comment": "by hand", "rule": {"id": "CVE-1/redis"}, "tool": {"name": "trivy-image"}, "most_recent_instance": {"location": {"path": "usr/bin/x", "start_line": 1}}},
				{"number": 3, "dismissed_comment": %q, "rule": {"id": "CVE-9/redis"}, "tool": {"name": "trivy-image"}, "most_recent_instance": {"location": {"path": "usr/bin/y", "start_line": 1}}}
			]`, dismissComment, dismissComment)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || r.Method != http.MethodPatch || body["state"] != "open" {
			t.Errorf("unexpected request %s, body %v (%v)", r.Method, body, err)
		}
		var n int
		fmt.Sscanf(r.URL.Path, "/repos/o/r/code-scanning/alerts/%d", &n)
		reopened = append(reopened, n)
	}))
	defer srv.Close()

	// The baseline no longer holds CVE-1; it still holds CVE-9.
	rep := report("trivy", result("trivy", "CVE-1/redis", "usr/bin/x", 1, false), result("trivy", "CVE-9/redis", "usr/bin/y", 1, false))
	rep.Runs[0].AutomationDetails = &sarif.AutomationDetails{ID: sarif.ImageCategory("redis:8.10.1")}
	base := baseline.FromReport(report("trivy", result("trivy", "CVE-9/redis", "usr/bin/y", 1, false)))

	c := Client{BaseURL: srv.URL, Owner: "o", Repo: "r", Token: "t", HTTPClient: srv.Client()}
	n, err := c.Reopen(context.Background(), rep, base)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if n != 1 || len(reopened) != 1 || reopened[0] != 1 {
		t.Errorf("reopened %d alerts %v, want [1]", n, reopened)
	}
}

func TestListOpenAlertsFollowsPagination(t *testing.T) {
	page := 0
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/repos/o/r/code-scanning/alerts", func(w http.ResponseWriter, r *http.Request) {
		page++
		if page == 1 {
			w.Header().Set("Link", fmt.Sprintf(`<%s/repos/o/r/code-scanning/alerts?state=open&per_page=100&page=2>; rel="next"`, srv.URL))
			fmt.Fprint(w, `[{"number": 1, "rule": {"id": "r1"}, "tool": {"name": "t"}, "most_recent_instance": {"location": {"path": "a", "start_line": 1}}}]`)
			return
		}
		fmt.Fprint(w, `[{"number": 2, "rule": {"id": "r1"}, "tool": {"name": "t"}, "most_recent_instance": {"location": {"path": "b", "start_line": 1}}}]`)
	})
	c := Client{BaseURL: srv.URL, Owner: "o", Repo: "r", Token: "x", HTTPClient: srv.Client()}
	alerts, err := c.listAlerts(context.Background(), "open")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(alerts) != 2 {
		t.Fatalf("got %d alerts, want 2 (pagination not followed)", len(alerts))
	}
}

func TestFromEnv(t *testing.T) {
	t.Setenv("GITHUB_REPOSITORY", "")
	t.Setenv("GH_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "")
	if _, ok := FromEnv(); ok {
		t.Error("should be inactive with no repository/token")
	}

	t.Setenv("GITHUB_REPOSITORY", "catenahq/website")
	if _, ok := FromEnv(); ok {
		t.Error("should be inactive with no token")
	}

	t.Setenv("GH_TOKEN", "tok")
	c, ok := FromEnv()
	if !ok {
		t.Fatal("should be active")
	}
	if c.Owner != "catenahq" || c.Repo != "website" || c.Token != "tok" {
		t.Errorf("unexpected client: %+v", c)
	}
}

func analysesServer(t *testing.T, listStatus int, deleted *[]int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/code-scanning/analyses"):
			if r.URL.Query().Get("tool_name") != "trivy-image" {
				t.Errorf("tool_name = %q, want trivy-image", r.URL.Query().Get("tool_name"))
			}
			if listStatus != http.StatusOK {
				w.WriteHeader(listStatus)
				return
			}
			fmt.Fprint(w, `[
				{"id": 1, "category": "images/redis/"},
				{"id": 2, "category": "images/gone/"},
				{"id": 3, "category": "images/gone/"},
				{"id": 4, "category": "images/postgres/"},
				{"id": 5, "category": ""}
			]`)
		case r.Method == http.MethodDelete:
			if r.URL.Query().Get("confirm_delete") != "true" {
				t.Errorf("delete without confirm_delete: %s", r.URL)
			}
			var n int
			fmt.Sscanf(r.URL.Path, "/repos/o/r/code-scanning/analyses/%d", &n)
			*deleted = append(*deleted, n)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
		}
	}))
}

func TestPruneDeletesStaleKeepsPinnedAndFailedScanCategories(t *testing.T) {
	var deleted []int
	srv := analysesServer(t, http.StatusOK, &deleted)
	defer srv.Close()
	c := Client{BaseURL: srv.URL, Owner: "o", Repo: "r", Token: "secret", HTTPClient: srv.Client()}

	// postgres is pinned but its scan failed this run: still pinned, kept.
	removed, err := c.PruneImageCategories(context.Background(), map[string]bool{
		sarif.ImageCategory("redis:8"): true, sarif.ImageCategory("postgres:18"): true})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(removed) != "[images/gone/]" {
		t.Errorf("removed = %v, want [images/gone/]", removed)
	}
	if fmt.Sprint(deleted) != "[2 3]" {
		t.Errorf("deleted analyses = %v, want [2 3]", deleted)
	}
}

func TestPruneReportsAListingErrorAndDeletesNothing(t *testing.T) {
	var deleted []int
	srv := analysesServer(t, http.StatusForbidden, &deleted)
	defer srv.Close()
	c := Client{BaseURL: srv.URL, Owner: "o", Repo: "r", Token: "secret", HTTPClient: srv.Client()}

	removed, err := c.PruneImageCategories(context.Background(), map[string]bool{})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want the 403", err)
	}
	if len(removed) != 0 || len(deleted) != 0 {
		t.Errorf("removed %v, deleted %v after a failed listing", removed, deleted)
	}
}
