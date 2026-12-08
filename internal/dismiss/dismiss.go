// Package dismiss closes GitHub code-scanning alerts for the findings the
// committed scanctl baseline accepted. GitHub's SARIF ingestion honors
// in-source suppressions (e.g. a semgrep nosemgrep comment) and shows them
// dismissed on upload, but does NOT act on externally-asserted suppressions --
// confirmed empirically: a finding present in a committed .scanctl/baseline.sarif
// gets marked suppressed in the uploaded report (internal/baseline), yet stays
// open on the Security tab. Package dismiss closes that gap directly through
// the code-scanning alerts REST API instead of relying on the SARIF upload to
// do it.
package dismiss

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/catenahq/scanctl/internal/baseline"
	"github.com/catenahq/scanctl/internal/sarif"
)

// Client dismisses code-scanning alerts on one repo.
type Client struct {
	BaseURL     string // default https://api.github.com; overridable for tests
	Owner, Repo string
	Token       string
	HTTPClient  *http.Client
}

// FromEnv builds a client from the GitHub Actions environment: GITHUB_REPOSITORY
// for owner/repo, GH_TOKEN (falling back to GITHUB_TOKEN) for auth. ok is false
// (no error) when either is missing, so a caller running outside Actions -- or
// against a fork/PR context this feature deliberately excludes -- skips
// silently.
func FromEnv() (Client, bool) {
	owner, repo, ok := strings.Cut(os.Getenv("GITHUB_REPOSITORY"), "/")
	if !ok {
		return Client{}, false
	}
	token := os.Getenv("GH_TOKEN")
	if token == "" {
		token = os.Getenv("GITHUB_TOKEN")
	}
	if token == "" {
		return Client{}, false
	}
	return Client{
		BaseURL:    "https://api.github.com",
		Owner:      owner,
		Repo:       repo,
		Token:      token,
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	}, true
}

type alert struct {
	Number           int    `json:"number"`
	DismissedComment string `json:"dismissed_comment"`
	Rule             struct {
		ID string `json:"id"`
	} `json:"rule"`
	Tool struct {
		Name string `json:"name"`
	} `json:"tool"`
	MostRecentInstance struct {
		Location struct {
			Path      string `json:"path"`
			StartLine int    `json:"start_line"`
		} `json:"location"`
	} `json:"most_recent_instance"`
}

// Dismiss closes every open alert matching a result in rep the baseline
// accepted. Matching is coarser than sarif.Fingerprint (tool+rule+file+line,
// no message text): that's the only identity the alerts API exposes for a
// third-party result, and it only LOCATES the live alert -- baseline.Apply
// already decided suppression on the finer-grained fingerprint. Returns the
// count dismissed.
func (c Client) Dismiss(ctx context.Context, rep *sarif.Report) (int, error) {
	wanted := map[string]bool{}
	for _, run := range rep.Runs {
		tool := run.UploadTool()
		for _, r := range run.Results {
			if !acceptedInBaseline(r) || len(r.Locations) == 0 {
				continue
			}
			pl := r.Locations[0].PhysicalLocation
			line := 0
			if pl.Region != nil {
				line = pl.Region.StartLine
			}
			wanted[matchKey(tool, r.RuleID, pl.ArtifactLocation.URI, line)] = true
		}
	}
	if len(wanted) == 0 {
		return 0, nil
	}

	alerts, err := c.listAlerts(ctx, "open")
	if err != nil {
		return 0, fmt.Errorf("dismiss: list alerts: %w", err)
	}

	n := 0
	for _, a := range alerts {
		k := matchKey(a.Tool.Name, a.Rule.ID, a.MostRecentInstance.Location.Path, a.MostRecentInstance.Location.StartLine)
		if !wanted[k] {
			continue
		}
		if err := c.setAlert(ctx, a.Number, dismissBody); err != nil {
			return n, fmt.Errorf("dismiss: alert #%d: %w", a.Number, err)
		}
		n++
	}
	return n, nil
}

// Reopen reopens every alert this tool dismissed whose finding rep holds and
// base, the committed baseline, no longer accepts: the alert must show what
// the finding is now. An alert someone else dismissed is left alone, as is
// one that also locates a finding the baseline still accepts. Returns the
// count reopened.
func (c Client) Reopen(ctx context.Context, rep *sarif.Report, base baseline.Set) (int, error) {
	left := make(baseline.Set, len(base))
	for k, v := range base {
		left[k] = v
	}
	accepted := map[string]bool{}
	unaccepted := map[string]bool{}
	for _, run := range rep.Runs {
		tool := run.UploadTool()
		for _, r := range run.Results {
			if len(r.Locations) == 0 {
				continue
			}
			pl := r.Locations[0].PhysicalLocation
			line := 0
			if pl.Region != nil {
				line = pl.Region.StartLine
			}
			k := matchKey(tool, r.RuleID, pl.ArtifactLocation.URI, line)
			if fp := sarif.Fingerprint(run.Tool.Driver.Name, r); left[fp] > 0 || acceptedInBaseline(r) {
				left[fp]--
				accepted[k] = true
			} else {
				unaccepted[k] = true
			}
		}
	}
	wanted := map[string]bool{}
	for k := range unaccepted {
		if !accepted[k] {
			wanted[k] = true
		}
	}
	if len(wanted) == 0 {
		return 0, nil
	}

	alerts, err := c.listAlerts(ctx, "dismissed")
	if err != nil {
		return 0, fmt.Errorf("reopen: list alerts: %w", err)
	}

	n := 0
	for _, a := range alerts {
		k := matchKey(a.Tool.Name, a.Rule.ID, a.MostRecentInstance.Location.Path, a.MostRecentInstance.Location.StartLine)
		if !wanted[k] || a.DismissedComment != dismissComment {
			continue
		}
		if err := c.setAlert(ctx, a.Number, map[string]any{"state": "open"}); err != nil {
			return n, fmt.Errorf("reopen: alert #%d: %w", a.Number, err)
		}
		n++
	}
	return n, nil
}

// acceptedInBaseline reports whether the committed baseline suppressed r. A
// finding suppressed only because the commit before the change already had it
// is still open: closing its alert would record a decision nobody made.
func acceptedInBaseline(r sarif.Result) bool {
	for _, s := range r.Suppressions {
		if s.Kind == "external" && s.Justification == sarif.AcceptedInBaseline {
			return true
		}
	}
	return false
}

// matchKey lowercases the tool: the alerts API names it "Trivy" where the
// uploaded SARIF says "trivy".
func matchKey(tool, ruleID, path string, line int) string {
	return fmt.Sprintf("%s\x00%s\x00%s\x00%d", strings.ToLower(tool), ruleID, path, line)
}

func (c Client) listAlerts(ctx context.Context, state string) ([]alert, error) {
	return listPages[alert](ctx, c, fmt.Sprintf("%s/repos/%s/%s/code-scanning/alerts?state=%s&per_page=100", c.BaseURL, c.Owner, c.Repo, state))
}

// listPages reads every page of the JSON array at url. Any failure is an
// error, never a shorter list: a caller must not read it as "none".
func listPages[T any](ctx context.Context, c Client, url string) ([]T, error) {
	var all []T
	for url != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		c.authorize(req)
		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			resp.Body.Close()
			return nil, fmt.Errorf("status %d: %s", resp.StatusCode, snippet)
		}
		var page []T
		err = json.NewDecoder(resp.Body).Decode(&page)
		next := nextLink(resp.Header.Get("Link"))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		url = next
	}
	return all, nil
}

// nextLink extracts the "next" URL from a GitHub-style RFC 5988 Link header
// (pagination); "" when there is no next page.
func nextLink(h string) string {
	for _, part := range strings.Split(h, ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		if len(fields) < 2 {
			continue
		}
		for _, rel := range fields[1:] {
			if strings.TrimSpace(rel) == `rel="next"` {
				return strings.Trim(strings.TrimSpace(fields[0]), "<>")
			}
		}
	}
	return ""
}

const dismissComment = "matches committed scanctl baseline (.scanctl/baseline.sarif)"

var dismissBody = map[string]any{
	"state":             "dismissed",
	"dismissed_reason":  "won't fix",
	"dismissed_comment": dismissComment,
}

func (c Client) setAlert(ctx context.Context, number int, fields map[string]any) error {
	body, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/repos/%s/%s/code-scanning/alerts/%d", c.BaseURL, c.Owner, c.Repo, number)
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.authorize(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("status %d: %s", resp.StatusCode, snippet)
	}
	return nil
}

type analysis struct {
	ID       int    `json:"id"`
	Category string `json:"category"`
}

// PruneImageCategories deletes the code-scanning analyses of every trivy-image
// category that names no pinned image, so the alerts and the configuration of
// an image that stopped being pinned go. pinned holds the category of every
// current pin (sarif.ImageCategory); one of them is never touched, whether or
// not its scan ran. A category outside the image prefix is left alone. A
// failed listing is an error and deletes nothing. Returns the sorted
// categories removed; on a failed delete, the ones removed before it.
func (c Client) PruneImageCategories(ctx context.Context, pinned map[string]bool) ([]string, error) {
	list, err := listPages[analysis](ctx, c, fmt.Sprintf("%s/repos/%s/%s/code-scanning/analyses?tool_name=%s&per_page=100",
		c.BaseURL, c.Owner, c.Repo, sarif.ImageTool))
	if err != nil {
		return nil, fmt.Errorf("prune: list analyses: %w", err)
	}
	stale := map[string][]int{}
	for _, a := range list {
		if sarif.IsImageCategory(a.Category) && !pinned[a.Category] {
			stale[a.Category] = append(stale[a.Category], a.ID)
		}
	}
	cats := make([]string, 0, len(stale))
	for cat := range stale {
		cats = append(cats, cat)
	}
	sort.Strings(cats)
	var removed []string
	for _, cat := range cats {
		for _, id := range stale[cat] {
			if err := c.deleteAnalysis(ctx, id); err != nil {
				return removed, fmt.Errorf("prune: category %s: analysis %d: %w", cat, id, err)
			}
		}
		removed = append(removed, cat)
	}
	return removed, nil
}

func (c Client) deleteAnalysis(ctx context.Context, id int) error {
	url := fmt.Sprintf("%s/repos/%s/%s/code-scanning/analyses/%d?confirm_delete=true", c.BaseURL, c.Owner, c.Repo, id)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
	if err != nil {
		return err
	}
	c.authorize(req)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("status %d: %s", resp.StatusCode, snippet)
	}
	return nil
}

func (c Client) authorize(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
}
