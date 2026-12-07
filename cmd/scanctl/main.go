// Command scanctl runs a config-driven bundle of FOSS security scanners over a
// repo, merges their SARIF, prints a summary, and gates the build. v1 is
// serverless: one binary, no dashboard. tools.lock is embedded so the pinned
// scanner versions travel with the binary.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/catenahq/scanctl"
	"github.com/catenahq/scanctl/internal/baseline"
	"github.com/catenahq/scanctl/internal/config"
	"github.com/catenahq/scanctl/internal/dismiss"
	"github.com/catenahq/scanctl/internal/gate"
	"github.com/catenahq/scanctl/internal/report"
	"github.com/catenahq/scanctl/internal/runner"
	"github.com/catenahq/scanctl/internal/sarif"
	"github.com/catenahq/scanctl/internal/upload"
)

// multiFlag collects a repeatable string flag, e.g. -import a.sarif -import b.sarif.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// version is set via -ldflags at release; "dev" for local builds.
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "run":
		os.Exit(runCmd(os.Args[2:]))
	case "accept":
		os.Exit(acceptCmd(os.Args[2:]))
	case "refresh-digests":
		os.Exit(refreshDigestsCmd(os.Args[2:]))
	case "cra":
		os.Exit(craCmd(os.Args[2:], os.Stdout))
	case "version", "-v", "--version":
		fmt.Println("scanctl", version)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `scanctl - bundled FOSS security scanners

usage:
  scanctl run [flags] [path]   detect, scan, merge SARIF, gate (path default ".")
  scanctl accept -until date [flags] sarif
                               accept the gating third-party image findings of a
                               run's SARIF in the committed baseline until date
  scanctl refresh-digests [-lock path]
                               write into tools.lock (default "tools.lock") the
                               sha256 of each release file of its pinned versions
  scanctl cra [flags] <dir|sbom|image>
                               match the known and exploited vulnerabilities of
                               a directory, SBOM file or image reference, and
                               print a CRA report in Markdown
  scanctl version

accept flags:
  -until string    last day the findings are accepted, YYYY-MM-DD, after today
  -config string   path to scanctl.yml (default "scanctl.yml"; missing = defaults)
  -baseline string baseline SARIF to write (default ".scanctl/baseline.sarif")

run flags:
  -config string   path to scanctl.yml (default "scanctl.yml"; missing = defaults)
  -lock string     path to tools.lock (default: embedded copy)
  -profile string  override the config profile ("sellable" or "full")
  -out string      merged SARIF output path (default "scanctl.sarif")
  -upload-dir string
                   write the code-scanning upload set to this directory: the
                   same runs, split into SARIF files of at most 20 runs each
                   (code scanning's per-file cap), the shape a
                   github/codeql-action/upload-sarif call takes as a directory
  -summary string  markdown summary output path (default: stdout only)
  -sbom string     write a CycloneDX SBOM to this path (syft)
  -baseline string optional SARIF of accepted findings; they are suppressed on
                   every run, an entry may expire (acceptedUntil), and an entry
                   the scan no longer produces fails it (missing file = no-op)
  -dismiss-baseline
                   also close the matching GitHub code-scanning alert for every
                   finding the -baseline accepted (GitHub does not act on SARIF
                   "external" suppressions itself). Requires GITHUB_REPOSITORY +
                   GH_TOKEN/GITHUB_TOKEN (set by Actions); a no-op elsewhere.
                   Ignored unless -baseline is also set.
  -prune-image-categories
                   delete the code-scanning analyses of a trivy-image category
                   that no current images: or image_pins: entry names, so the
                   alerts of an image that stopped being pinned go. Names the
                   categories removed. Requires GITHUB_REPOSITORY +
                   GH_TOKEN/GITHUB_TOKEN with security-events: write; skipped
                   with a warning on a pull request or without them.
  -baseline-ref string
                   git ref (e.g. origin/main); the images pinned at the
                   merge-base of HEAD and it are scanned too, and only the
                   image CVEs the change introduces gate. Findings in the
                   repo's own tree gate either way. Empty inside GitHub
                   Actions: read from the event (pull request: its target
                   branch; push: the commit before it). With no ref, an image
                   vulnerability with a fix gates like a finding in the tree
  -own-image string
                   an image this repo builds (e.g. the tag the workflow's
                   docker build produced); scanned like images, but its
                   CVEs gate on every run, like the tree's; repeatable
  -import string   fold an external SARIF file (e.g. CodeQL) into the merge;
                   repeatable
  -no-gate         scan and report but always exit 0

cra flags:
  -offline         read only the cache: no scanner, scanner database, feed or
                   security.txt is fetched; an image is read only from disk
                   (docker save -o image.tar <ref>, podman save, or an OCI
                   layout folder), and an image reference is exit 2
  -domain string   also read https://<domain>/.well-known/security.txt
  -lang string     language of the report, "en" or "fr" (default "en")
  -json string     write the report as JSON to this path
  -sarif string    write the report as SARIF to this path
  -sbom string     write the SBOM the scan used to this path
  -fail-on-exploited
                   exit 1 when a finding is listed as actively exploited;
                   when none is and the KEV or EUVD list could not be read,
                   exit 2: the check could not complete
  -lock string     path to tools.lock (default: embedded copy)

upload (optional, via scanctl.yml + env): findings -> DefectDojo
(DEFECTDOJO_TOKEN), SBOM -> Dependency-Track (DEPENDENCYTRACK_APIKEY).
`)
}

func runCmd(args []string) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", "scanctl.yml", "")
	lockPath := fs.String("lock", "", "")
	profile := fs.String("profile", "", "")
	outPath := fs.String("out", "scanctl.sarif", "")
	uploadDir := fs.String("upload-dir", "", "")
	summaryPath := fs.String("summary", "", "")
	sbomOut := fs.String("sbom", "", "")
	noGate := fs.Bool("no-gate", false, "")
	baselinePath := fs.String("baseline", "", "")
	dismissBaseline := fs.Bool("dismiss-baseline", false, "")
	pruneImages := fs.Bool("prune-image-categories", false, "")
	baselineRef := fs.String("baseline-ref", "", "")
	var imports, ownImages multiFlag
	fs.Var(&imports, "import", "")
	fs.Var(&ownImages, "own-image", "")
	_ = fs.Parse(args)

	root := "."
	if fs.NArg() > 0 {
		root = fs.Arg(0)
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		return 2
	}
	if *profile != "" {
		if *profile != config.ProfileSellable && *profile != config.ProfileFull {
			fmt.Fprintf(os.Stderr, "config: invalid -profile %q (want %q or %q)\n", *profile, config.ProfileSellable, config.ProfileFull)
			return 2
		}
		cfg.Profile = *profile
	}
	cfg.OwnImages = ownImages

	lock, err := loadLock(*lockPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lock:", err)
		return 2
	}

	// Resolved BEFORE the scan below, not just before the baseline: knowing
	// what the change touches is what lets the image pins be narrowed to it,
	// and both sides of the diff have to be narrowed the same way or the
	// baseline stops lining up with the report it is suppressing against.
	allPins := cfg
	baseRef := resolveBaseRef(context.Background(), root, *baselineRef)
	baseSha := ""
	pinsScoped := false
	if baseRef != "" {
		fmt.Printf("baseline-ref: comparing with %s\n", baseRef)
		sha, err := mergeBase(context.Background(), root, baseRef)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning: baseline-ref:", err)
		} else {
			baseSha = sha
			if len(cfg.ImagePins) > 0 {
				cfg = scopeImagePins(context.Background(), cfg, root, root, sha, false)
				pinsScoped = true
				fmt.Printf("image_pins: %d pin file(s) changed since %.12s; "+
					"the rest resolve identically on both sides and are not rescanned\n",
					len(cfg.ImagePins), sha)
			}
		}
	}

	out, err := runner.Run(context.Background(), root, cfg, lock)
	if err != nil {
		fmt.Fprintln(os.Stderr, "run:", err)
		return 2
	}

	for _, w := range out.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	printTimings("", out.Timings)

	if *pruneImages {
		pruneImageCategories(context.Background(), allPins, root)
	}

	// Fold in externally-produced SARIF (e.g. a CodeQL job's output) before
	// the report, gate, and uploads so everything sees one merged view.
	for _, p := range imports {
		ext, err := sarif.Load(p)
		if err != nil {
			fmt.Fprintln(os.Stderr, "import:", err)
			return 2
		}
		out.Report.Merge(ext)
		fmt.Printf("imported %d finding(s) from %s\n", ext.ResultCount(), p)
	}

	// Image CVEs are upstream's to fix: against a base, only the ones a change
	// INTRODUCES gate. With a base, the images it pinned are scanned and their findings
	// suppressed; a failed base scan degrades to the full gate (stricter,
	// never looser) with a warning. With no change to grade, nothing was
	// introduced: every image finding with a fixed version gates, which is how a
	// scheduled run catches a CVE in an image nobody touched, and one with no
	// fixed version is reported.
	if baseSha != "" {
		set, err := baselineRefSet(context.Background(), root, baseSha, *cfgPath, *profile, cfg, lock)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning: baseline-ref:", err)
		} else if n := baseline.ApplyRoot(out.Report, set, absPath(root)); n > 0 {
			fmt.Printf("baseline-ref: suppressed %d image finding(s) already present at %.12s\n", n, baseSha)
		}
	} else if baseRef == "" {
		if n := reportUnfixedImageFindings(out.Report); n > 0 {
			fmt.Printf("no change to grade: %d image finding(s) with no fixed version reported, not gated; every other image finding gates\n", n)
		}
	}

	// Findings a committed baseline accepts (until an entry's date; a tree entry
	// with none accepts for good) are marked suppressed (kind: external) on every
	// run. An entry matching nothing in this scan
	// fails the run: it would accept the finding again if it came back. An
	// expired entry accepts nothing, so its finding gates; an image entry is
	// judged stale only by a run that scanned every image.
	var stale, expired []baseline.Entry
	if *baselinePath != "" {
		baseRep, err := baseline.LoadReport(*baselinePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "baseline:", err)
			return 2
		}
		if baseRep != nil {
			live, exp := baseline.Split(baseRep, time.Now())
			expired = exp
			if n := baseline.Apply(out.Report, baseline.FromReport(live)); n > 0 {
				fmt.Printf("baseline: suppressed %d known finding(s) from %s\n", n, *baselinePath)
			}
			imagesWhole := !pinsScoped && !out.ImagesIncomplete()
			stale = baseline.Stale(baseRep, out.Report, imagesWhole)
		}

		// The SARIF suppression above never closes the GitHub alert itself
		// (GitHub does not act on third-party "external" suppressions) --
		// close it directly through the API instead. Skipped on a
		// pull_request event: a feature-branch run is not the source of
		// truth for what the org has accepted, so it must never dismiss a
		// repo-wide alert.
		if *dismissBaseline && os.Getenv("GITHUB_EVENT_NAME") != "pull_request" {
			if gh, ok := dismiss.FromEnv(); ok {
				n, err := gh.Dismiss(context.Background(), out.Report)
				if err != nil {
					fmt.Fprintln(os.Stderr, "warning: dismiss-baseline:", err)
				} else if n > 0 {
					fmt.Printf("dismiss-baseline: closed %d matching GitHub alert(s)\n", n)
				}
				if n, err := gh.Reopen(context.Background(), out.Report, expired); err != nil {
					fmt.Fprintln(os.Stderr, "warning: dismiss-baseline:", err)
				} else if n > 0 {
					fmt.Printf("dismiss-baseline: reopened %d GitHub alert(s) whose acceptance expired\n", n)
				}
			}
		}
	}

	// A run that scanned only the pins its change touched writes runs for those
	// images alone; a scan that completed only part of its category marks that
	// category incomplete. Either way no run is written for a category the run
	// did not scan, so the upload leaves those alerts as they were and the scans
	// that did run update theirs.
	written := map[sarif.Category]bool{}
	for _, run := range out.Report.Runs {
		written[run.Category()] = true
	}
	for c := range out.Incomplete {
		if written[c] {
			fmt.Printf("sarif: the %s run in category %q is left out; its code-scanning alerts stay as they were\n", c.Tool, c.ID)
		}
	}
	if err := report.WriteSARIF(out.Report, *outPath, out.Incomplete); err != nil {
		fmt.Fprintln(os.Stderr, "write sarif:", err)
		return 2
	}
	if *uploadDir != "" {
		n, err := report.WriteUploadSet(out.Report, *uploadDir, out.Incomplete)
		if err != nil {
			fmt.Fprintln(os.Stderr, "write upload sarif:", err)
			return 2
		}
		fmt.Printf("sarif: %d upload file(s) of at most %d runs in %s\n", n, report.MaxRunsPerFile, *uploadDir)
	}

	ctx := context.Background()
	uploadResults(ctx, cfg, *outPath)
	sbomStep(ctx, cfg, lock, root, *sbomOut)

	summary := report.Summary(out.Report, cfg) + staleSection(*baselinePath, stale) + expiredSection(*baselinePath, expired) + failedSection(out.Failed)
	fmt.Print(summary)
	fmt.Printf("\nran: %v\n", out.Ran)
	if *summaryPath != "" {
		// #nosec G306 -- the summary is non-sensitive report output; 0644 is intentional
		if err := os.WriteFile(*summaryPath, []byte(summary), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write summary:", err)
		}
	}

	verdict := gate.Evaluate(out.Report, cfg)
	fmt.Printf("gate: %d gating finding(s) of %d total (floor=%s); %d blocking scan(s) did not run\n",
		verdict.Gating, verdict.Total, cfg.Gate.Floor, len(out.Failed))

	if *noGate {
		return 0
	}
	if verdict.Failed() || len(stale) > 0 || len(out.Failed) > 0 {
		return 1
	}
	return 0
}

// pruneImageCategories deletes the code-scanning analyses of every image
// category no current pin names. cfg is the whole config, not the one narrowed
// to what a change touched: a pin left out of a narrowed run is still pinned.
// A pull request run is not the source of truth for what the org accepted, and
// a pin that does not resolve or an API failure leaves the pinned set unknown,
// so each skips with a warning and deletes nothing.
func pruneImageCategories(ctx context.Context, cfg config.Config, root string) {
	if os.Getenv("GITHUB_EVENT_NAME") == "pull_request" {
		fmt.Fprintln(os.Stderr, "warning: prune-image-categories: skipped on a pull request")
		return
	}
	gh, ok := dismiss.FromEnv()
	if !ok {
		fmt.Fprintln(os.Stderr, "warning: prune-image-categories: skipped, GITHUB_REPOSITORY and GH_TOKEN/GITHUB_TOKEN are not both set")
		return
	}
	refs := append([]string{}, cfg.Images...)
	for _, pin := range cfg.ImagePins {
		found, err := runner.ResolveImagePin(pin, root)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning: prune-image-categories: skipped:", err)
			return
		}
		refs = append(refs, found...)
	}
	pinned := map[string]bool{}
	for _, ref := range refs {
		pinned[sarif.ImageCategory(ref)] = true
	}
	removed, err := gh.PruneImageCategories(ctx, pinned)
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning: prune-image-categories:", err)
	}
	if len(removed) > 0 {
		fmt.Printf("prune-image-categories: removed %d category(ies): %s\n", len(removed), strings.Join(removed, ", "))
	} else if err == nil {
		fmt.Println("prune-image-categories: removed 0 categories")
	}
}

// printTimings writes one "timing: <step> <seconds>s" line per step on stderr,
// each step name starting with prefix.
func printTimings(prefix string, timings []runner.Timing) {
	for _, t := range timings {
		fmt.Fprintf(os.Stderr, "timing: %s%s %.1fs\n", prefix, t.Step, t.Duration.Seconds())
	}
}

// failedSection lists the blocking scans that produced no report; "" when
// every one ran.
func failedSection(failed map[string]string) string {
	if len(failed) == 0 {
		return ""
	}
	keys := make([]string, 0, len(failed))
	for k := range failed {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "\n### Scanners that did not run (%d)\n\n", len(failed))
	b.WriteString("Their findings would gate, and nothing looked for them, so the run fails. The warnings above say why.\n\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "- %s: %s\n", k, failed[k])
	}
	return b.String()
}

// staleSection lists the committed baseline entries that match nothing in this
// scan; "" when there are none.
func staleSection(path string, stale []baseline.Entry) string {
	if len(stale) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n### Stale baseline entries (%d)\n\n", len(stale))
	fmt.Fprintf(&b, "%s accepts findings this scan does not produce. Remove them.\n\n", path)
	for _, e := range stale {
		where := ""
		if len(e.Result.Locations) > 0 {
			where = " (" + e.Result.Locations[0].PhysicalLocation.ArtifactLocation.URI + ")"
		}
		fmt.Fprintf(&b, "- [%s] %s%s\n", e.Tool, e.Result.RuleID, where)
	}
	return b.String()
}

// expiredSection lists the committed baseline entries that accept nothing
// because their date has passed or an image entry has none; "" when there are
// none.
func expiredSection(path string, expired []baseline.Entry) string {
	if len(expired) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n### Expired baseline entries (%d)\n\n", len(expired))
	fmt.Fprintf(&b, "%s holds entries that accept nothing now. Their findings gate. Renew or remove them.\n\n", path)
	for _, e := range expired {
		until, ok := e.Result.Properties[baseline.AcceptedUntil].(string)
		if !ok {
			until = "no date"
		}
		fmt.Fprintf(&b, "- [%s] %s (%s)\n", e.Tool, e.Result.RuleID, until)
	}
	return b.String()
}

// uploadResults pushes the merged SARIF to DefectDojo when configured. A
// missing/unconfigured target is silently skipped; an upload failure is a
// warning, never fatal -- the scan + gate already happened.
func uploadResults(ctx context.Context, cfg config.Config, sarifPath string) {
	dd := cfg.Upload.DefectDojo
	if client, ok := upload.DefectDojoFromEnv(dd.URL, dd.ProductName, dd.EngagementName); ok {
		if err := client.ImportSARIF(ctx, sarifPath); err != nil {
			fmt.Fprintln(os.Stderr, "warning: defectdojo upload:", err)
		} else {
			fmt.Println("uploaded findings to DefectDojo")
		}
	} else if dd.URL != "" {
		fmt.Fprintln(os.Stderr, "warning: DefectDojo URL set but DEFECTDOJO_TOKEN missing -- skipping upload")
	}
}

// sbomStep generates a CycloneDX SBOM and uploads it to Dependency-Track when
// configured. It runs if --sbom is set OR a DT target is configured. As with
// findings upload, failures are warnings -- never fatal.
func sbomStep(ctx context.Context, cfg config.Config, lock runner.Lock, root, sbomOut string) {
	dt := cfg.Upload.DependencyTrack
	client, dtActive := upload.DependencyTrackFromEnv(dt.URL, dt.ProjectName, dt.ProjectVersion)
	if sbomOut == "" && !dtActive {
		if dt.URL != "" {
			fmt.Fprintln(os.Stderr, "warning: Dependency-Track URL set but DEPENDENCYTRACK_APIKEY missing -- skipping SBOM upload")
		}
		return
	}

	path := sbomOut
	if path == "" {
		path = "scanctl.sbom.cdx.json"
		defer os.Remove(path)
	}
	start := time.Now()
	err := runner.GenerateSBOM(ctx, root, lock, path, false)
	printTimings("", []runner.Timing{{Step: "sbom", Duration: time.Since(start)}})
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning: sbom:", err)
		return
	}
	if sbomOut != "" {
		fmt.Println("wrote SBOM to", sbomOut)
	}
	if dtActive {
		if err := client.UploadBOM(ctx, path); err != nil {
			fmt.Fprintln(os.Stderr, "warning: dependency-track upload:", err)
		} else {
			fmt.Println("uploaded SBOM to Dependency-Track")
		}
	}
}

func refreshDigestsCmd(args []string) int {
	fs := flag.NewFlagSet("refresh-digests", flag.ExitOnError)
	path := fs.String("lock", "tools.lock", "")
	_ = fs.Parse(args)
	if err := runner.RefreshDigests(context.Background(), *path, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "refresh-digests:", err)
		return 1
	}
	return 0
}

func loadLock(path string) (runner.Lock, error) {
	if path != "" {
		return runner.LoadLock(path)
	}
	return runner.ParseLock(scanctl.ToolsLock)
}
