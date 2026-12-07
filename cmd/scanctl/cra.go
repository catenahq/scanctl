package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/catenahq/scanctl/internal/cache"
	"github.com/catenahq/scanctl/internal/cra"
	"github.com/catenahq/scanctl/internal/exploited"
	"github.com/catenahq/scanctl/internal/runner"
)

// craBin returns a pinned matcher binary; craFeeds reads the exploited-vulnerability lists and EPSS scores from their
// sources. Tests replace both.
var (
	craBin   = runner.ReleaseBin
	craFeeds = func() *exploited.Client { return exploited.NewClient(exploited.KEVURL, exploited.EUVDBase) }
)

// craCmd runs scanctl cra: the Markdown report on stdout, then the JSON report, the SARIF and the SBOM in the files
// their flags name. It exits 0 once the report is written, and 2 on a usage error, an input it cannot read, a scan in
// which no matcher ran, or a file it cannot write. With -fail-on-exploited it exits 1 when a finding is exploited,
// and 2 when none is but the KEV or EUVD list could not be read.
func craCmd(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("cra", flag.ContinueOnError)
	fs.Usage = func() {}
	offline := fs.Bool("offline", false, "")
	domain := fs.String("domain", "", "")
	lang := fs.String("lang", "en", "")
	jsonOut := fs.String("json", "", "")
	sarifOut := fs.String("sarif", "", "")
	sbomOut := fs.String("sbom", "", "")
	failOnExploited := fs.Bool("fail-on-exploited", false, "")
	lockPath := fs.String("lock", "", "")
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, "cra: see scanctl help")
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "cra: give one directory, SBOM file or image reference")
		return 2
	}
	if *lang != "en" && *lang != "fr" {
		fmt.Fprintf(os.Stderr, "cra: invalid -lang %q (want en or fr)\n", *lang)
		return 2
	}
	lock, err := loadLock(*lockPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lock:", err)
		return 2
	}

	r, err := cra.Scan(context.Background(), cra.Options{
		Input:     fs.Arg(0),
		Offline:   *offline,
		Domain:    *domain,
		Lang:      *lang,
		SBOMOut:   *sbomOut,
		CacheRoot: cache.Root(),
		Now:       time.Now(),
		Bin:       func(ctx context.Context, tool string) (string, error) { return craBin(ctx, lock, tool, *offline) },
		SBOM: func(ctx context.Context, source, out string) error {
			return runner.GenerateSBOM(ctx, source, lock, out, *offline)
		},
		Feeds:     craFeeds(),
		HTTP:      &http.Client{},
		UserAgent: "scanctl/" + version,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "cra:", err)
		return 2
	}
	cra.ScanMarkdown(stdout, r, *lang)
	code := 0
	for _, out := range []struct {
		path string
		v    any
	}{{*jsonOut, r}, {*sarifOut, cra.SARIF(r, *lang, cra.ArtifactURI(fs.Arg(0), *sbomOut))}} {
		if out.path == "" {
			continue
		}
		if err := writeJSON(out.path, out.v); err != nil {
			fmt.Fprintln(os.Stderr, "cra:", err)
			code = 2
		}
	}
	switch {
	case code != 0:
	case *failOnExploited && r.ExploitedCount > 0:
		code = 1
	case *failOnExploited && !(r.KEVKnown && r.EUVDKnown):
		fmt.Fprintln(os.Stderr, "cra: the exploited check could not complete: the KEV or EUVD list could not be read")
		code = 2
	}
	return code
}

// writeJSON writes v to path as indented JSON.
func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	// #nosec G306 -- the report is non-sensitive output; 0644 is intentional
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
