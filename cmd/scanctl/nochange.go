package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/catenahq/scanctl/internal/config"
	"github.com/catenahq/scanctl/internal/gate"
	"github.com/catenahq/scanctl/internal/pinline"
	"github.com/catenahq/scanctl/internal/runner"
	"github.com/catenahq/scanctl/internal/sarif"
)

// pinRegistry and scanCandidates are what gradeNoChange reads the registry and
// scans the newer tags with; tests swap them for stubs.
var (
	pinRegistry    pinline.Registry = pinline.Remote{}
	scanCandidates                  = runner.ScanImages
)

// behind is a pin a newer tag of its line fixes.
type behind struct {
	pin, candidate string
	fixed          int
}

// noChange is what gradeNoChange decided: the pins behind a fixed tag, and how
// many third-party image findings it suppressed.
type noChange struct {
	behind   []behind
	reported int
}

// gradeNoChange grades the third-party image findings of a run that grades no
// change. Such a finding gates only when its pin is behind: a newer tag of the
// pin's line, at least pinline.Soak old, lacks at least one of the pin's
// gating findings and adds no finding at or above the floor. The fixed
// findings of a pin that is behind stay unsuppressed; every other third-party
// image finding is suppressed (kind: external, NoChangeToGrade) and stays in
// the report. Own-image and tree findings are never touched.
//
// The newer tags and their pins are scanned in one runner.ScanImages call
// whose report is read here and dropped: it never reaches the written SARIF,
// the upload set or the dismiss logic. A failed tag listing, age lookup or
// scan is recorded in failed under the pin's ref, which fails the run: an
// unknown is never read as "not behind".
func gradeNoChange(ctx context.Context, rep *sarif.Report, cfg config.Config, lock runner.Lock, failed map[string]string) noChange {
	floor := cfg.Gate.Floor.Rank()
	// gating holds each pin's gating finding keys.
	gating := map[string]map[string]bool{}
	for _, run := range rep.Runs {
		tool := run.Tool.Driver.Name
		rules := run.RulesByID()
		for _, r := range run.Results {
			ref, ok := r.Properties[sarif.ImageProperty].(string)
			if !ok {
				continue
			}
			k := imageKey(tool, r, ref)
			if r.Suppressed() || cfg.Tools[tool].Mode != config.ModeBlock || sarif.FixedVersion(tool, r) == "" ||
				gate.Severity(tool, rules, r).Rank() < floor {
				continue
			}
			if gating[ref] == nil {
				gating[ref] = map[string]bool{}
			}
			gating[ref][k] = true
		}
	}

	refs := make([]string, 0, len(gating))
	for ref := range gating {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	now := time.Now()
	candidate := map[string]string{}
	for _, ref := range refs {
		line, ok := pinline.Parse(ref)
		if !ok {
			continue
		}
		tags, err := pinRegistry.Tags(ctx, line.Repo)
		if err != nil {
			failed[ref] = "newer tag: " + err.Error()
			continue
		}
		tag, err := line.Newest(tags, func(tag string) (bool, error) {
			created, err := pinRegistry.Created(ctx, line.Repo+":"+tag)
			return pinline.Aged(created, now), err
		})
		if err != nil {
			failed[ref] = "newer tag: " + err.Error()
			continue
		}
		if tag != "" {
			candidate[ref] = line.Repo + ":" + tag
		}
	}

	fixed := map[string]map[string]bool{}
	var res noChange
	if len(candidate) > 0 {
		found, scanned := scanCandidateTags(ctx, cfg, lock, candidate, failed)
		for _, ref := range refs {
			cand, ok := candidate[ref]
			if !ok || !scanned[ref] {
				continue
			}
			// Against the pin scanned like its candidate: a finding the trivy
			// ignore file hides in the report is still the pin's.
			adds := false
			for k, sev := range found[cand] {
				if _, had := found[ref][k]; !had && sev.Rank() >= floor {
					adds = true
				}
			}
			gone := map[string]bool{}
			for k := range gating[ref] {
				if _, still := found[cand][k]; !still {
					gone[k] = true
				}
			}
			if len(gone) > 0 && !adds {
				fixed[ref] = gone
				res.behind = append(res.behind, behind{pin: ref, candidate: cand, fixed: len(gone)})
			}
		}
	}

	for ri := range rep.Runs {
		tool := rep.Runs[ri].Tool.Driver.Name
		for i := range rep.Runs[ri].Results {
			r := &rep.Runs[ri].Results[i]
			ref, ok := r.Properties[sarif.ImageProperty].(string)
			if !ok || r.Suppressed() || fixed[ref][imageKey(tool, *r, ref)] {
				continue
			}
			r.Suppressions = append(r.Suppressions, sarif.Suppression{Kind: "external", Justification: sarif.NoChangeToGrade})
			res.reported++
		}
	}
	return res
}

// scanCandidateTags scans every candidate tag and its pin in one image scan,
// with no image pins and no trivy ignore file, so both sides hold every finding
// they carry. It returns each image's finding keys with their severity, and the
// pins that scanned along with their candidate. A pin whose own or candidate
// scan did not complete is recorded in failed.
func scanCandidateTags(ctx context.Context, cfg config.Config, lock runner.Lock, candidate map[string]string, failed map[string]string) (map[string]map[string]config.Severity, map[string]bool) {
	scan := cfg
	scan.Images = nil
	scan.ImagePins = nil
	scan.OwnImages = nil
	images := map[string]bool{}
	for ref, cand := range candidate {
		images[ref] = true
		images[cand] = true
	}
	for image := range images {
		scan.Images = append(scan.Images, image)
	}
	sort.Strings(scan.Images)
	out, err := scanCandidates(ctx, ".", scan, lock)
	if err != nil {
		for ref, cand := range candidate {
			failed[ref] = "newer tag " + cand + ": " + err.Error()
		}
		return nil, nil
	}
	for _, w := range out.Warnings {
		fmt.Fprintln(os.Stderr, "warning: newer tag:", w)
	}
	printTimings("newer tag ", out.Timings)

	categories := map[string]bool{}
	found := map[string]map[string]config.Severity{}
	for _, run := range out.Report.Runs {
		tool := run.Tool.Driver.Name
		if run.AutomationDetails != nil {
			categories[run.AutomationDetails.ID] = true
		}
		rules := run.RulesByID()
		for _, r := range run.Results {
			image, ok := r.Properties[sarif.ImageProperty].(string)
			if !ok {
				continue
			}
			if found[image] == nil {
				found[image] = map[string]config.Severity{}
			}
			found[image][imageKey(tool, r, image)] = gate.Severity(tool, rules, r)
		}
	}
	notScanned := func(image string) string {
		switch {
		case out.Failed[image] != "":
			return out.Failed[image]
		case out.Failed["trivy-image"] != "":
			return out.Failed["trivy-image"]
		case out.Skipped["trivy-image"] != "":
			return out.Skipped["trivy-image"]
		case !categories[sarif.ImageCategory(image)]:
			return "the scan produced no report"
		}
		return ""
	}
	scanned := map[string]bool{}
	for ref, cand := range candidate {
		if why := notScanned(cand); why != "" {
			failed[ref] = "newer tag " + cand + ": " + why
		} else if why := notScanned(ref); why != "" {
			failed[ref] = "newer tag " + cand + ": the pin's scan without the ignore file: " + why
		} else {
			scanned[ref] = true
		}
	}
	return found, scanned
}

// imageKey identifies a third-party image finding across the tags of its
// repository: its fingerprint (sarif.Fingerprint, which names an image
// vulnerability by advisory, package and repository) once the image the
// scan appended to its rule id is taken off.
func imageKey(tool string, r sarif.Result, ref string) string {
	r.RuleID = strings.TrimSuffix(strings.TrimSuffix(r.RuleID, "/"+ref), "/"+sarif.ImageRepo(ref))
	return sarif.Fingerprint(tool, r)
}

// behindSection lists the pins behind a fixed tag and counts the third-party
// image findings reported without gating; "" when there is neither.
func behindSection(g noChange) string {
	if len(g.behind) == 0 && g.reported == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\n### Pins behind a fixed tag (%d)\n\n", len(g.behind))
	if len(g.behind) > 0 {
		fmt.Fprintf(&b, "A newer tag of each pin's line, at least %d days old, fixes these findings and adds none at or above the floor. They gate: move the pin.\n\n",
			int(pinline.Soak.Hours()/24))
		for _, p := range g.behind {
			fmt.Fprintf(&b, "- %s -> %s: %d finding(s) fixed\n", p.pin, p.candidate, p.fixed)
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "%d other third-party image finding(s) reported, not gated.\n", g.reported)
	return b.String()
}
