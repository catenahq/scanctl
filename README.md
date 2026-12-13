# scanctl

One config-driven binary that bundles FOSS security scanners, runs the ones
that match a repo's contents, and merges their output into a single SARIF report
plus a markdown summary. v1 is serverless: no dashboard, no database.

> Working name. Brand-neutral on purpose so it can be installed on client infra
> or built into a product. See "Licensing & resale" below. Only the report of
> `scanctl cra` links to Ukemi.

## What it runs

The runner invokes each scanner as a subprocess (never linked in), so their
licenses never reach scanctl's own code. The core is resale-clean; `semgrep` is
resale-restricted and runs only under the `full` profile (see Profiles).

| Tool | License | Covers | Runs when |
| --- | --- | --- | --- |
| [trivy](https://github.com/aquasecurity/trivy) | Apache-2.0 | dep CVEs + secrets + IaC misconfig (one binary) | always (fs); also `image` per `images:` / `image_pins:` ref |
| [osv-scanner](https://github.com/google/osv-scanner) | Apache-2.0 | dependency CVEs, all ecosystems | a lockfile exists |
| [gitleaks](https://github.com/gitleaks/gitleaks) | MIT | secrets in the scanned commit's history | always |
| [gosec](https://github.com/securego/gosec) | Apache-2.0 | Go SAST (type-aware) | `go.mod` present |
| [govulncheck](https://golang.org/x/vuln) | BSD-3 | reachability-aware Go vulns | `go.mod` present |
| [zizmor](https://github.com/zizmorcore/zizmor) | MIT/Apache-2.0 | GitHub Actions workflow audit | `.github/workflows/*.y{a,}ml` present |
| [guarddog](https://github.com/DataDog/guarddog) | Apache-2.0 | malicious PyPI/npm/Go packages (heuristics) | root `requirements.txt` / `package-lock.json` / `go.mod` |
| [semgrep](https://github.com/semgrep/semgrep) | LGPL-2.1 (registry packs restricted) | multi-language SAST (auto-selected packs) | source ecosystem present **and** `profile: full` |
| trivy (license) | Apache-2.0 | dependency license scan (copyleft/unknown), advisory | always (separate `trivy-license` driver, report-mode) |

Both trivy fs passes resolve packages offline (`--offline-scan`): Maven Central
blocks shared CI addresses, which would end trivy with no report. trivy reads
what a manifest states itself; osv-scanner resolves the full Maven tree.

Scanner versions are pinned in [`tools.lock`](tools.lock) (embedded in the
binary) and bumped by Renovate. Release-binary tools (trivy, osv-scanner,
gitleaks, gosec, zizmor, and syft for the SBOM) are lazy-fetched from their
release's download URL, with no API call and no token, and cached (set
`SCANCTL_CACHE` to relocate; the scanners sit in its `tools` folder, the
exploited-vulnerability feeds in its `feeds` folder). tools.lock pins the sha256 of each of their
release files for linux and macOS on amd64 and arm64; on any other platform
these tools count as not run. The cache is `os.UserCacheDir()/scanctl`
(`~/Library/Caches/scanctl` on macOS). Once per
run and tool, the file is checked against its pin: a cached file that differs
is downloaded again, and a second mismatch or a file with no pinned digest is a
fetch failure, so the scanner counts as one that did not run.
`scanctl refresh-digests` writes the digests of the pinned versions into
tools.lock, downloading the four platform files of each version without them; Renovate runs
it in every tools.lock bump, and a bump without its digests fails the unit
tests. A release file re-uploaded under the same tag fails until its tool's
`sha256` block is deleted and the command run again. A lock passed with `-lock`
needs the same digests. govulncheck is `go install`ed with the toolchain the
scanned module selects (its go.mod `toolchain` line), because it type-checks the
module with the go/types it was built with, and runs under that toolchain, so it
grades that toolchain's standard library even when the runner sets
`GOTOOLCHAIN=local`. When the module's `go` line is older than that toolchain,
it loads the module through a copy of go.mod with the `go` line raised to the
toolchain (`GOFLAGS=-modfile`), so the newer standard library type-checks and the
advisories graded are the toolchain's; the Python tools (semgrep, guarddog) are installed with
`uv tool install`. **Runner prerequisites:** `go` and `uv` on `PATH` (the
shared workflow's `scan` job sets both up).

zizmor runs in **block** mode with a bundled policy ([`internal/runner/zizmor-policy.yml`](internal/runner/zizmor-policy.yml),
passed via `--config`): first-party `catenahq/*` actions may be ref-pinned, every
third-party `uses:` must be hash-pinned. This lets the shared workflow
stay ref-pinned (guarded by branch protection on the contracts repo
rather than a digest pin) while still gating on unpinned third-party
actions and every other high-severity workflow finding. The policy's second
rule ignores the `dangerous-triggers` audit for a file named `ci-control.yml`
alone (the caller of the shared control workflow, whose `pull_request_target`
and `workflow_run` triggers are its purpose); any other workflow with such a
trigger is still reported.

gitleaks scans the history of the commit being scanned, with a bundled config
([`internal/runner/gitleaks.toml`](internal/runner/gitleaks.toml)): gitleaks'
own rules plus an allowlist for version tags, which its generic-api-key rule
reads as secrets after a name containing "auth" (an `oauth2-proxy` image tag).
A repo's own `.gitleaks.toml` takes its place. The `ignore` list reaches
gitleaks as a generated config that extends that one and allowlists each
ignored directory. gitleaks owns secrets, so gosec runs without G101
(hardcoded credentials), which reads names such as settings keys as secrets.

GuardDog's SARIF comes from its manifest-based `verify` subcommand, so it scans
only a root `requirements.txt` (PyPI), `package-lock.json` (npm), or `go.mod`
(Go); nested manifests and pyproject-only projects are out of scope for now.
The Go manifest support is what replaces Socket for Go repos (Socket was dropped
from the rollout).

The license scan is a second trivy pass under its own `trivy-license` driver
(report-mode by design: copyleft/unknown licenses are advisory and must not
inherit the fs scan's blocking gate). The shared workflow also emits a syft
CycloneDX SBOM (`sbom.cdx.json`) and uploads it as an artifact -- together these
fold in the old standalone `licenses-sbom` workflow.

## Install

```sh
go install github.com/catenahq/scanctl/cmd/scanctl@latest
```

Public module, so this needs nothing beyond `go` on `PATH` -- no `GOPRIVATE`,
no auth. Installs to `$(go env GOPATH)/bin`; put that on `PATH` (or invoke it
as `"$(go env GOPATH)/bin/scanctl"`, since a runner's own `PATH` isn't
guaranteed to include it). Pin `@vX.Y.Z` or a commit for a reproducible
one-off run. The shared workflow builds the commit contracts pins in its
`.github/catenahq.lock` (see "In CI").

Each release also attaches a binary for Linux and macOS on amd64 and arm64
(`scanctl_linux_amd64`, `scanctl_linux_arm64`, `scanctl_darwin_amd64`,
`scanctl_darwin_arm64`) and a `SHA256SUMS` file. Download the binary and
`SHA256SUMS` into one folder and check the download:

```sh
sha256sum -c --ignore-missing SHA256SUMS         # Linux
shasum -a 256 -c --ignore-missing SHA256SUMS     # macOS
```

## Usage

```sh
scanctl run .                 # detect, scan, merge SARIF, gate
scanctl run --no-gate .       # scan + report, always exit 0
scanctl run --out out.sarif --summary summary.md ./subdir
scanctl run --out out.sarif --upload-dir out-sarif/ .  # upload set: <=20 runs per file
scanctl run --baseline-ref origin/main .            # image CVEs gate only if new vs the merge-base
scanctl run --baseline .scanctl/baseline.sarif .   # accepted findings never gate
scanctl run --import codeql.sarif .                 # fold in external SARIF
scanctl refresh-digests                       # pin the sha256 of each release file of tools.lock's versions
scanctl cra .                                 # CRA report of a directory, an SBOM file or an image (see "CRA scan")
scanctl cra -lang fr -json cra.json -sarif cra.sarif sbom.cdx.json
```

Each fetch and scan prints `timing: <step> <seconds>s` on stderr after the
warnings (`fetch trivy`, `fetch trivy-db`, `scan trivy-image <ref>`, `sbom`);
the scan of the merge-base's images prints its own, each step starting `base `.

Exit code is non-zero when a tool in `block` mode produces a finding at or above
the configured gate floor, or when a `block`-mode scan produces no report at all
(unpinned, fetch failed, or exited non-zero without one; a release download
and an image scan are each retried once first). Zero findings from a scanner that never ran is not a pass:
the summary lists those scans under "Scanners that did not run", and the run
carries on so the other scanners' findings still reach the report.

The floor is compared against each finding's CVSS `security-severity` when the
tool reports one (the same score GitHub uses), then a single severity tag on
its rule (gosec tags each rule HIGH, MEDIUM or LOW and emits every one at level
error), falling back to the SARIF level -- so the floor means what it says
rather than over- or under-gating on a coarse error/warning. gitleaks reports
no severity; a committed secret is critical. Config is optional
([`scanctl.example.yml`](scanctl.example.yml)); with no file, sensible defaults
apply: every tool blocks except `trivy-license`.

### Gating: what a change to the repo can fix

A finding in the repo's own tree -- a dependency CVE in a manifest or lockfile,
a SAST finding, a secret, a workflow or IaC finding, a malicious package --
is fixable by a change to the repo, so it gates on every run, whether or not
it was already there.

An image the repo builds itself is the repo's to fix too. `--own-image <ref>`
(repeatable) scans it with the other images, and its CVEs gate on every run:
no base scan suppresses them. It is a flag rather than config because the ref
exists only once the workflow has built it. An image the repo has already
published is listed under `published_images:` instead: a run with no change
to grade scans it as an own image, and a pull request or push run does not
scan it.

A CVE in a third-party image the repo pins (`images:` / `image_pins:`) is
upstream's to fix, so it gates only when a change introduces it.
`--baseline-ref <git-ref>` also scans the images pinned at the merge-base of
HEAD and the ref, in a temporary git worktree, and suppresses every image
finding they already have. Both sides are scanned in the same run with the
same scanner version and vulnerability database. A failed scan of the base
degrades to the full gate (stricter, never looser) with a warning.

Inside GitHub Actions, with no `--baseline-ref` given, scanctl reads the ref
from the event: a pull request diffs against `origin/<base>`, a push against
the commit the branch held before it (or the default branch, when the push
created the branch or that commit is not in the clone). A pull request or push
run never calls a registry; one whose ref cannot be read is compared with
nothing, and every image finding gates.

A run with no ref -- scheduled, manual, or outside Actions -- grades no
change. A third-party image finding then gates only when its pin is behind: a
newer tag of the pin's line, at least 7 days old, lacks the finding and adds
none at or above the floor. Every other third-party image finding is reported,
suppressed in the SARIF (`kind: external`) without gating, and stays in the
summary, the SARIF and the upload set. The summary lists the pins behind a
fixed tag under "Pins behind a fixed tag", as `pin -> candidate: N finding(s)
fixed`, and counts the findings reported. Own and published images gate on
every fixed finding. Every caller, the shared workflow or an inline `scanctl
run`, gets the same behaviour.

A pin's line is read from its tag, with any digest dropped: a prefix before
the first digit (`v`, `stable-`), a version (the longest run of
dot-separated numbers) and a suffix (the rest: `-trixie`, `-pg18-trixie`,
`-alpine3.22`). A tag is in the line when the repository, prefix and suffix
match exactly, it has as many version parts, and the first part matches when
there are two or more parts: `postgres:18.8-trixie` is in the line of
`postgres:18.7-trixie`, `19.0-trixie` and `18.7.1-trixie` are not. A major is a
reviewed move, never an alarm. The candidate is the newest in-line tag
strictly newer than the pin whose image config `Created` (linux/amd64 for an
index) is at least 7 days old; a zero or pre-2000 `Created` counts as old. A
floating tag, a tag without digits, a pre-release and a date or hash suffix
get no candidate. Candidates and their pins are scanned in one image scan,
without the repo's trivy ignore file, so a finding the ignore file hides in a
pin does not count as one its candidate adds. That scan's findings reach
neither the SARIF, the upload set nor the alert dismissal. The registry is read with the credentials
docker or the cloud helpers hold (the default keychain). A failed tag listing,
age lookup or scan, after one retry, fails the run and is listed
under "Scanners that did not run": an unknown is never "not behind".

A dependency vulnerability in an image is matched across the two scans by
advisory, package, and image repository. The match ignores the installed
version, so a bump that keeps an advisory in the same package keeps the
finding, and a bump that adds an advisory adds one.

### Committed baseline (optional)

`--baseline <sarif>` suppresses, on every run, the findings recorded in a
committed SARIF: findings a human has reviewed and accepted. A finding
in it is marked suppressed (`kind: external`) in the merged SARIF -- the gate
skips it, and it stays in the SARIF for audit. An entry the scan no longer
produces fails the run and is listed under "Stale baseline entries": it would
accept the finding again if it came back, so it is removed instead. A missing
baseline file is a no-op. The shared workflow exposes it as the `baseline`
input, defaulting to `.scanctl/baseline.sarif`.

Entries cover tree and image findings alike and carry no date. An image entry
is the hand-written way through for a third-party image finding that gates: a
bump that adds a CVE, or a pin held on purpose. A run that scanned only the
pins its change touched leaves image entries alone; a run that scanned every
image (a scheduled one) fails on an image entry it no longer produces, like
any other stale entry.

GitHub's code-scanning SARIF ingestion does **not** act on `kind: external`
suppressions -- confirmed empirically (a baselined finding stays open on the
Security tab after upload) and consistent with GitHub's own SARIF-support docs,
which list no `suppressions` property support for third-party uploads. (It
does honor `kind: inSource`, e.g. a tool's own `nosemgrep` comment -- that
class of suppression is untouched by any of this.) `--dismiss-baseline` closes
the gap: for every finding the baseline accepted it
looks up and closes the matching **open** GitHub code-scanning alert via the
REST API (`dismissed_reason: "won't fix"`), so the Security tab actually
reflects what the baseline says is already known. Matching is coarser than the
baseline's own fingerprint (tool + rule + file + line, no message text --
that's all the alerts API exposes), so it can only ever close an alert that
would already gate-pass; it never touches an unsuppressed finding. An alert it
dismissed reopens when the report holds its finding and the baseline no longer
accepts it, so the Security tab shows what the run fails on; an alert someone
else dismissed is left alone. Requires
`GITHUB_REPOSITORY` + `GH_TOKEN`/`GITHUB_TOKEN` (both already present in
Actions); a no-op outside that environment, and always skipped on
`pull_request` events -- a feature-branch run is never the source of truth for
what the org has accepted repo-wide. The shared workflow enables it by
default (`dismiss-baseline: true`) whenever `baseline` is set.

#### Seeding or regenerating a baseline

This recipe seeds every finding a run produces, in the repo's own tree and in
its images. Third-party image findings rarely need an entry: a run with no
change to grade gates one only while its pin is behind a fixed tag, and moving
the pin is the fix.

```sh
scanctl run --profile full --out current.sarif --sbom /tmp/sbom.json \
  --summary /dev/null .
python3 - <<'PY'
import json
rep = json.load(open("current.sarif"))
runs = [
    {"tool": {"driver": {"name": r["tool"]["driver"]["name"]}}, "results": r["results"]}
    for r in rep.get("runs", []) if r.get("results")
]
out = {"$schema": rep["$schema"], "version": rep["version"], "runs": runs}
json.dump(out, open(".scanctl/baseline.sarif", "w"), indent=2)
open(".scanctl/baseline.sarif", "a").write("\n")
PY
```

Review the diff before committing: every entry must be a finding a human has
confirmed is benign, not just "whatever the scan happened to produce." A
consumer repo's own `.scanctl/README.md` should record repo-specific context
(what's baselined here and why) and link back here for the mechanism, rather
than restating it -- see `catenahq/docs/.scanctl/README.md` for an example of
that split.

### Image scanning: `images` and `image_pins`

`images:` is a literal list of refs to scan with `trivy image` alongside the fs
scan. `image_pins:` reads the ref out of the file that already declares it:

```yaml
image_pins:
  - file: payload/engines/tier1/catalog.go
    pattern: 'c\.\w+Image = "([^"]+)"'
  - file: ansible/reconcile/roles/keycloak/defaults/main.yml
    pattern: 'keycloak_image_tag: "([^"]+)"'
    repo: quay.io/phasetwo/phasetwo-keycloak
```

Prefer the pin form. The tag a host runs is already declared somewhere, and a
literal entry here is a second copy that agrees with the first only by hand.
Each pattern needs exactly one capturing group and every match in the file is
scanned, so one entry covers a file pinning several images. The group is a
whole `<repo>:<tag>`, unless `repo:` is set -- then the group is the tag alone
and the two are joined, which is how a role default that splits them has to be
read. A pattern narrower than a bare `<repo>:<tag>` grep is deliberate: prose
in a neighbouring comment matches that shape too.

`file` may be a glob (`path.Match` syntax, slash-separated), and every file it
matches is read: one entry covers a catalog of compose files.

```yaml
image_pins:
  - file: blueprints/*/docker-compose.yml
    pattern: '(?m)^\s*image:\s*["'']?([^"''\s#]+)'
```

**A pin that matches nothing fails the run**, and so does a glob that matches
no file or whose files yield no ref. A moved file or a renamed variable would
otherwise scan no image and still report a clean gate -- which is exactly how
a repo can carry a green image-CVE gate that has not looked at an image in
weeks.

Pin files are read from the tree being scanned, so `--baseline-ref` resolves
the merge-base's pins from its worktree: a bump is graded on the delta between
the image it proposes and the image it replaces, and a CVE that survives the
bump does not gate it, whatever version of the package now carries it. Each
image-scan finding records its image ref in the `image` result property. The
baseline scan re-reads
`scanctl.yml` from that worktree too, so a literal `images:` list rewinds with
the branch the same way.

Under `--baseline-ref`, only the pins whose FILE the change touches are
scanned, on both sides. A glob pin is narrowed to the files it matches that
the change touches, one pin per file, leaving out a file the change deleted.
A file git detects as renamed is scoped to the path it was renamed FROM on the
base side, so its images' existing findings stay suppressed instead of gating
as new; a file with no rename source is judged as new. An untouched pin
resolves to the same ref on both sides, so scanning it twice
can only produce findings that suppress each other -- and on a repo pinning
nine images, proving that zero is most of a run. A run without
`--baseline-ref` keeps every pin, which is how the scheduled run gates on an
image nobody touched. A pin the change ADDS has nothing to resolve at the
merge base; that is a pin with no baseline, so all of its findings gate.

A repo's `.trivyignore.yaml` (or `.trivyignore.yml` / `.trivyignore`) at the
scanned root is passed to BOTH trivy passes as `--ignorefile`. trivy does not
pick one up on its own -- verified against 0.74, where a file sitting in the
working directory changed nothing until the flag named it -- so without this
the suppressions a repo has already reviewed and time-boxed would not apply.
The base side of a `--baseline-ref` diff scans its images with no ignore file,
so the diff compares what the images carry: a change that removes a
suppression gates only on the CVEs its own image changes bring in.

One file, one answer, on purpose: honouring it for images but not for the fs
scan means a suppression the operator wrote once takes effect in half the run,
with nothing in the output saying which half. The cost is that an entry
justified for one context applies in the other, so a CVE id suppressed because
an image vendors an unpatched copy also stops gating on a first-party
dependency of the same id. Scope an entry in `.trivyignore.yaml` to what it
was written for, with `paths` (a file the finding sits in) or `purls` (a
package, e.g. `pkg:deb/debian/libssl3`), so it does not reach the other half.

### External SARIF (CodeQL and friends)

`--import <sarif>` (repeatable) folds an externally-produced SARIF into the merge
before the report, gate, and uploads. Run a deeper scanner in its own CI job and
hand scanctl its output -- e.g. CodeQL, which stays a separate job because it
owns a database lifecycle scanctl deliberately does not embed:

```yaml
  - uses: github/codeql-action/init@v4
    with: { languages: go }
  - uses: github/codeql-action/analyze@v4
    with: { upload: false, output: codeql-results }
  # then call scanctl with import-sarif: codeql-results/go.sarif
```

### In CI

The `scan` job of the shared workflow (`catenahq/contracts/.github/workflows/pr.yml`) runs scanctl; a repo
enables it with a `scan:` block in `.github/checks.yml`, as this repo does.

The SARIF scanctl writes holds one run per tool and code-scanning category:
the fs scan and the own images are one trivy run, and every third-party image
(`images:` and `image_pins:`) has a category of its own, `images/<repository>/`,
uploaded as tool `trivy-image`. A written run keeps its 5,000 most severe
results, GitHub's own cap (it rejects a run over 25,000 whole); the summary,
the gate and `--dismiss-baseline` still read every finding. A repository that
uploaded image findings as tool `trivy`, category `images`, deletes that
configuration once, after the first run with this version (Security and
quality, Code scanning, Tool status, Trivy, `images`, Delete configuration).

Code scanning refuses a file holding two runs of one tool and category, or
more than 20 runs, so `--upload-dir` writes the upload set as a directory of
SARIF files, each holding at most 20 runs, which is what the shared workflow
passes to `upload-sarif`. An analysis closes every alert of its tool and
category it does not report and leaves the other categories' alerts as they
were, so scanctl writes no run for a category one of its scans did not
complete: a run that scans only the pins its change touched writes runs for
those images alone; a run where an image's scan failed after its retry writes
no run in that image's category, so the other images' alerts still update; and
a run where trivy's fs scan or one guarddog manifest's scan failed writes no
run in that tool's default category, even though another scan (the repo's own
images, another manifest) reported into it. An alert therefore opens or closes
only on a run that scanned everything its category covers. An image that stops
being pinned keeps its alerts until `--prune-image-categories` deletes its
configuration: the flag deletes the code-scanning analyses of every
`trivy-image` category no current `images:` or `image_pins:` entry names (one
whose scan failed this run is still named), and prints the categories removed.
It needs `security-events: write` and skips with a warning on a pull request,
without the token, or when the API cannot be read. Without the flag nothing is
deleted. The summary and the gate still read every finding.

Code scanning reads a finding's severity from its rule, so an image finding's
rule id is the advisory followed by the image's repository
(`CVE-2026-1234/postgres`): a CVE two images report shows each image's own
score. The repository leaves out the tag, so a bump keeps the rule id.

A private repo skips the code-scanning upload, which needs Advanced Security
there, so the workflow also (a) posts the findings summary as one sticky PR
comment (updated in place) and (b) uploads `scanctl.sarif`, the `scanctl-sarif/`
upload set and the SBOM as a downloadable artifact. Together with `--baseline`
these give private repos the same triage surface as the public Security tab.
The workflow builds scanctl at the commit the `catenahq/scanctl` line of
contracts' `.github/catenahq.lock` pins; a run in this repository builds its
own checkout. The `scan:` block (profile, own images and the files that build
them, siblings) and the Docker Hub secrets are described in the "Scan" section
of contracts' README.

## CRA scan

`scanctl cra <dir|sbom|image>` prints a report in Markdown on stdout for the
Cyber Resilience Act (CRA): the known vulnerabilities of the product, which of
them are listed as actively exploited, the gaps of its SBOM, its security
policy files, and the CRA checklist with each item's citation and status
(found, partly found, gap, or not checkable by a scan, with the reason when
the status alone does not say it). It gives no compliance verdict, has no
config file and no gate floor, and records or sends nothing. The report always
ends with a link to Ukemi.

- Input: a directory or an image reference goes to syft, which writes a
  CycloneDX 1.6 SBOM; a file that starts as JSON or XML is read as an SBOM
  (CycloneDX 1.4 to 1.7, SPDX 2.3, JSON); any other file goes to syft too (an
  image archive). An input that is not on disk is an image reference, unless it
  starts with `.`, `/` or `~` or its first folder exists: that is a missing
  file, and exit 2. `-sbom <file>` writes the SBOM the scan used.
- Matching: trivy (`trivy sbom`) and osv-scanner (`scan source -L`) each match
  the one SBOM against a database kept under the cache (`SCANCTL_CACHE`, its
  `trivy` and `osv` folders). osv-scanner runs with its offline database, so
  the package list never leaves the machine. Findings are joined per component
  and advisory (an ID and its aliases), withdrawn advisories are left out, and
  they are sorted exploited first, then by severity.
- Exploited: the CISA KEV and ENISA EUVD lists, and the FIRST EPSS score of
  each CVE, are kept in the cache's `feeds` folder and read again once a day
  (a copy dated in the future is read again at once). Each list is shown with
  the time its copy was fetched, its age, and why it was not refreshed.
- Security policy (directory input): `SECURITY.md` at the root, in `.github/`
  or in `docs/`, and `.well-known/security.txt` or `security.txt`, checked
  against RFC 9116. `-domain <host>` also reads
  `https://<host>/.well-known/security.txt`. The policy item is found with a
  `SECURITY.md` that is not blank or a security.txt `Policy` field. A
  security.txt `Contact` field makes the contact item partly found: the single
  point of contact for users (Art. 13(17)) is not checkable by a scan. When the
  domain asked for is not read (offline, or unreachable), an item no file
  shows is not checkable by a scan, never a gap.
- Unknown is never none: a matcher that did not run and a list with no usable
  copy are listed with their reason under "Vulnerability matchers", and the
  report says that the exploited findings are then incomplete.
- `-lang fr` writes the report in French. `-json <file>` writes it as JSON,
  `-sarif <file>` as one SARIF run named `scanctl-cra`: an exploited finding at
  level `error`, any other finding at `warning`, a checklist gap at `note` with
  its citation on EUR-Lex as its rule's `helpUri`. Code scanning shows no
  result without a location, so each result points at line 1 of the SBOM file
  `-sbom` wrote, else of the input on disk, else at `image/<reference>`; a
  relative path stays relative to the repository root, an absolute one is a
  `file://` URI.
- The Markdown report is printed first, then the files are written.
- Exit code: 0 once the report is written; 2 on a usage error, an input that
  cannot be read, when no matcher ran, or a file that cannot be written. With
  `-fail-on-exploited`: 1 when a finding is exploited, and 2 when none is but
  the KEV or EUVD list could not be read, since the check could not complete.

`-offline` reads only the cache: no scanner, scanner database, list or
security.txt is fetched. A scanner is used only when the cached release file
matches the sha256 tools.lock pins; any other matcher is not run (offline, not
in the cache). trivy runs with `--skip-db-update --offline-scan`, osv-scanner
with `--offline`. Offline, an image is read only from disk: an archive made by
`docker save -o image.tar <ref>` or `podman save`, or an OCI layout folder
(syft `--from docker-archive,oci-archive,oci-dir`), never from a registry or a
daemon, which pulls an image it lacks. An image reference with `-offline` is
exit 2, and its message gives the `docker save` command. syft never checks for
its own update. Run once online first to fill the cache. The size of the first download
(the scanners, trivy's database, osv-scanner's database of the ecosystems the
SBOM holds, and the lists) is not measured.

Data sources:

| Source | Used for | Terms |
| --- | --- | --- |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | exploited flag | CC0 1.0 |
| [ENISA EUVD](https://euvd.enisa.europa.eu) | exploited flag | ENISA's terms |
| [FIRST EPSS](https://www.first.org/epss/) | exploit prediction score | free to use, attribution requested |
| [trivy DB](https://github.com/aquasecurity/trivy-db) | trivy's matching | built with Apache-2.0 code from advisories under their sources' terms |
| [OSV](https://google.github.io/osv.dev/data/) | osv-scanner's matching | each data source's own licence, listed on that page |

## Layout

```
cmd/scanctl       CLI (run | refresh-digests | cra | version)
internal/cra      CRA checklist and citations, the cra scan and its reports
internal/sbom     CycloneDX and SPDX JSON reader
internal/exploited KEV, EUVD and EPSS feeds and their cache
internal/securitytxt security.txt fetch and RFC 9116 check
internal/cache    the cache directory
internal/detect   manifest-glob router (ecosystems + workflows present)
internal/runner   lazy-fetch + subprocess orchestration + SARIF merge
                  (registry tools + guarddog/image per-manifest/per-ref steps)
internal/sarif    minimal SARIF 2.1.0 types (+ suppressions, properties,
                  fingerprints, security-severity)
internal/report   merged SARIF writer + markdown summary
internal/gate     security-severity / level floor -> exit code
internal/baseline fingerprint diff (base-commit scan or committed baseline)
internal/pinline  a pinned tag's line and its newest aged tag, read from the registry
tools.lock        pinned scanner versions and release-file digests (Renovate-managed, embedded)
```

## Aggregation plane (optional)

Serverless by default. Configure either target in `scanctl.yml` (+ its env
credential) to also push results; a missing credential is skipped with a
warning, never failing the scan.

- **DefectDojo** (findings) -- merged SARIF -> import-scan API. `DEFECTDOJO_TOKEN`.
  See [deploy/defectdojo/](deploy/defectdojo/).
- **Dependency-Track** (SBOM portfolio, license policy, continuous monitoring)
  -- syft CycloneDX -> `/api/v1/bom`. `DEPENDENCYTRACK_APIKEY`. See
  [deploy/dependency-track/](deploy/dependency-track/).

## Profiles

- `sellable` (default): resale-clean -- only permissively-licensed tools, no
  Semgrep registry rules. One call goes to Google's deps.dev API: osv-scanner
  resolves a Maven `pom.xml`'s transitive dependencies through it (its default;
  `--no-resolve` turns it off, and the tree then goes unscanned, since trivy's fs
  passes run offline).
- `full`: also runs resale-restricted tools (`fullOnly`, currently `semgrep`
  with its registry packs), for personal use or a client-operates-their-own-box
  engagement. Catena's own repos run `full` (via `-profile full` in the shared
  workflow, or `profile: full` in `scanctl.yml`).

## Dependency policy (Renovate preset)

scanctl detects; it never updates. Remediation is Renovate's lane. scanctl
publishes a generic, parameter-free security baseline as a shared Renovate
preset: [secure-base.json](secure-base.json). Any repo adopts it with a one-line
config:

```json
{ "extends": ["github>catenahq/scanctl:secure-base"] }
```

The preset enforces a **7-day adoption cooldown** (`minimumReleaseAge`) and --
critically -- holds PR *creation* until the release has aged
(`internalChecksFilter: strict` + `prCreation: not-pending`). Without that, the
PR opens on release day (scanners run on the day-0 version) and auto-merges 7
days later with no fresh scan; with it, the PR opens only after the cooldown, so
scanctl scans the exact version that will merge. Pins (`pin`/`pinDigest`) carry
no release age and are exempt from the cooldown; github-actions same-tag
`digest` refreshes are disabled outright (a moved tag re-introduces the
mutable-tag risk that SHA-pinning prevents). Known-CVE fixes are also exempt
(`vulnerabilityAlerts` automerges with no cooldown). The same cooldown governs
scanctl's own `tools.lock` scanner pins; their bump branch also runs
`scanctl refresh-digests`, so the new digests land in the bump's commit.

`secure-base` carries no project-specific operational config (PR limits,
timezone, labels, schedules) -- layer those on top in your own config. Catena's
own org-wide Renovate policy lives in the public `github>catenahq/renovate-config`,
which extends this baseline.

## Extending: the adapter seam

The router (go-enry: ecosystem detection + vendored/generated filtering +
language census) and the tool registry make new scanners a small addition. A
tool that emits SARIF needs only a registry entry; a JSON-only tool supplies a
`convert([]byte) (*sarif.Report, error)` adapter. Deferred scanners and why:

| Tool | Axis | Why not in core yet |
| --- | --- | --- |
| Checkov / KICS | IaC policy | trivy already covers IaC misconfig; adds overlap + a slow 68MB binary |
| bandit | Python SAST | redundant once semgrep `p/python` runs (full profile); add later only for defense-in-depth |
| OpenSSF Scorecard / libyear / ecosyste.ms | dependency health / obsolescence | binary+token or service deps; new axis, larger lift |
| OWASP ZAP (`zap-baseline`) | DAST | scans a *running* app; a static `scanctl run .` cannot reach it -- explicit non-goal, stays a separate CI job |

## Licensing & resale

scanctl's own code is licensed under the Apache License 2.0 (see
[LICENSE](LICENSE)): free to use, modify, redistribute, sell and run as a
hosted service. The bundled scanners keep their own licenses and are invoked as
separate processes (mere aggregation), so their terms never reach scanctl's
code. Resale-clean by construction: the `sellable` profile uses no Semgrep
registry rules, whose terms restrict their use in a product or hosted service
offered to others (the `full`
profile, used internally, does). Both profiles let osv-scanner
ask Google's deps.dev API for a Maven pom's dependency versions (see Profiles).
