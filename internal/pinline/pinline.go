// Package pinline reads the release line of a pinned image tag and picks the
// newest tag of that line, so a run with no change to grade can tell a pin
// left behind a fixed tag from one that is current. It makes no network call:
// the tags and their age come from a Registry.
//
// A tag splits into a prefix (before the first digit: "v", "stable-"), a
// version (the longest dotted run of numbers that follows) and a suffix (the
// rest: "-pg18-trixie", "-alpine"). Another tag is in the pin's line when its
// repository, prefix and suffix are the same, its version has as many parts,
// and, for a version of two or more parts, the same first part: a new major is
// a reviewed move, never an alarm.
package pinline

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/catenahq/scanctl/internal/sarif"
)

// Soak is how old a newer tag's image must be before it counts.
const Soak = 7 * 24 * time.Hour

// Line is the release line of one pinned tag.
type Line struct {
	Repo, Prefix, Suffix string
	Version              []int
}

var (
	versionRx = regexp.MustCompile(`\d+(\.\d+)*`)
	// preRx names a suffix token that marks a pre-release.
	preRx = regexp.MustCompile(`(?i)^(alpha|beta|rc|pre|preview|dev|snapshot|nightly|canary|next|edge|test)\d*$`)
	// hashRx names a suffix token that is a commit or content hash.
	hashRx = regexp.MustCompile(`^g?[0-9a-f]{7,64}$`)
)

// Parse returns the line of ref, a "<repo>:<tag>" with an optional digest.
// ok is false for a ref that has no line: no tag (floating), a tag with no
// digits ("latest"), a pre-release, or a date or hash suffix.
func Parse(ref string) (Line, bool) {
	if at := strings.Index(ref, "@"); at >= 0 {
		ref = ref[:at]
	}
	repo := sarif.ImageRepo(ref)
	if repo == ref {
		return Line{}, false
	}
	l, ok := parseTag(ref[len(repo)+1:])
	l.Repo = repo
	return l, ok && repo != ""
}

func parseTag(tag string) (Line, bool) {
	loc := versionRx.FindStringIndex(tag)
	if loc == nil {
		return Line{}, false
	}
	l := Line{Prefix: tag[:loc[0]], Suffix: tag[loc[1]:]}
	for _, part := range strings.Split(tag[loc[0]:loc[1]], ".") {
		n, err := strconv.Atoi(part)
		if err != nil || len(part) >= 8 {
			// Eight digits or more is a date (20250907) or does not fit.
			return Line{}, false
		}
		l.Version = append(l.Version, n)
	}
	if !plainSuffix(l.Suffix) {
		return Line{}, false
	}
	return l, true
}

// plainSuffix reports whether a suffix names a variant ("-pg18-trixie",
// "-alpine3.22") rather than a date, a build number, a hash or a pre-release.
func plainSuffix(s string) bool {
	if s == "" {
		return true
	}
	// A separator then a digit continues the version with a date or a build
	// ("-09-07T16-13-09Z", "-1", "+20250907").
	if len(s) > 1 && strings.ContainsRune("-_.+", rune(s[0])) && s[1] >= '0' && s[1] <= '9' {
		return false
	}
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune("-_.+", r) }) {
		if preRx.MatchString(tok) {
			return false
		}
		if hashRx.MatchString(tok) && strings.ContainsAny(tok, "0123456789") {
			return false
		}
	}
	return true
}

// Contains reports whether tag, a tag of l's repository, is in l's line.
func (l Line) Contains(tag string) bool {
	c, ok := parseTag(tag)
	if !ok || c.Prefix != l.Prefix || c.Suffix != l.Suffix || len(c.Version) != len(l.Version) {
		return false
	}
	return len(l.Version) < 2 || c.Version[0] == l.Version[0]
}

// newer reports whether version a is strictly after b; both have as many parts.
func newer(a, b []int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

// Newest returns the newest tag in l's line that is strictly newer than the
// pin and whose image aged says is at least Soak old, or "" when there is
// none. Tags are tried newest first; an error from aged is returned as is, so
// a failed lookup is never read as "no newer tag".
func (l Line) Newest(tags []string, aged func(tag string) (bool, error)) (string, error) {
	type cand struct {
		tag     string
		version []int
	}
	var cands []cand
	for _, tag := range tags {
		if !l.Contains(tag) {
			continue
		}
		c, _ := parseTag(tag)
		if newer(c.Version, l.Version) {
			cands = append(cands, cand{tag, c.Version})
		}
	}
	sort.SliceStable(cands, func(i, j int) bool { return newer(cands[i].version, cands[j].version) })
	for _, c := range cands {
		ok, err := aged(c.tag)
		if err != nil {
			return "", err
		}
		if ok {
			return c.tag, nil
		}
	}
	return "", nil
}

// Aged reports whether an image created at created is at least Soak old at
// now. A zero time, or one before the year 2000 (a reproducible build's
// epoch), counts as aged.
func Aged(created, now time.Time) bool {
	return created.IsZero() || created.Year() < 2000 || now.Sub(created) >= Soak
}
