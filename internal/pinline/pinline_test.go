package pinline

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		ref  string
		want Line
		ok   bool
	}{
		{"postgres:18.7-trixie", Line{Repo: "postgres", Suffix: "-trixie", Version: []int{18, 7}}, true},
		{"ghcr.io/x/pg:0.8.7-pg18-trixie", Line{Repo: "ghcr.io/x/pg", Suffix: "-pg18-trixie", Version: []int{0, 8, 7}}, true},
		{"traefik:v3.7.13", Line{Repo: "traefik", Prefix: "v", Version: []int{3, 7, 13}}, true},
		{"x/app:stable-11031", Line{Repo: "x/app", Prefix: "stable-", Version: []int{11031}}, true},
		{"x:1.2.3@sha256:0123456789abcdef", Line{Repo: "x", Version: []int{1, 2, 3}}, true},
		{"localhost:5000/x:1.2", Line{Repo: "localhost:5000/x", Version: []int{1, 2}}, true},
		{"minio/minio:RELEASE.2025-09-07T16-13-09Z", Line{}, false},
		{"redis:latest", Line{}, false},
		{"redis", Line{}, false},
		{"redis@sha256:0123456789abcdef", Line{}, false},
		{"app:1.2.3-rc1", Line{}, false},
		{"app:1.2.3-beta.2-alpine", Line{}, false},
		{"app:1.2.3-g1a2b3c4", Line{}, false},
		{"app:20250907", Line{}, false},
		{"app:1.2.3-1", Line{}, false},
	} {
		got, ok := Parse(tc.ref)
		if ok != tc.ok || (ok && !reflect.DeepEqual(got, tc.want)) {
			t.Errorf("Parse(%q) = %+v, %v; want %+v, %v", tc.ref, got, ok, tc.want, tc.ok)
		}
	}
}

func TestContains(t *testing.T) {
	pin, _ := Parse("postgres:18.7-trixie")
	for tag, want := range map[string]bool{
		"18.8-trixie":   true,
		"18.6-trixie":   true,
		"19.0-trixie":   false,
		"18.7.1-trixie": false,
		"18.8-bookworm": false,
		"18.8":          false,
		"v18.8-trixie":  false,
		"18.8-rc1":      false,
		"latest":        false,
	} {
		if got := pin.Contains(tag); got != want {
			t.Errorf("18.7-trixie contains %q = %v, want %v", tag, got, want)
		}
	}
	alpine, _ := Parse("redis:8.2.1-alpine3.22")
	if alpine.Contains("8.2.2-alpine3.23") {
		t.Error("-alpine3.22 and -alpine3.23 are one line")
	}
	if !alpine.Contains("8.2.2-alpine3.22") {
		t.Error("8.2.2-alpine3.22 is not in the line of 8.2.1-alpine3.22")
	}
	build, _ := Parse("x:stable-11031")
	if !build.Contains("stable-11040") {
		t.Error("a one-part version does not take the next build")
	}
}

func agedAll(string) (bool, error) { return true, nil }

func TestNewestPicksTheNewestTagInTheLine(t *testing.T) {
	pin, _ := Parse("postgres:18.7-trixie")
	got, err := pin.Newest([]string{"18.6-trixie", "18.10-trixie", "18.8-trixie", "19.1-trixie", "18.11-bookworm", "latest"}, agedAll)
	if err != nil || got != "18.10-trixie" {
		t.Errorf("Newest = %q, %v; want 18.10-trixie", got, err)
	}
}

func TestNewestIgnoresTagsOlderThanThePin(t *testing.T) {
	pin, _ := Parse("postgres:18.7-trixie")
	got, err := pin.Newest([]string{"18.6-trixie", "18.7-trixie", "18.1-trixie"}, agedAll)
	if err != nil || got != "" {
		t.Errorf("Newest = %q, %v; want none", got, err)
	}
}

func TestNewestSkipsATagUnderTheSoak(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	created := map[string]time.Time{
		"18.9-trixie": now.Add(-2 * 24 * time.Hour),
		"18.8-trixie": now.Add(-8 * 24 * time.Hour),
	}
	pin, _ := Parse("postgres:18.7-trixie")
	got, err := pin.Newest([]string{"18.8-trixie", "18.9-trixie"}, func(tag string) (bool, error) {
		return Aged(created[tag], now), nil
	})
	if err != nil || got != "18.8-trixie" {
		t.Errorf("Newest = %q, %v; want 18.8-trixie", got, err)
	}
}

func TestNewestReturnsTheLookupError(t *testing.T) {
	pin, _ := Parse("postgres:18.7-trixie")
	_, err := pin.Newest([]string{"18.8-trixie"}, func(string) (bool, error) { return false, errors.New("registry down") })
	if err == nil {
		t.Error("a failed age lookup read as no newer tag")
	}
}

func TestAged(t *testing.T) {
	now := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		created time.Time
		want    bool
	}{
		{time.Time{}, true},
		{time.Unix(0, 0), true},
		{now.Add(-Soak), true},
		{now.Add(-Soak + time.Hour), false},
	} {
		if got := Aged(tc.created, now); got != tc.want {
			t.Errorf("Aged(%v) = %v, want %v", tc.created, got, tc.want)
		}
	}
}
