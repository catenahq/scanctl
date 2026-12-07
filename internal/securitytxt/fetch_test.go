// SPDX-License-Identifier: Apache-2.0

package securitytxt

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const agent = "securitytxt-check"

// site serves a domain's files: handlers by path.
func site(t *testing.T, routes map[string]http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	for p, h := range routes {
		mux.HandleFunc(p, h)
	}
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func host(srv *httptest.Server) string { return strings.TrimPrefix(srv.URL, "https://") }

func TestFetchReadsTheFile(t *testing.T) {
	var ua string
	srv := site(t, map[string]http.HandlerFunc{"/.well-known/security.txt": func(w http.ResponseWriter, r *http.Request) {
		ua = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("Contact: mailto:a@acme.example\n"))
	}})
	f, err := Fetch(context.Background(), srv.Client(), host(srv), agent)
	if err != nil || f.Kind != KindOK || f.URL != srv.URL+"/.well-known/security.txt" || string(f.Body) != "Contact: mailto:a@acme.example\n" ||
		f.ContentType != "text/plain; charset=utf-8" || f.Truncated || ua != agent {
		t.Errorf("%+v, %v, agent %q", f, err, ua)
	}
}

func TestFetchNotFound(t *testing.T) {
	srv := site(t, nil)
	if f, err := Fetch(context.Background(), srv.Client(), host(srv), agent); err != nil || f.Kind != KindNotFound || f.URL == "" || f.Body != nil {
		t.Errorf("%+v, %v", f, err)
	}
}

func TestFetchFollowsARedirectToAnotherHost(t *testing.T) {
	other := site(t, map[string]http.HandlerFunc{"/sec.txt": func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("Contact: tel:+1\n")) }})
	own := site(t, map[string]http.HandlerFunc{"/.well-known/security.txt": func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/sec.txt", http.StatusMovedPermanently)
	}})
	f, err := Fetch(context.Background(), other.Client(), host(own), agent)
	if err != nil || f.Kind != KindOK || f.URL != other.URL+"/sec.txt" {
		t.Errorf("%+v, %v", f, err)
	}
	if r := Check(host(own), f, time.Now()); !hasKey(r, "other_host") {
		t.Errorf("no note of the other host: %+v", r.Findings)
	}
}

func TestFetchRefusesARedirectAwayFromHTTPS(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("Contact: tel:+1\n")) }))
	t.Cleanup(plain.Close)
	srv := site(t, map[string]http.HandlerFunc{"/.well-known/security.txt": func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/", http.StatusFound)
	}})
	if f, err := Fetch(context.Background(), srv.Client(), host(srv), agent); err != nil || f.Kind != KindUnreachable {
		t.Errorf("%+v, %v", f, err)
	}
}

func TestFetchCutsABigBody(t *testing.T) {
	srv := site(t, map[string]http.HandlerFunc{"/.well-known/security.txt": func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("#", MaxBody+10)))
	}})
	f, err := Fetch(context.Background(), srv.Client(), host(srv), agent)
	if err != nil || f.Kind != KindOK || len(f.Body) != MaxBody || !f.Truncated {
		t.Errorf("kind %s, %d bytes, truncated %v, %v", f.Kind, len(f.Body), f.Truncated, err)
	}
	if r := Check(host(srv), f, time.Now()); !hasKey(r, "truncated") || hasKey(r, "other_host") {
		t.Errorf("findings %+v", r.Findings)
	}
}

func TestFetchGivesUpOnASlowServer(t *testing.T) {
	release := make(chan struct{})
	srv := site(t, map[string]http.HandlerFunc{"/.well-known/security.txt": func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}})
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if f, err := Fetch(ctx, srv.Client(), host(srv), agent); err != nil || f.Kind != KindUnreachable {
		t.Errorf("%+v, %v", f, err)
	}
}

func TestFetchReadsAnHTMLBodyAsIs(t *testing.T) {
	srv := site(t, map[string]http.HandlerFunc{"/.well-known/security.txt": func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<!DOCTYPE html><html><body>Not here</body></html>"))
	}})
	f, err := Fetch(context.Background(), srv.Client(), host(srv), agent)
	if err != nil || f.Kind != KindOK {
		t.Fatalf("%+v, %v", f, err)
	}
	if r := Check(host(srv), f, time.Now()); len(r.Findings) != 1 || r.Findings[0].Key != "html" || r.Findings[0].Level != LevelError {
		t.Errorf("findings %+v", r.Findings)
	}
}

func TestFetchRefusesAHostThatMakesNoAddress(t *testing.T) {
	for _, h := range []string{"", "a/b", "a b", "x@y"} {
		if _, err := Fetch(context.Background(), http.DefaultClient, h, agent); !errors.Is(err, ErrHost) {
			t.Errorf("%q: %v", h, err)
		}
	}
}
