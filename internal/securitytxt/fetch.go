// SPDX-License-Identifier: Apache-2.0

// Package securitytxt reads a domain's /.well-known/security.txt and checks it against RFC 9116.
package securitytxt

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

// The kinds of a fetch.
const (
	// KindOK: the server answered 200 OK; the body was read.
	KindOK = "ok"
	// KindNotFound: the server answered something other than 200 OK.
	KindNotFound = "not_found"
	// KindUnreachable: no answer: the name does not resolve to an address the client may reach, the connection or the
	// redirects failed, or the server was too slow.
	KindUnreachable = "unreachable"
)

const (
	// Timeout bounds a fetch, redirects and body included.
	Timeout = 15 * time.Second
	// MaxBody is the most bytes of the file that are read.
	MaxBody = 64 << 10
	// MaxURL is the most bytes of the final address that are kept.
	MaxURL = 500
)

// ErrHost is a host that makes no request address.
var ErrHost = errors.New("securitytxt: the host makes no address")

// errRedirect is a redirect away from https.
var errRedirect = errors.New("securitytxt: a redirect away from https")

// Fetched is what a fetch found: its kind, the address it ended at after redirects (cut at MaxURL bytes), and, for
// KindOK, the Content-Type and the first MaxBody bytes of the body; Truncated is set when the body was longer.
type Fetched struct {
	Kind        string
	URL         string
	ContentType string
	Body        []byte
	Truncated   bool
}

// Fetch reads https://<host>/.well-known/security.txt with the client given, which decides which addresses may be
// reached. It follows only the redirects the client follows, which are HTTP header
// redirects, and none that leaves https. It stops after Timeout and reads at most MaxBody bytes. Only a host that makes
// no request address is an error (ErrHost); every other failure is a kind.
func Fetch(ctx context.Context, client *http.Client, host, userAgent string) (Fetched, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/.well-known/security.txt", nil)
	if err != nil || host == "" || req.URL.Host != host {
		return Fetched{}, ErrHost
	}
	req.Header.Set("User-Agent", userAgent)
	c := *client
	next := client.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errRedirect
		}
		if next != nil {
			return next(req, via)
		}
		if len(via) >= 10 {
			return errors.New("securitytxt: stopped after 10 redirects")
		}
		return nil
	}
	resp, err := c.Do(req)
	if err != nil {
		return Fetched{Kind: KindUnreachable}, nil
	}
	defer resp.Body.Close()
	f := Fetched{URL: resp.Request.URL.String()}
	if len(f.URL) > MaxURL {
		f.URL = f.URL[:MaxURL]
	}
	if resp.StatusCode != http.StatusOK {
		f.Kind = KindNotFound
		return f, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		f.Kind = KindUnreachable
		return f, nil
	}
	if len(body) > MaxBody {
		body, f.Truncated = body[:MaxBody], true
	}
	f.Kind, f.ContentType, f.Body = KindOK, resp.Header.Get("Content-Type"), body
	return f, nil
}
