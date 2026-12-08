package pinline

import (
	"context"
	"fmt"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Registry reads what a run with no change to grade needs from a container
// registry: the tags of a repository, and when the image a ref names was
// created.
type Registry interface {
	Tags(ctx context.Context, repo string) ([]string, error)
	Created(ctx context.Context, ref string) (time.Time, error)
}

// Remote is the Registry of the real registries. It authenticates with the
// default keychain (docker's config, credential helpers), reads the
// linux/amd64 image of an index, and retries a failed call once. A listing
// whose pagination fails part way is an error, never a shorter list.
type Remote struct{}

func options(ctx context.Context) []remote.Option {
	return []remote.Option{
		remote.WithContext(ctx),
		remote.WithAuthFromKeychain(authn.DefaultKeychain),
		remote.WithPlatform(v1.Platform{OS: "linux", Architecture: "amd64"}),
	}
}

// Tags lists every tag of repo.
func (Remote) Tags(ctx context.Context, repo string) ([]string, error) {
	r, err := name.NewRepository(repo)
	if err != nil {
		return nil, err
	}
	var tags []string
	err = retry(func() error {
		var err error
		tags, err = remote.List(r, options(ctx)...)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list tags of %s: %w", repo, err)
	}
	return tags, nil
}

// Created reads the creation time from the image config of ref.
func (Remote) Created(ctx context.Context, ref string) (time.Time, error) {
	r, err := name.ParseReference(ref)
	if err != nil {
		return time.Time{}, err
	}
	var created time.Time
	err = retry(func() error {
		img, err := remote.Image(r, options(ctx)...)
		if err != nil {
			return err
		}
		cfg, err := img.ConfigFile()
		if err != nil {
			return err
		}
		created = cfg.Created.Time
		return nil
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("read the config of %s: %w", ref, err)
	}
	return created, nil
}

// retry calls f, and once more when it fails.
func retry(f func() error) error {
	if err := f(); err == nil {
		return nil
	}
	return f()
}
