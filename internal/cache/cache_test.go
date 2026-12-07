// SPDX-License-Identifier: Apache-2.0

package cache

import (
	"path/filepath"
	"testing"
)

func TestRootFollowsEnvironment(t *testing.T) {
	t.Setenv("SCANCTL_CACHE", "/x/cache")
	if got := Root(); got != "/x/cache" {
		t.Errorf("Root() = %q", got)
	}
	t.Setenv("SCANCTL_CACHE", "")
	t.Setenv("XDG_CACHE_HOME", "/y")
	t.Setenv("HOME", "/h")
	if got := Root(); got != filepath.Join("/y", "scanctl") && got != filepath.Join("/h", "Library", "Caches", "scanctl") {
		t.Errorf("Root() = %q", got)
	}
}
