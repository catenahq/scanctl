// SPDX-License-Identifier: Apache-2.0

// Package cache names the directory scanctl keeps downloads in: scanner tools, scanner databases and feeds.
package cache

import (
	"os"
	"path/filepath"
)

// Root is $SCANCTL_CACHE, or scanctl under the user cache directory (the temp directory when there is none).
func Root() string {
	if d := os.Getenv("SCANCTL_CACHE"); d != "" {
		return d
	}
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		base = filepath.Join(os.TempDir(), "scanctl-cache")
	}
	return filepath.Join(base, "scanctl")
}
