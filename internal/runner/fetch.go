package runner

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/version"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/catenahq/scanctl/internal/cache"
)

// pyToolPython is the interpreter uv installs Python-based tools under. Pinned
// to a stable version with wheels for all tool deps, not the newest release.
const pyToolPython = "3.13"

// maxArtifactBytes bounds a single extracted file, guarding against a
// decompression bomb. Headroom over the largest real scanner binary (trivy,
// ~150MB) while still capping a malicious archive.
const maxArtifactBytes = 1 << 30 // 1 GiB

// githubDownload is the base URL release files are downloaded from.
var githubDownload = "https://github.com"

// ErrNotCached is a pinned release file the cache does not hold, when nothing
// may be downloaded.
var ErrNotCached = errors.New("offline, not in the cache")

// sha256Rx is a digest as tools.lock spells it.
var sha256Rx = regexp.MustCompile(`^[0-9a-f]{64}$`)

// cacheRoot is where fetched scanner binaries and the govulncheck installs land,
// reused across runs (on a persistent runner this means one download per pin).
func cacheRoot() string {
	return filepath.Join(cache.Root(), "tools")
}

// digestKey is the key of a release file in a tools.lock sha256 map: its path
// under releases/download/.
func digestKey(version, name string) string {
	return "v" + version + "/" + name
}

// releaseURL is where the release file with the given digestKey is downloaded.
func releaseURL(repo, key string) string {
	return githubDownload + "/" + repo + "/releases/download/" + key
}

// fetchHashed GETs src, writes the body to w and returns its sha256. It fails on
// a non-200 status. No credential goes with the request.
func fetchHashed(ctx context.Context, src string, w io.Writer) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("GET %s: %w", src, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: status %d", src, resp.StatusCode)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, h), resp.Body); err != nil {
		return "", fmt.Errorf("GET %s: %w", src, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// download streams src into a new temporary file in dir (created if needed)
// and returns its path and the sha256 of the bytes written. Fails on non-200;
// a failed download leaves no file. The caller renames or removes the file.
func download(ctx context.Context, src, dir string) (string, string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", "", err
	}
	f, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return "", "", err
	}
	sum, err := fetchHashed(ctx, src, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", "", err
	}
	return f.Name(), sum, nil
}

// retryDelay is the wait before a failed release download is tried again.
var retryDelay = 2 * time.Second

// downloadRetried is download tried once more after retryDelay when it fails:
// GitHub's release downloads answer now and then with an error status that the
// next request does not get.
func downloadRetried(ctx context.Context, src, dir string) (string, string, error) {
	tmp, sum, err := download(ctx, src, dir)
	if err == nil {
		return tmp, sum, nil
	}
	select {
	case <-ctx.Done():
		return "", "", err
	case <-time.After(retryDelay):
	}
	return download(ctx, src, dir)
}

// fileSHA256 returns the hex sha256 of the file at p.
func fileSHA256(p string) (string, error) {
	f, err := os.Open(p) // #nosec G304 -- p is under our own cache root
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// releaseFile returns the path of the release file name of tool's pinned
// release, kept at <cache>/<tool>-<version>/<name>. The file is hashed on every
// call and must match the sha256 tools.lock pins for it. A file that is absent
// or does not match is downloaded afresh into a temporary file, which replaces
// it by rename once its hash matches, so a running scanner never sees a partial
// file. A second mismatch is an error and leaves no file at the destination. A
// download that fails is tried once more (downloadRetried). Without fetch,
// nothing is downloaded: a file that is absent or does not match is
// ErrNotCached and stays as it is.
func releaseFile(ctx context.Context, tool string, e LockEntry, name string, fetch bool) (string, error) {
	if e.Repo == "" {
		return "", fmt.Errorf("%s: tools.lock pins no repo", tool)
	}
	key := digestKey(e.Version, name)
	want := e.SHA256[key]
	if !sha256Rx.MatchString(want) {
		return "", fmt.Errorf("%s: tools.lock pins no sha256 for %s; run scanctl refresh-digests", tool, key)
	}
	dest := filepath.Join(cacheRoot(), tool+"-"+e.Version, name)
	got := ""
	downloads := 2
	sum, err := fileSHA256(dest)
	if err == nil && sum == want {
		return dest, nil
	}
	if !fetch {
		return "", ErrNotCached
	}
	if err == nil {
		got = sum
		_ = os.Remove(dest)
		downloads = 1
	}
	for i := 0; i < downloads; i++ {
		tmp, sum, err := downloadRetried(ctx, releaseURL(e.Repo, key), filepath.Dir(dest))
		if err != nil {
			return "", err
		}
		if sum == want {
			if err := os.Rename(tmp, dest); err != nil {
				_ = os.Remove(tmp)
				return "", err
			}
			return dest, nil
		}
		_ = os.Remove(tmp)
		got = sum
	}
	return "", fmt.Errorf("%s %s: sha256 is %s, tools.lock pins %s", e.Repo, key, got, want)
}

// checkedOnce remembers, for the life of the process, the path ensure returned
// for a tool version, so the file is hashed and extracted once per tool per run.
// Only a success is remembered.
var (
	checkedMu   sync.Mutex
	checkedPath = map[string]string{}
)

func checkedOnce(tool string, e LockEntry, ensure func() (string, error)) (string, error) {
	key := cacheRoot() + "\x00" + tool + "\x00" + e.Version
	checkedMu.Lock()
	defer checkedMu.Unlock()
	if p, ok := checkedPath[key]; ok {
		return p, nil
	}
	p, err := ensure()
	if err == nil {
		checkedPath[key] = p
	}
	return p, err
}

// extractTarGz writes the single entry of the archive at archivePath named
// binInArchive to destBin (executable).
func extractTarGz(archivePath, binInArchive, destBin string) error {
	f, err := os.Open(archivePath) // #nosec G304 -- archivePath is under our own cache root
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("gunzip %s: %w", archivePath, err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("%s: %q not found in archive", archivePath, binInArchive)
		}
		if err != nil {
			return err
		}
		if filepath.Base(hdr.Name) != binInArchive {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(destBin), 0o750); err != nil {
			return err
		}
		// Written beside destBin and renamed over it, so a scanner running
		// the old file keeps it and never sees a partial one.
		out, err := os.CreateTemp(filepath.Dir(destBin), ".extract-*")
		if err != nil {
			return err
		}
		tmp := out.Name()
		// Bound the copy so a crafted archive cannot exhaust disk.
		n, err := io.Copy(out, io.LimitReader(tr, maxArtifactBytes+1))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err == nil && n > maxArtifactBytes {
			err = fmt.Errorf("%s: %q exceeds %d bytes", archivePath, binInArchive, maxArtifactBytes)
		}
		if err == nil {
			err = os.Chmod(tmp, 0o755) // #nosec G302 -- a scanner binary must be executable
		}
		if err == nil {
			err = os.Rename(tmp, destBin)
		}
		if err != nil {
			_ = os.Remove(tmp)
		}
		return err
	}
}

// goInstall runs `go install <module>/<cmdSubpath>@v<version>` into a GOBIN
// under the cache and returns the resulting binary path. Used for govulncheck,
// which ships as a Go command rather than a release asset.
//
// It builds with the toolchain the scanned module at root selects. govulncheck
// type-checks the module's sources with the go/types of the toolchain that
// compiled it, so one built by an older toolchain cannot load code using newer
// language features. `go install pkg@version` runs outside any module and would use
// whatever go is on PATH, hence GOTOOLCHAIN. `go install` names the output
// after the command (base of cmdSubpath), so the tool version and toolchain
// are carried by the GOBIN directory, not the filename.
func goInstall(ctx context.Context, module, cmdSubpath, version, root string) (string, error) {
	toolchain, err := moduleToolchain(ctx, root)
	if err != nil {
		return "", err
	}
	binName := path.Base(cmdSubpath)
	gobin := filepath.Join(cacheRoot(), binName+"-"+version+"-"+toolchain)
	dest := filepath.Join(gobin, binName)
	if fi, err := os.Stat(dest); err == nil && !fi.IsDir() {
		return dest, nil
	}
	if err := os.MkdirAll(gobin, 0o750); err != nil {
		return "", err
	}
	pkg := fmt.Sprintf("%s/%s@v%s", module, cmdSubpath, version)
	// #nosec G204 -- pkg is built from the pinned tools.lock (module + version), not user input
	cmd := exec.CommandContext(ctx, "go", "install", pkg)
	cmd.Env = append(os.Environ(), "GOBIN="+gobin, "GOTOOLCHAIN="+toolchain)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("go install %s: %w\n%s", pkg, err, out)
	}
	return dest, nil
}

// moduleToolchain is the Go toolchain the module at root selects (its go.mod
// toolchain line under GOTOOLCHAIN=auto), e.g. "go1.27.1". It sets
// GOTOOLCHAIN=auto itself: a runner may export GOTOOLCHAIN=local (setup-go
// does), under which go reports the version of whichever go comes first on
// PATH and skips the toolchain line.
func moduleToolchain(ctx context.Context, root string) (string, error) {
	// #nosec G204 -- fixed go subcommand; root is the scan target path
	cmd := exec.CommandContext(ctx, "go", "-C", root, "env", "GOVERSION")
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=auto")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("go env GOVERSION in %s: %w", root, err)
	}
	v := strings.TrimSpace(string(out))
	if !goVersionRx.MatchString(v) {
		return "", fmt.Errorf("go env GOVERSION in %s: unexpected %q", root, v)
	}
	return v, nil
}

// graderModfile makes govulncheck load the module's packages at the language
// version of built, the toolchain that builds it, when the module's go line is
// older: go packages type-checks the standard library at the module's language
// version, which rejects the newer standard library of the toolchain. It writes
// a copy of the module's go.mod with its go line raised to built (and its
// go.sum) beside out, and returns the GOFLAGS entry that selects it and a
// function that removes the copy. When no raise is needed it returns "".
func graderModfile(ctx context.Context, root, built, out string) (string, func()) {
	goOut := func(args ...string) string {
		// #nosec G204 -- fixed go subcommands; root is the scan target path
		cmd := exec.CommandContext(ctx, "go", append([]string{"-C", root}, args...)...)
		cmd.Env = append(os.Environ(), "GOTOOLCHAIN=auto")
		b, err := cmd.Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	line := "go" + goOut("list", "-m", "-f", "{{.GoVersion}}")
	if !goVersionRx.MatchString(line) || strings.Count(line, ".") < 2 || version.Compare(line, built) >= 0 {
		return "", nil
	}
	gomod := goOut("env", "GOMOD")
	if gomod == "" || gomod == os.DevNull {
		return "", nil
	}
	src, err := os.ReadFile(gomod) // #nosec G304 -- the scanned module's own go.mod
	if err != nil {
		return "", nil
	}
	mod, sum := out+".mod", out+".sum"
	cleanup := func() { _ = os.Remove(mod); _ = os.Remove(sum) }
	raised := goLineRx.ReplaceAll(src, []byte("go "+strings.TrimPrefix(built, "go")))
	if err := os.WriteFile(mod, raised, 0o600); err != nil { // #nosec G703 -- mod is beside our own CreateTemp file
		cleanup()
		return "", nil
	}
	if gs, err := os.ReadFile(strings.TrimSuffix(gomod, ".mod") + ".sum"); err == nil { // #nosec G304 -- the module's own go.sum
		if err := os.WriteFile(sum, gs, 0o600); err != nil { // #nosec G703 -- sum is beside our own CreateTemp file
			cleanup()
			return "", nil
		}
	}
	return "GOFLAGS=-modfile=" + mod, cleanup
}

// goLineRx is the go directive of a go.mod.
var goLineRx = regexp.MustCompile(`(?m)^go[ \t]+\S+`)

// goVersionRx is a released toolchain name, which GOTOOLCHAIN accepts and a
// cache directory name can carry.
var goVersionRx = regexp.MustCompile(`^go[0-9]+(\.[0-9]+)*(rc[0-9]+)?$`)

// pyInstall installs a pinned PyPI tool with `uv tool install pkg==version` into
// a per-version cache dir and returns the resolved entry-point path. uv is a
// runner prerequisite (the same uv that backs `uvx` in the existing per-repo
// workflows). The tool venv (UV_TOOL_DIR) and its console scripts
// (UV_TOOL_BIN_DIR) are isolated per pin so binName is stable across versions;
// the version is carried by the directory, like goInstall.
func pyInstall(ctx context.Context, pkg, version, binName string) (string, error) {
	toolDir := filepath.Join(cacheRoot(), pkg+"-"+version)
	binDir := filepath.Join(toolDir, "bin")
	dest := filepath.Join(binDir, binName)
	if fi, err := os.Stat(dest); err == nil && !fi.IsDir() {
		return dest, nil
	}
	if err := os.MkdirAll(binDir, 0o750); err != nil {
		return "", err
	}
	spec := pkg + "==" + version
	// Pin the interpreter: the newest CPython often lacks wheels for a tool's
	// native deps (e.g. guarddog -> pygit2 has no cp314 wheel and its source
	// build fails), which would break the install on a runner defaulting to the
	// latest Python. uv fetches this version on demand.
	// #nosec G204 -- spec is built from the pinned tools.lock (pkg + version), not user input
	cmd := exec.CommandContext(ctx, "uv", "tool", "install", "--force", "--python", pyToolPython, spec)
	cmd.Env = append(os.Environ(), "UV_TOOL_DIR="+toolDir, "UV_TOOL_BIN_DIR="+binDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("uv tool install %s: %w\n%s", spec, err, out)
	}
	return dest, nil
}
