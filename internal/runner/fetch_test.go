package runner

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/catenahq/scanctl/internal/detect"
)

// digestOf is the hex sha256 of a release file's bytes, as tools.lock spells it.
func digestOf(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// tarGz is a gzipped tar holding one executable file.
func tarGz(t *testing.T, name, body string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// fakeDownloads serves the release files of v1.0.0 of o/r.
type fakeDownloads struct {
	auth      string // Authorization header of the last download
	downloads int
	failures  int // requests for a held file answered 502 before it is served
}

// serveDownloads points the runner at a fake GitHub holding the files in files
// (name -> bytes at the download URL) and the platform at linux amd64. The cache
// is a fresh directory and a token is set, which no download may carry.
func serveDownloads(t *testing.T, files map[string]string) *fakeDownloads {
	t.Helper()
	fd := &fakeDownloads{}
	const prefix = "/o/r/releases/download/v1.0.0/"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[strings.TrimPrefix(r.URL.Path, prefix)]
		if !strings.HasPrefix(r.URL.Path, prefix) || !ok {
			http.NotFound(w, r)
			return
		}
		if fd.failures > 0 {
			fd.failures--
			http.Error(w, "unavailable", http.StatusBadGateway)
			return
		}
		fd.downloads++
		fd.auth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	savedURL, savedOS, savedArch, savedDelay := githubDownload, hostOS, hostArch, retryDelay
	githubDownload, hostOS, hostArch, retryDelay = srv.URL, "linux", "amd64", 0
	t.Cleanup(func() { githubDownload, hostOS, hostArch, retryDelay = savedURL, savedOS, savedArch, savedDelay })
	t.Setenv("SCANCTL_CACHE", t.TempDir())
	t.Setenv("GH_TOKEN", "tok")
	t.Setenv("GITHUB_TOKEN", "tok")
	return fd
}

// entryFor pins the files of v1.0.0 of o/r by the digests of their bytes.
func entryFor(files map[string]string) LockEntry {
	e := LockEntry{Repo: "o/r", Version: "1.0.0", SHA256: map[string]string{}}
	for name, body := range files {
		e.SHA256[digestKey("1.0.0", name)] = digestOf(body)
	}
	return e
}

// withReleaseTools replaces the release registry for the test.
func withReleaseTools(t *testing.T, tools map[string]releaseTool) {
	t.Helper()
	saved := releaseTools
	releaseTools = tools
	t.Cleanup(func() { releaseTools = saved })
}

// sameFile is the asset func of a scanner whose one release file serves every
// platform.
func sameFile(name string) func(version, goos, goarch string) string {
	return func(string, string, string) string { return name }
}

func TestAReleaseFileThatMatchesItsPinIsUsed(t *testing.T) {
	files := map[string]string{"scan": "binary"}
	fd := serveDownloads(t, files)
	cached := filepath.Join(cacheRoot(), "scan-1.0.0", "scan")
	writeFile(t, filepath.Dir(cached), "scan", "binary")

	got, err := releaseFile(context.Background(), "scan", entryFor(files), "scan", true)
	if err != nil {
		t.Fatal(err)
	}
	if got != cached || fd.downloads != 0 {
		t.Errorf("releaseFile = %q with %d download(s), want the cached file and none", got, fd.downloads)
	}
}

func TestAChangedCachedFileIsDownloadedAgain(t *testing.T) {
	files := map[string]string{"scan": "binary"}
	fd := serveDownloads(t, files)
	cached := filepath.Join(cacheRoot(), "scan-1.0.0", "scan")
	writeFile(t, filepath.Dir(cached), "scan", "swapped")

	got, err := releaseFile(context.Background(), "scan", entryFor(files), "scan", true)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(got) // #nosec G304 -- path is under the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "binary" || fd.downloads != 1 {
		t.Errorf("file = %q after %d download(s), want the pinned bytes after one", body, fd.downloads)
	}
}

func TestAFileThatNeverMatchesIsAnErrorAndIsDeleted(t *testing.T) {
	fd := serveDownloads(t, map[string]string{"scan": "doctored"})
	entry := entryFor(map[string]string{"scan": "binary"})

	_, err := releaseFile(context.Background(), "scan", entry, "scan", true)
	if err == nil || !strings.Contains(err.Error(), "tools.lock pins "+digestOf("binary")) {
		t.Fatalf("a file that does not match its pin was accepted, or the error is vague: %v", err)
	}
	if fd.downloads != 2 {
		t.Errorf("downloads = %d, want 2", fd.downloads)
	}
	requireOnlyFiles(t, filepath.Join(cacheRoot(), "scan-1.0.0"))
}

// A failed check never touches the destination: the doctored download is
// removed from its temporary name, and the file already there is the one that
// failed its own check.
func TestAFailedDownloadLeavesNoPartialFileAtTheDestination(t *testing.T) {
	serveDownloads(t, map[string]string{"scan": "doctored"})
	dir := filepath.Join(cacheRoot(), "scan-1.0.0")
	writeFile(t, dir, "scan", "swapped")

	if _, err := releaseFile(context.Background(), "scan", entryFor(map[string]string{"scan": "binary"}), "scan", true); err == nil {
		t.Fatal("a file that does not match its pin was accepted")
	}
	requireOnlyFiles(t, dir)
}

func TestAFileWithoutAPinnedDigestIsAnErrorAndNothingIsDownloaded(t *testing.T) {
	files := map[string]string{"scan": "binary"}
	fd := serveDownloads(t, files)
	missing := LockEntry{Repo: "o/r", Version: "1.0.0"}
	malformed := LockEntry{Repo: "o/r", Version: "1.0.0", SHA256: map[string]string{"v1.0.0/scan": "sha256:" + digestOf("binary")}}
	otherVersion := LockEntry{Repo: "o/r", Version: "1.0.0", SHA256: map[string]string{"v0.9.0/scan": digestOf("binary")}}

	for name, entry := range map[string]LockEntry{"no digests": missing, "malformed": malformed, "older version": otherVersion} {
		_, err := releaseFile(context.Background(), "scan", entry, "scan", true)
		if err == nil || !strings.Contains(err.Error(), "refresh-digests") {
			t.Errorf("%s: error = %v, want a refusal that names scanctl refresh-digests", name, err)
		}
	}
	if fd.downloads != 0 {
		t.Errorf("downloaded %d time(s) a file nothing could check", fd.downloads)
	}
}

func TestAFileTheReleaseDoesNotHoldIsAnErrorNamingTheURL(t *testing.T) {
	serveDownloads(t, map[string]string{"other": "x"})
	_, err := releaseFile(context.Background(), "scan", entryFor(map[string]string{"scan": "binary"}), "scan", true)
	if err == nil || !strings.Contains(err.Error(), "/o/r/releases/download/v1.0.0/scan: status 404") {
		t.Fatalf("error = %v, want the download URL and its status", err)
	}
}

func TestAFailedDownloadIsTriedOnceMore(t *testing.T) {
	files := map[string]string{"scan": "binary"}
	fd := serveDownloads(t, files)
	fd.failures = 1

	got, err := releaseFile(context.Background(), "scan", entryFor(files), "scan", true)
	if err != nil {
		t.Fatalf("a download that failed once was not tried again: %v", err)
	}
	if fd.downloads != 1 || got != filepath.Join(cacheRoot(), "scan-1.0.0", "scan") {
		t.Errorf("releaseFile = %q after %d download(s), want the cached file after one", got, fd.downloads)
	}
}

func TestADownloadThatFailsTwiceIsAnErrorAndLeavesNoFile(t *testing.T) {
	fd := serveDownloads(t, map[string]string{"scan": "binary"})
	fd.failures = 2

	_, err := releaseFile(context.Background(), "scan", entryFor(map[string]string{"scan": "binary"}), "scan", true)
	if err == nil || !strings.Contains(err.Error(), "status 502") {
		t.Fatalf("error = %v, want the second failure's status", err)
	}
	requireOnlyFiles(t, filepath.Join(cacheRoot(), "scan-1.0.0"))
}

func TestAPinWithoutARepoIsAnError(t *testing.T) {
	fd := serveDownloads(t, nil)
	entry := entryFor(map[string]string{"scan": "binary"})
	entry.Repo = ""
	if _, err := releaseFile(context.Background(), "scan", entry, "scan", true); err == nil {
		t.Fatal("a tool pinned without a repo was fetched")
	}
	if fd.downloads != 0 {
		t.Errorf("downloads = %d, want 0", fd.downloads)
	}
}

func TestADownloadCarriesNoToken(t *testing.T) {
	files := map[string]string{"scan": "binary"}
	fd := serveDownloads(t, files)
	if _, err := releaseFile(context.Background(), "scan", entryFor(files), "scan", true); err != nil {
		t.Fatal(err)
	}
	if fd.downloads != 1 || fd.auth != "" {
		t.Errorf("%d download(s) with Authorization %q, want one with none", fd.downloads, fd.auth)
	}
}

func TestOfflineOnlyACachedFileThatMatchesItsPinIsUsed(t *testing.T) {
	files := map[string]string{"scan": "binary"}
	fd := serveDownloads(t, files)
	withReleaseTools(t, map[string]releaseTool{"scan": {asset: sameFile("scan")}})
	lock := Lock{Tools: map[string]LockEntry{"scan": entryFor(files)}}
	dir := filepath.Join(cacheRoot(), "scan-1.0.0")

	if _, err := ReleaseBin(context.Background(), lock, "scan", true); !errors.Is(err, ErrNotCached) || err.Error() != "offline, not in the cache" {
		t.Errorf("absent: error = %v, want ErrNotCached", err)
	}
	writeFile(t, dir, "scan", "swapped")
	if _, err := ReleaseBin(context.Background(), lock, "scan", true); !errors.Is(err, ErrNotCached) {
		t.Errorf("mismatched: error = %v, want ErrNotCached", err)
	}
	requireOnlyFiles(t, dir, "scan")
	writeFile(t, dir, "scan", "binary")
	if bin, err := ReleaseBin(context.Background(), lock, "scan", true); err != nil || bin != filepath.Join(dir, "scan") {
		t.Errorf("cached: %q, %v", bin, err)
	}
	if fd.downloads != 0 {
		t.Errorf("%d download(s) offline", fd.downloads)
	}
}

// The binary inside a verified archive is extracted afresh over whatever sits
// at its path, through a temporary file that is renamed into place.
func TestAnArchiveBinaryIsExtractedAfreshAfterTheCheck(t *testing.T) {
	archive := tarGz(t, "scan", "real binary")
	files := map[string]string{"scan.tar.gz": archive}
	serveDownloads(t, files)
	withReleaseTools(t, map[string]releaseTool{"scan": {asset: sameFile("scan.tar.gz"), bin: "scan"}})
	swapped := filepath.Join(cacheRoot(), "scan-1.0.0", "linux-amd64", "scan")
	writeFile(t, filepath.Dir(swapped), "scan", "swapped binary")

	bin, err := releaseEnsure("scan")(context.Background(), entryFor(files), "")
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(bin) // #nosec G304 -- path is under the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "real binary" {
		t.Errorf("binary = %q, want the archive's", body)
	}
	requireOnlyFiles(t, filepath.Dir(bin), "scan")
	requireOnlyFiles(t, filepath.Dir(filepath.Dir(bin)), "linux-amd64", "scan.tar.gz")
}

// Two platforms sharing one cache extract the same archive name to two paths,
// so neither overwrites the other's binary.
func TestPlatformsSharingACacheExtractToTheirOwnPaths(t *testing.T) {
	files := map[string]string{"scan.tar.gz": tarGz(t, "scan", "binary")}
	serveDownloads(t, files)
	withReleaseTools(t, map[string]releaseTool{"scan": {asset: sameFile("scan.tar.gz"), bin: "scan"}})
	paths := map[string]bool{}
	for _, c := range [][2]string{{"linux", "amd64"}, {"linux", "arm64"}} {
		hostOS, hostArch = c[0], c[1]
		checkedMu.Lock()
		clear(checkedPath)
		checkedMu.Unlock()
		bin, err := releaseEnsure("scan")(context.Background(), entryFor(files), "")
		if err != nil {
			t.Fatal(err)
		}
		paths[bin] = true
	}
	if len(paths) != 2 {
		t.Errorf("paths = %v, want one per platform", paths)
	}
}

// requireOnlyFiles fails when dir holds anything but the named files: a
// temporary file left behind would show here.
func requireOnlyFiles(t *testing.T, dir string, names ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	slices.Sort(got)
	slices.Sort(names)
	if !slices.Equal(got, names) {
		t.Errorf("%s holds %v, want %v", dir, got, names)
	}
}

// One hash, one download and one extraction per tool per process: a later call
// reuses the checked path.
func TestAToolIsCheckedOncePerProcess(t *testing.T) {
	archive := tarGz(t, "scan", "real binary")
	files := map[string]string{"scan.tar.gz": archive}
	fd := serveDownloads(t, files)
	withReleaseTools(t, map[string]releaseTool{"scan": {asset: sameFile("scan.tar.gz"), bin: "scan"}})
	ensure := releaseEnsure("scan")

	first, err := ensure(context.Background(), entryFor(files), "")
	if err != nil {
		t.Fatal(err)
	}
	// A second call would hash and extract again; it would put the archive's
	// bytes back over this.
	writeFile(t, filepath.Dir(first), "scan", "changed after the check")
	second, err := ensure(context.Background(), entryFor(files), "")
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(second) // #nosec G304 -- path is under the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	if second != first || fd.downloads != 1 || string(body) != "changed after the check" {
		t.Errorf("second call: path %q (first %q), %d download(s), file %q; want the reused path after one download",
			second, first, fd.downloads, body)
	}
}

func TestAFailedCheckIsNotRemembered(t *testing.T) {
	fd := serveDownloads(t, map[string]string{"scan_linux": "doctored"})
	withReleaseTools(t, map[string]releaseTool{"scan": {asset: sameFile("scan_linux")}})
	ensure := releaseEnsure("scan")
	entry := entryFor(map[string]string{"scan_linux": "binary"})

	for i := 0; i < 2; i++ {
		if _, err := ensure(context.Background(), entry, ""); err == nil {
			t.Fatal("a doctored file was accepted")
		}
	}
	if fd.downloads != 4 {
		t.Errorf("downloads = %d, want the failure tried again (4 over two calls)", fd.downloads)
	}
}

func TestAPlainBinaryIsCheckedAndExecutable(t *testing.T) {
	files := map[string]string{"scan_linux": "binary"}
	serveDownloads(t, files)
	withReleaseTools(t, map[string]releaseTool{"scan": {asset: sameFile("scan_linux")}})

	bin, err := releaseEnsure("scan")(context.Background(), entryFor(files), "")
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(bin)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o100 == 0 {
		t.Errorf("mode = %v, want executable", fi.Mode())
	}
}

func TestReleaseScannersAreFetchedForEachPinnedPlatform(t *testing.T) {
	files := map[string]string{
		"scan_linux_amd64": "linux amd64", "scan_linux_arm64": "linux arm64",
		"scan_darwin_amd64": "darwin amd64", "scan_darwin_arm64": "darwin arm64",
	}
	serveDownloads(t, files)
	withReleaseTools(t, map[string]releaseTool{"scan": {asset: func(_, goos, goarch string) string {
		return "scan_" + goos + "_" + goarch
	}}})

	for _, c := range releasePlatforms {
		hostOS, hostArch = c[0], c[1]
		t.Setenv("SCANCTL_CACHE", t.TempDir()) // the check is remembered per cache, not per platform
		bin, err := releaseEnsure("scan")(context.Background(), entryFor(files), "")
		if err != nil {
			t.Fatalf("%s/%s: %v", c[0], c[1], err)
		}
		if body := readFile(t, bin); body != c[0]+" "+c[1] {
			t.Errorf("%s/%s: binary = %q, want the file of that platform", c[0], c[1], body)
		}
	}
}

func TestEveryReleaseToolNamesAFileForEachPinnedPlatform(t *testing.T) {
	for tool, rt := range releaseTools {
		seen := map[string]string{}
		for _, p := range releasePlatforms {
			name := rt.asset("1.2.3", p[0], p[1])
			if name == "" || strings.Contains(name, "%s") {
				t.Errorf("%s %s/%s: file name %q", tool, p[0], p[1], name)
			}
			if other, dup := seen[name]; dup {
				t.Errorf("%s: %s/%s and %s name the same file %q", tool, p[0], p[1], other, name)
			}
			seen[name] = p[0] + "/" + p[1]
		}
	}
}

func TestReleaseScannersAreRefusedOnAnyOtherPlatform(t *testing.T) {
	files := map[string]string{"scan_linux_amd64": "binary"}
	fd := serveDownloads(t, files)
	withReleaseTools(t, map[string]releaseTool{"scan": {asset: platformFiles(map[string]string{"linux/amd64": "scan_linux_amd64"})}})

	for _, c := range []struct{ os, arch string }{{"windows", "amd64"}, {"windows", "arm64"}, {"linux", "386"}, {"freebsd", "amd64"}} {
		hostOS, hostArch = c.os, c.arch
		_, err := releaseEnsure("scan")(context.Background(), entryFor(files), "")
		if err == nil || !strings.Contains(err.Error(), "linux and darwin") || !strings.Contains(err.Error(), c.os+"/"+c.arch) {
			t.Errorf("%s/%s: error = %v, want it to name the pinned platforms and the host", c.os, c.arch, err)
		}
	}
	if fd.downloads != 0 {
		t.Errorf("downloads = %d, want 0", fd.downloads)
	}
}

// goModule writes a minimal module at a temp root and returns the root and the
// toolchain it selects.
func goModule(t *testing.T) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go not on PATH")
	}
	root := t.TempDir()
	writeFile(t, root, "go.mod", "module example.com/m\n\ngo 1.21\n")
	out, err := exec.Command("go", "-C", root, "env", "GOVERSION").Output()
	if err != nil {
		t.Fatal(err)
	}
	return root, strings.TrimSpace(string(out))
}

func TestModuleToolchainIsTheOneTheScannedModuleSelects(t *testing.T) {
	root, want := goModule(t)
	got, err := moduleToolchain(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("moduleToolchain = %q, want %q", got, want)
	}
}

// A govulncheck built by one toolchain is never reused for a module that
// selects another: the toolchain is part of the cache path.
func TestGoInstallIsCachedPerToolchain(t *testing.T) {
	root, toolchain := goModule(t)
	t.Setenv("SCANCTL_CACHE", t.TempDir())
	cached := filepath.Join(cacheRoot(), "govulncheck-1.8.0-"+toolchain, "govulncheck")
	writeFile(t, filepath.Dir(cached), "govulncheck", "")

	got, err := goInstall(context.Background(), "golang.org/x/vuln", "cmd/govulncheck", "1.8.0", root)
	if err != nil {
		t.Fatal(err)
	}
	if got != cached {
		t.Errorf("goInstall = %q, want the cached build for %s at %q", got, toolchain, cached)
	}
}

// govulncheck runs under the toolchain that built it, so the standard library
// it grades is that toolchain's, whatever go comes first on PATH.
func TestGovulncheckRunsUnderTheToolchainThatBuiltIt(t *testing.T) {
	var gv toolDef
	for _, td := range registry {
		if td.name == "govulncheck" {
			gv = td
		}
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env := gv.invoke(bin, t.TempDir(), "out.sarif", detect.Result{}).env
	if want := "GOTOOLCHAIN=" + runtime.Version(); !slices.Contains(env, want) {
		t.Errorf("govulncheck env = %v, want %q", env, want)
	}
}

// A module whose go line is older than the toolchain is loaded through a copy
// of its go.mod with the go line raised; otherwise nothing is copied.
func TestGraderModfileRaisesAnOlderGoLine(t *testing.T) {
	_, built := goModule(t)
	cases := []struct {
		name, gomod string
		raised      bool
	}{
		{"split", "module example.com/m\n\ngo 1.21.0\n\ntoolchain " + built + "\n", true},
		{"no patch in go line", "module example.com/m\n\ngo 1.21\n", false},
		{"same", "module example.com/m\n\ngo " + strings.TrimPrefix(built, "go") + "\n", false},
	}
	for _, c := range cases {
		root := t.TempDir()
		writeFile(t, root, "go.mod", c.gomod)
		out := filepath.Join(t.TempDir(), "out.sarif")
		flags, cleanup := graderModfile(context.Background(), root, built, out)
		if (flags != "") != c.raised {
			t.Errorf("%s: flags = %q, want raised %v", c.name, flags, c.raised)
			continue
		}
		if !c.raised {
			continue
		}
		if want := "GOFLAGS=-modfile=" + out + ".mod"; flags != want {
			t.Errorf("%s: flags = %q, want %q", c.name, flags, want)
		}
		b, err := os.ReadFile(out + ".mod")
		if err != nil {
			t.Fatal(err)
		}
		if want := "go " + strings.TrimPrefix(built, "go") + "\n"; !strings.Contains(string(b), want) {
			t.Errorf("%s: copy %q lacks %q", c.name, b, want)
		}
		cleanup()
		if _, err := os.Stat(out + ".mod"); err == nil {
			t.Errorf("%s: cleanup left the copy", c.name)
		}
	}
}

func TestGoVersionNamesOnlyReleasedToolchains(t *testing.T) {
	for _, v := range []string{"go1.27.1", "go1.21", "go1.28rc1"} {
		if !goVersionRx.MatchString(v) {
			t.Errorf("%q rejected", v)
		}
	}
	for _, v := range []string{"devel go1.28-abc", "go1.27.1 linux/amd64", "../x", ""} {
		if goVersionRx.MatchString(v) {
			t.Errorf("%q accepted", v)
		}
	}
}
