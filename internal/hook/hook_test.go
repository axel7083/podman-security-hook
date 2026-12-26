package hook

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/axel7083/podman-security-hook/internal/config"
	"github.com/axel7083/podman-security-hook/internal/podmanenv"
	"github.com/axel7083/podman-security-hook/internal/scanner"
)

const (
	layer  = "0a201b6016328f7703782fc4959d72752cb25e365ae55e8b47570ecce4fdba7c"
	ctrID  = "23485fa6fc9f902ea782a29b6d575adcf201293cdaefb5bcb55ca13fd3753603"
	imgID  = "320994c3b997e2ec6433f717f153e108023c5bec8fefa8d76b83451d16d05ea8"
	grypID = "1111111111111111111111111111111111111111111111111111111111111111"
)

// fixture is a fake containers/storage graph root with one container and a DB volume.
type fixture struct {
	root     string
	rootPath string
	scans    int
	result   *scanner.Result
	scanErr  error
	stdout   bytes.Buffer
	stderr   bytes.Buffer
	tty      bytes.Buffer
	cfg      config.Config
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{root: t.TempDir(), cfg: config.Default()}
	f.rootPath = filepath.Join(f.root, "overlay", layer, "merged")
	write := func(rel, content string) {
		p := filepath.Join(f.root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("overlay-containers/volatile-containers.json",
		`[{"id":"`+ctrID+`","image":"`+imgID+`","layer":"`+layer+`","metadata":"{\"image-name\":\"docker.io/library/alpine:latest\"}"}]`)
	write("overlay-images/images.json",
		`[{"id":"`+imgID+`","names":["docker.io/library/alpine:latest"]},{"id":"`+grypID+`","names":["`+config.DefaultScannerImage+`"]}]`)
	f.setDB("xxh64:one")
	f.result = &scanner.Result{Findings: []scanner.Finding{{ID: "CVE-2026-1", Score: 9.1, Package: "zlib", FixState: "fixed", FixVersions: []string{"2"}}}}
	return f
}

func (f *fixture) setDB(digest string) {
	p := filepath.Join(f.root, "volumes", f.cfg.DBVolume, "_data", "6")
	os.MkdirAll(p, 0o755)
	os.WriteFile(filepath.Join(p, "import.json"), []byte(`{"digest":"`+digest+`"}`), 0o644)
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

func (f *fixture) hook() *Hook {
	f.stdout.Reset()
	f.stderr.Reset()
	f.tty.Reset()
	return &Hook{
		Config: f.cfg,
		Stdout: &f.stdout,
		Stderr: &f.stderr,
		Getwd:  func() (string, error) { return filepath.Join(f.root, "overlay-containers", ctrID, "userdata"), nil },
		Now:    time.Now,
		Ident:  func() podmanenv.Identity { return podmanenv.Identity{} },
		Scan: func(_ context.Context, o scanner.Options) (*scanner.Result, error) {
			f.scans++
			if o.RootPath != f.rootPath {
				return nil, errors.New("wrong root path " + o.RootPath)
			}
			return f.result, f.scanErr
		},
		CallerOutput: func() (io.WriteCloser, error) { return nopCloser{&f.tty}, nil },
	}
}

func (f *fixture) spec(annotations, args string) []byte {
	// Unusual formatting on purpose: the output must be the input bytes, not a re-encoding.
	return []byte(`{ "ociVersion":"1.2.0", "process":{"args":[` + args + `]},` +
		` "root":{"path":"` + f.rootPath + `"}, "annotations":{` + annotations + `} }` + "\n")
}

func TestPassEchoesSpecExactly(t *testing.T) {
	f := newFixture(t)
	f.cfg.Threshold = 9.5
	in := f.spec(``, `"sh"`)
	if err := f.hook().Run(bytes.NewReader(in)); err != nil {
		t.Fatalf("Run: %v (stderr: %s)", err, f.stderr.String())
	}
	if !bytes.Equal(f.stdout.Bytes(), in) {
		t.Errorf("stdout differs from stdin:\n%s\n%s", f.stdout.Bytes(), in)
	}
}

func TestBlockReportsAndCaches(t *testing.T) {
	f := newFixture(t)
	in := f.spec(``, `"sh"`)

	err := f.hook().Run(bytes.NewReader(in))
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", err)
	}
	if f.stdout.Len() != 0 {
		t.Error("blocked container must not get a spec on stdout")
	}
	for _, w := range []*bytes.Buffer{&f.stderr, &f.tty} {
		if !strings.Contains(w.String(), "CVE-2026-1") || !strings.Contains(w.String(), "alpine") {
			t.Errorf("verdict missing from output: %q", w.String())
		}
		fix, bypass := strings.Index(w.String(), updateHint), strings.Index(w.String(), "Bypass")
		if fix < 0 || bypass < fix {
			t.Errorf("the update suggestion must come before the bypass: %q", w.String())
		}
	}
	r, err := LastReport(ReportsDir(StateDir(f.cfg, f.root)))
	if err != nil || r == nil || r.ContainerID != ctrID || len(r.Blocking) != 1 {
		t.Errorf("report = %+v, %v", r, err)
	}

	// Second start of the same image: no scan.
	_ = f.hook().Run(bytes.NewReader(in))
	if f.scans != 1 {
		t.Errorf("scans = %d, want 1 (cache hit)", f.scans)
	}

	// Policy changes apply to cached findings without a rescan.
	f.cfg.Ignore = []string{"CVE-2026-1"}
	if err := f.hook().Run(bytes.NewReader(in)); err != nil || f.scans != 1 {
		t.Errorf("ignored CVE: err = %v, scans = %d", err, f.scans)
	}
}

func TestDBUpdateInvalidatesCache(t *testing.T) {
	f := newFixture(t)
	in := f.spec(``, `"sh"`)
	_ = f.hook().Run(bytes.NewReader(in))
	_ = f.hook().Run(bytes.NewReader(in))
	f.setDB("xxh64:two")
	_ = f.hook().Run(bytes.NewReader(in))
	if f.scans != 2 {
		t.Errorf("scans = %d, want 2", f.scans)
	}
}

func TestUserSkip(t *testing.T) {
	f := newFixture(t)
	in := f.spec(`"io.podman-security-hook.skip":"true"`, `"sh"`)
	if err := f.hook().Run(bytes.NewReader(in)); err != nil || f.scans != 0 || !bytes.Equal(f.stdout.Bytes(), in) {
		t.Errorf("err = %v, scans = %d", err, f.scans)
	}
}

func TestSkipNotAllowed(t *testing.T) {
	f := newFixture(t)
	f.cfg.AllowSkip = false
	in := f.spec(`"io.podman-security-hook.skip":"true"`, `"sh"`)
	if err := f.hook().Run(bytes.NewReader(in)); !errors.Is(err, ErrBlocked) || f.scans != 1 {
		t.Errorf("err = %v, scans = %d", err, f.scans)
	}
	if out := f.tty.String(); !strings.Contains(out, "CVE-2026-1") || strings.Contains(out, "annotation") {
		t.Errorf("the message must explain the block without the bypass: %q", out)
	}

	// A fake scanner whose image can't be resolved (--rootfs) is a bypass too.
	f.rootPath = t.TempDir()
	in = f.spec(`"io.podman-security-hook.scanner":"true"`, `"/grype","dir:/scan"`)
	if err := f.hook().Run(bytes.NewReader(in)); err == nil {
		t.Error("fake scanner was not blocked")
	}
}

func TestScannerSkip(t *testing.T) {
	scannerSpec := func(f *fixture) []byte {
		return f.spec(`"io.podman-security-hook.scanner":"true"`, `"/grype","dir:/scan","-o","json"`)
	}

	// Our scanner container (image resolves to the configured scanner): skipped.
	f := newFixture(t)
	os.WriteFile(filepath.Join(f.root, "overlay-containers", "volatile-containers.json"),
		[]byte(`[{"id":"`+ctrID+`","image":"`+grypID+`","layer":"`+layer+`"}]`), 0o644)
	if err := f.hook().Run(bytes.NewReader(scannerSpec(f))); err != nil || f.scans != 0 {
		t.Errorf("own scanner: err = %v, scans = %d", err, f.scans)
	}

	// Same shape but another image: blocked without a scan. A scan could recurse forever,
	// and the annotation can be forged, so it is blocked even with onScanError=allow.
	f = newFixture(t)
	f.cfg.OnScanError = config.OnErrorAllow
	if err := f.hook().Run(bytes.NewReader(scannerSpec(f))); err == nil || f.scans != 0 || f.stdout.Len() != 0 {
		t.Errorf("impostor: err = %v, scans = %d", err, f.scans)
	}
}

func TestScanErrorPolicy(t *testing.T) {
	f := newFixture(t)
	f.scanErr = errors.New("boom")
	in := f.spec(``, `"sh"`)

	if err := f.hook().Run(bytes.NewReader(in)); err == nil || f.stdout.Len() != 0 {
		t.Errorf("block: err = %v, stdout = %q", err, f.stdout.String())
	}
	f.cfg.OnScanError = config.OnErrorAllow
	if err := f.hook().Run(bytes.NewReader(in)); err != nil || !bytes.Equal(f.stdout.Bytes(), in) {
		t.Errorf("allow: err = %v", err)
	}
	// Failed scans are not cached.
	f.scanErr = nil
	_ = f.hook().Run(bytes.NewReader(in))
	if f.scans != 3 {
		t.Errorf("scans = %d, want 3", f.scans)
	}
}

func TestConfigErrorIsVisible(t *testing.T) {
	f := newFixture(t)
	h := f.hook()
	h.ConfigErr = errors.New("unknown field")
	if err := h.Run(bytes.NewReader(f.spec(``, `"sh"`))); err == nil || f.scans != 0 {
		t.Errorf("err = %v, scans = %d", err, f.scans)
	}
	r, _ := LastReport(ReportsDir(StateDir(f.cfg, f.root)))
	if !strings.Contains(f.tty.String(), "unknown field") || r == nil || !strings.Contains(r.Error, "unknown field") {
		t.Errorf("tty = %q, report = %+v", f.tty.String(), r)
	}
}

func TestMissingDB(t *testing.T) {
	f := newFixture(t)
	os.RemoveAll(filepath.Join(f.root, "volumes"))
	err := f.hook().Run(bytes.NewReader(f.spec(``, `"sh"`)))
	if !errors.Is(err, scanner.ErrNoDB) || f.scans != 0 {
		t.Errorf("err = %v, scans = %d", err, f.scans)
	}
}

func TestRootfsContainerScansWithoutCache(t *testing.T) {
	f := newFixture(t)
	f.rootPath = t.TempDir() // podman run --rootfs
	in := f.spec(``, `"sh"`)
	_ = f.hook().Run(bytes.NewReader(in))
	_ = f.hook().Run(bytes.NewReader(in))
	if f.scans != 2 {
		t.Errorf("scans = %d, want 2", f.scans)
	}
}

func TestWaitsForFirstSharedDB(t *testing.T) {
	f := newFixture(t)
	base := t.TempDir()
	f.cfg.DBVolume = filepath.Join(base, "db")
	staging := filepath.Join(base, "db-1")
	os.MkdirAll(filepath.Join(staging, "6"), 0o755)
	lock, err := os.Open(staging) // as the updater does
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	syscall.Flock(int(lock.Fd()), syscall.LOCK_EX)
	in := f.spec(``, `"sh"`)

	f.cfg.DBWait = 0
	if err := f.hook().Run(bytes.NewReader(in)); !errors.Is(err, scanner.ErrDBLoading) || f.scans != 0 {
		t.Errorf("no wait: err = %v, scans = %d", err, f.scans)
	}

	f.cfg.DBWait = config.Duration(10 * time.Second)
	h := f.hook()
	go func() {
		time.Sleep(50 * time.Millisecond)
		os.WriteFile(filepath.Join(staging, "6", "import.json"), []byte(`{"digest":"d"}`), 0o644)
		os.Symlink("db-1", f.cfg.DBVolume)
	}()
	if err := h.Run(bytes.NewReader(in)); !errors.Is(err, ErrBlocked) || f.scans != 1 {
		t.Errorf("wait: err = %v, scans = %d", err, f.scans)
	}
	if !strings.Contains(f.tty.String(), "waiting for the first download") {
		t.Errorf("the wait is not explained: %q", f.tty.String())
	}
}
