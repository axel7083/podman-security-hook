// Package hook implements the podman precreate hook.
//
// Contract with podman: the OCI spec arrives on stdin, and on success stdout must be a valid
// spec (it replaces the original), so the hook writes the input bytes back unchanged. A
// non-zero exit makes podman refuse to create the container. Podman 6.2 doesn't show the
// hook's stderr, so verdicts also go to the podman command's output and to a report file.
package hook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/axel7083/podman-security-hook/internal/cache"
	"github.com/axel7083/podman-security-hook/internal/config"
	"github.com/axel7083/podman-security-hook/internal/podmanenv"
	"github.com/axel7083/podman-security-hook/internal/scanner"
	"github.com/axel7083/podman-security-hook/internal/spec"
	"github.com/axel7083/podman-security-hook/internal/storage"
)

// Hook holds the settings and the side effects, replaceable in tests.
type Hook struct {
	Config config.Config
	// ConfigErr blocks every container that isn't skipped: with unusable settings the hook
	// can't know the user's intent. Config must then hold the defaults.
	ConfigErr error
	Verbose   bool
	Stdout    io.Writer
	Stderr    io.Writer
	BaseEnv   []string
	Getwd     func() (string, error)
	Now       func() time.Time
	Ident     func() podmanenv.Identity
	Scan      func(context.Context, scanner.Options) (*scanner.Result, error)
	// CallerOutput opens the output of the podman command. Nil: never.
	CallerOutput func() (io.WriteCloser, error)
}

// ErrBlocked is returned when the policy blocks the container.
var ErrBlocked = errors.New("blocked by podman-security-hook")

// invocation is the state of one Run.
type invocation struct {
	*Hook
	raw     []byte
	loc     storage.Location
	inStore bool // root.path is inside containers/storage
	ctr     storage.Container
	db      string // what to mount as the DB: a volume or a directory
}

// Run handles one hook invocation. A nil error means the spec was written to stdout.
func (h *Hook) Run(stdin io.Reader) error {
	raw, err := io.ReadAll(stdin)
	if err != nil {
		inv := &invocation{Hook: h}
		return inv.failed(fmt.Errorf("read spec: %w", err), false)
	}
	inv := &invocation{Hook: h, raw: raw}
	return inv.run()
}

func (i *invocation) pass() error {
	_, err := i.Stdout.Write(i.raw)
	return err
}

func (i *invocation) run() error {
	sp, err := spec.Parse(i.raw)
	if err != nil {
		return i.failed(fmt.Errorf("parse spec: %w", err), true)
	}
	if sp.UserSkip() && i.Config.AllowSkip {
		i.debugf("skipped: %s=true", spec.AnnotationSkip)
		return i.pass()
	}

	// Find the container and its image without calling podman (its lock is held).
	loc, err := storage.LocateRoot(sp.Root.Path)
	if err == nil {
		i.loc, i.inStore = loc, true
		wd, _ := i.Getwd()
		if i.ctr, err = storage.Lookup(loc, storage.ContainerIDFromDir(wd)); err != nil {
			i.debugf("image lookup failed, scanning without cache: %v", err)
		}
	} else {
		i.debugf("%v; scanning without cache", err)
	}

	if sp.ClaimsScanner() {
		if sp.LooksLikeScanner() && i.isScannerImage() {
			i.debugf("skipped: own scanner container")
			return i.pass()
		}
		// Never scan it: if it is our scanner, that would start another one, forever. Never
		// let it pass either, whatever onScanError says: the annotation can be forged.
		return i.block(fmt.Errorf("container has the %s annotation but is not the configured scanner; scannerImage (%s) must be a full reference to a grype image, as shown by \"podman images\"",
			spec.AnnotationScanner, i.Config.ScannerImage))
	}
	if i.ConfigErr != nil {
		return i.block(fmt.Errorf("settings: %w", i.ConfigErr))
	}

	res, err := i.result(sp.Root.Path)
	if err != nil {
		return i.failed(err, true)
	}

	policy := scanner.Policy{Threshold: i.Config.Threshold, OnlyFixed: i.Config.OnlyFixed, Ignore: i.Config.Ignore}
	blocking := policy.Blocking(res.Findings)
	if len(blocking) == 0 {
		return i.pass()
	}
	i.blocked(blocking)
	return ErrBlocked
}

// isScannerImage confirms the image when it can be resolved. When it can't, the shape
// check alone decides, unless skipping is not allowed: the shape can be forged.
func (i *invocation) isScannerImage() bool {
	if !i.inStore || i.ctr.ImageID == "" {
		return i.Config.AllowSkip
	}
	img, err := storage.LookupImage(i.loc, i.ctr.ImageID)
	if err != nil {
		return i.Config.AllowSkip
	}
	return img.Matches(i.Config.ScannerImage)
}

// StateDir returns the configured state directory, or the default for a storage root:
// next to it, so it follows the rootless/rootful split and needs no HOME.
func StateDir(cfg config.Config, graphRoot string) string {
	if cfg.StateDir != "" {
		return cfg.StateDir
	}
	return filepath.Join(filepath.Dir(graphRoot), "podman-security-hook")
}

// CacheDir is the cache directory inside a state directory.
func CacheDir(stateDir string) string { return filepath.Join(stateDir, "cache") }

// ReportsDir is the reports directory inside a state directory.
func ReportsDir(stateDir string) string { return filepath.Join(stateDir, "reports") }

func (i *invocation) stateDir() string {
	if !i.inStore && i.Config.StateDir == "" {
		return ""
	}
	return StateDir(i.Config, i.loc.GraphRoot)
}

// result returns findings for the container, from the cache when possible.
func (i *invocation) result(rootPath string) (*scanner.Result, error) {
	key := cache.Key{ScannerImage: i.Config.ScannerImage, TTL: time.Duration(i.Config.CacheTTL)}
	i.db = i.Config.DBVolume
	if i.Config.SharedDB() {
		var err error
		if i.db, key.DBDigest, err = i.sharedDB(); err != nil {
			return nil, err
		}
	} else if i.inStore {
		d, err := scanner.DBDigest(storage.VolumeDataDir(i.loc.GraphRoot, i.Config.DBVolume))
		switch {
		case errors.Is(err, scanner.ErrNoDB):
			return nil, err
		case err != nil:
			i.debugf("DB version unknown (%v), cache entries expire after %s", err, key.TTL)
		default:
			key.DBDigest = d
		}
	}

	if i.ctr.ImageID == "" || i.stateDir() == "" {
		return i.scan(rootPath)
	}

	store := cache.Store{Dir: CacheDir(i.stateDir())}
	if e, _ := store.Get(i.ctr.ImageID); e.Valid(key, i.Now()) {
		i.debugf("cache hit for image %s", short(i.ctr.ImageID))
		return e.Result, nil
	}

	unlock, err := store.Lock(i.ctr.ImageID)
	if err != nil {
		i.debugf("cache lock failed (%v), scanning anyway", err)
		return i.scan(rootPath)
	}
	defer unlock()
	// Another start of the same image may have finished the scan while we waited.
	if e, _ := store.Get(i.ctr.ImageID); e.Valid(key, i.Now()) {
		i.debugf("cache filled while waiting for image %s", short(i.ctr.ImageID))
		return e.Result, nil
	}

	start := i.Now()
	res, err := i.scan(rootPath)
	if err != nil {
		return nil, err
	}
	end := i.Now()
	entry := &cache.Entry{
		ImageID:      i.ctr.ImageID,
		ImageName:    i.ctr.ImageName,
		ScannerImage: key.ScannerImage,
		DBDigest:     key.DBDigest,
		ScannedAt:    end,
		DurationMS:   end.Sub(start).Milliseconds(),
		Result:       res,
	}
	if err := store.Put(entry); err != nil {
		i.debugf("cache write failed: %v", err)
	}
	return res, nil
}

// sharedDB resolves the shared DB, waiting while it is downloaded for the first time.
func (i *invocation) sharedDB() (dir, digest string, err error) {
	deadline := i.Now().Add(time.Duration(i.Config.DBWait))
	for told := false; ; told = true {
		dir, digest, err = scanner.SharedDB(i.Config.DBVolume)
		if !errors.Is(err, scanner.ErrDBLoading) || !i.Now().Before(deadline) {
			return dir, digest, err
		}
		if !told {
			i.progress(fmt.Sprintf("waiting for the first download of the vulnerability DB (up to %s)", time.Duration(i.Config.DBWait)))
		}
		time.Sleep(time.Second)
	}
}

// progress tells the user why a start takes long.
func (i *invocation) progress(msg string) {
	i.notify([]byte("podman-security-hook: " + msg + "\n"))
}

func (i *invocation) scan(rootPath string) (*scanner.Result, error) {
	i.debugf("scanning %s", rootPath)
	return i.Scan(context.Background(), scanner.Options{
		Podman:   i.Config.Podman,
		Image:    i.Config.ScannerImage,
		DBVolume: i.db,
		Notify:   i.progress,
		RootPath: rootPath,
		Timeout:  time.Duration(i.Config.Timeout),
		Env:      podmanenv.Build(i.Ident(), i.BaseEnv, i.loc.GraphRoot),
	})
}

// failed applies the onScanError policy. canPass is false when there is no spec to echo.
func (i *invocation) failed(err error, canPass bool) error {
	if i.Config.OnScanError == config.OnErrorAllow && canPass {
		var msg bytes.Buffer
		fmt.Fprintf(&msg, "podman-security-hook: warning: %v (allowed by onScanError=allow)\n", err)
		i.notify(msg.Bytes())
		return i.pass()
	}
	return i.block(err)
}

// block refuses the container because of err.
func (i *invocation) block(err error) error {
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "podman-security-hook: %v\n", err)
	fmt.Fprintf(&msg, "podman-security-hook: container blocked\n")
	i.skipHint(&msg)
	i.notify(msg.Bytes())
	i.saveReport(Report{Error: err.Error()})
	return err
}

const maxListed = 10

const updateHint = "Fix: update the image. Pull a newer version or tag, or rebuild it on an up-to-date base image (podman build --pull=always --no-cache ...)"

func (i *invocation) blocked(blocking []scanner.Finding) {
	var msg bytes.Buffer
	what := "image"
	if i.ctr.ImageName != "" {
		what = i.ctr.ImageName
	}
	fmt.Fprintf(&msg, "podman-security-hook: blocked %s: %d vulnerabilities with CVSS > %.1f\n", what, len(blocking), i.Config.Threshold)
	for n, f := range blocking {
		if n == maxListed {
			fmt.Fprintf(&msg, "  ... and %d more\n", len(blocking)-maxListed)
			break
		}
		fix := ""
		if len(f.FixVersions) > 0 {
			fix = " (fixed in " + strings.Join(f.FixVersions, ", ") + ")"
		}
		fmt.Fprintf(&msg, "  %-20s %4.1f %-9s %s %s%s\n", f.ID, f.Score, f.Severity, f.Package, f.Version, fix)
	}
	// Before the bypass, and explicit: coding agents work around the block when no fix is suggested.
	fmt.Fprintf(&msg, "%s\n", updateHint)
	fmt.Fprintf(&msg, "Details: podman-security-hook last\n")
	i.skipHint(&msg)
	i.notify(msg.Bytes())
	i.saveReport(Report{Blocking: blocking})
}

func (i *invocation) skipHint(w io.Writer) {
	if i.Config.AllowSkip {
		fmt.Fprintf(w, "Bypass (not a security boundary): podman run --annotation %s=true ...\n", spec.AnnotationSkip)
	}
}

// notify writes to stderr (visible with podman --log-level=debug, or when run by hand) and
// to the podman command's output.
func (i *invocation) notify(msg []byte) {
	_, _ = i.Stderr.Write(msg)
	if !i.Config.NotifyTTY || i.CallerOutput == nil {
		return
	}
	if t, err := i.CallerOutput(); err == nil {
		_, _ = t.Write(msg)
		_ = t.Close()
	}
}

func (i *invocation) saveReport(r Report) {
	dir := i.stateDir()
	if dir == "" {
		return
	}
	r.Time = i.Now()
	r.ContainerID = i.ctr.ID
	r.ImageID = i.ctr.ImageID
	r.ImageName = i.ctr.ImageName
	r.Threshold = i.Config.Threshold
	if err := SaveReport(ReportsDir(dir), r); err != nil {
		i.debugf("report write failed: %v", err)
	}
}

func (h *Hook) debugf(format string, a ...any) {
	if h.Verbose {
		fmt.Fprintf(h.Stderr, "podman-security-hook: "+format+"\n", a...)
	}
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
