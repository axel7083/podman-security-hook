// Package scanner runs grype in a container through podman and reduces its JSON output.
package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/axel7083/podman-security-hook/internal/spec"
)

// Finding is one grype match, reduced to what the policy and the report need.
type Finding struct {
	ID          string   `json:"id"`
	Related     []string `json:"related,omitempty"` // other IDs, for example the CVE of a GHSA
	Severity    string   `json:"severity"`
	Score       float64  `json:"score"` // highest CVSS base score of the vuln and its related records; 0 if none
	Package     string   `json:"package"`
	Version     string   `json:"version"`
	Type        string   `json:"type"`
	FixState    string   `json:"fixState,omitempty"`
	FixVersions []string `json:"fixVersions,omitempty"`
}

// Result is a reduced grype report.
type Result struct {
	Distro   string    `json:"distro,omitempty"`
	Findings []Finding `json:"findings"`
}

// Options describe one scan.
type Options struct {
	Podman   string
	Image    string
	DBVolume string
	RootPath string
	Env      []string
	Timeout  time.Duration
	Notify   func(string) // tells the user about slow steps; may be nil
}

// Args returns the podman arguments for a scan. The scanner container:
//   - never pulls (Scan does when the image is missing),
//   - has no network (the DB is read from the volume; no update checks),
//   - mounts the DB read-only so concurrent scans can't race on it,
//   - disables SELinux separation instead of relabeling (":Z" would relabel the
//     starting container's rootfs),
//   - carries the scanner annotation so the hook skips it.
func Args(o Options) []string {
	return []string{
		"run", "--rm", "--timeout", strconv.Itoa(timeoutSeconds(o.Timeout)), "--pull=never", "--network=none",
		"--security-opt", "label=disable",
		"--annotation", spec.AnnotationScanner + "=true",
		"-e", "GRYPE_DB_CACHE_DIR=/db",
		"-e", "GRYPE_DB_AUTO_UPDATE=false",
		"-e", "GRYPE_CHECK_FOR_APP_UPDATE=false",
		"-v", o.DBVolume + ":/db:ro",
		"-v", o.RootPath + ":/scan:ro",
		o.Image, "dir:/scan", "-o", "json", "-q",
	}
}

// timeoutSeconds rounds up: podman takes whole seconds, and 0 means no timeout.
func timeoutSeconds(d time.Duration) int {
	return max(1, int((d+time.Second-1)/time.Second))
}

// stopGrace is how long podman gets to stop and remove the scanner after the timeout.
const stopGrace = 10 * time.Second

// Scan runs grype and parses its report. Podman itself enforces the timeout: killing the
// podman client would leave the container running, holding the scanned rootfs. The context
// is a fallback for a podman that hangs.
//
// A missing scanner image is pulled first: on the first scan of a user, or after an upgrade
// changed the image. Checking only after a failure keeps the usual scan fast.
func Scan(ctx context.Context, o Options) (*Result, error) {
	res, err := scanOnce(ctx, o)
	if err == nil || !imageMissing(ctx, o) {
		return res, err
	}
	if o.Notify != nil {
		o.Notify("pulling the scanner image " + o.Image)
	}
	pullCtx, cancel := context.WithTimeout(ctx, PullTimeout)
	defer cancel()
	pull := exec.CommandContext(pullCtx, o.Podman, "pull", "-q", o.Image)
	pull.Env = o.Env
	if out, err := pull.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("pull the scanner image: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return scanOnce(ctx, o)
}

// PullTimeout bounds the pull of a missing scanner image.
const PullTimeout = 3 * time.Minute

func imageMissing(ctx context.Context, o Options) bool {
	ctx, cancel := context.WithTimeout(ctx, stopGrace)
	defer cancel()
	cmd := exec.CommandContext(ctx, o.Podman, "image", "exists", o.Image)
	cmd.Env = o.Env
	var exit *exec.ExitError
	return errors.As(cmd.Run(), &exit) && exit.ExitCode() == 1
}

func scanOnce(ctx context.Context, o Options) (*Result, error) {
	limit := time.Duration(timeoutSeconds(o.Timeout)) * time.Second
	ctx, cancel := context.WithTimeout(ctx, limit+stopGrace)
	defer cancel()
	start := time.Now()
	cmd := exec.CommandContext(ctx, o.Podman, Args(o)...)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = stopGrace
	cmd.Env = o.Env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil && time.Since(start) >= limit {
		return nil, fmt.Errorf("scan timed out after %s", limit)
	}
	if err != nil {
		return nil, fmt.Errorf("scanner failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return Parse(stdout.Bytes())
}

type cvss struct {
	Metrics struct {
		BaseScore float64 `json:"baseScore"`
	} `json:"metrics"`
}

type report struct {
	Matches []struct {
		Vulnerability struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
			CVSS     []cvss `json:"cvss"`
			Fix      struct {
				Versions []string `json:"versions"`
				State    string   `json:"state"`
			} `json:"fix"`
		} `json:"vulnerability"`
		RelatedVulnerabilities []struct {
			ID   string `json:"id"`
			CVSS []cvss `json:"cvss"`
		} `json:"relatedVulnerabilities"`
		Artifact struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Type    string `json:"type"`
		} `json:"artifact"`
	} `json:"matches"`
	Distro struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"distro"`
}

// Parse reduces grype "-o json" output.
func Parse(b []byte) (*Result, error) {
	var r report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("parse grype output: %w", err)
	}
	res := &Result{Findings: make([]Finding, 0, len(r.Matches))}
	if r.Distro.Name != "" {
		res.Distro = strings.TrimSpace(r.Distro.Name + " " + r.Distro.Version)
	}
	for _, m := range r.Matches {
		f := Finding{
			ID:          m.Vulnerability.ID,
			Severity:    m.Vulnerability.Severity,
			Package:     m.Artifact.Name,
			Version:     m.Artifact.Version,
			Type:        m.Artifact.Type,
			FixState:    m.Vulnerability.Fix.State,
			FixVersions: m.Vulnerability.Fix.Versions,
		}
		for _, c := range m.Vulnerability.CVSS {
			f.Score = max(f.Score, c.Metrics.BaseScore)
		}
		for _, rv := range m.RelatedVulnerabilities {
			if rv.ID != "" && rv.ID != f.ID {
				f.Related = append(f.Related, rv.ID)
			}
			for _, c := range rv.CVSS {
				f.Score = max(f.Score, c.Metrics.BaseScore)
			}
		}
		res.Findings = append(res.Findings, f)
	}
	sort.SliceStable(res.Findings, func(i, j int) bool { return res.Findings[i].Score > res.Findings[j].Score })
	return res, nil
}

// Policy decides which findings block a container.
type Policy struct {
	Threshold float64
	OnlyFixed bool
	Ignore    []string
}

// Blocking returns the findings above the threshold, highest score first.
func (p Policy) Blocking(findings []Finding) []Finding {
	var out []Finding
	for _, f := range findings {
		if p.Blocks(f) {
			out = append(out, f)
		}
	}
	return out
}

// Blocks reports whether f alone blocks a container. Ignoring any of its IDs is enough.
func (p Policy) Blocks(f Finding) bool {
	if f.Score <= p.Threshold || (p.OnlyFixed && f.FixState != "fixed") {
		return false
	}
	for _, ignored := range p.Ignore {
		ignored = strings.TrimSpace(ignored)
		if strings.EqualFold(ignored, f.ID) {
			return false
		}
		for _, id := range f.Related {
			if strings.EqualFold(ignored, id) {
				return false
			}
		}
	}
	return true
}

// ErrNoDB means the DB volume has not been populated yet.
var ErrNoDB = errors.New("the vulnerability DB is not loaded; run: podman-security-hook db update")

// ErrDBLoading means a shared DB is being downloaded for the first time.
var ErrDBLoading = errors.New("the vulnerability DB is still being downloaded for the first time; try again in a few minutes")

// StagingPattern names the directories, beside a shared DB, that new versions load in. They
// are locked meanwhile, which tells a download from the leftover of an interrupted one.
const StagingPattern = "db-*"

func locked(dir string) bool {
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	return errors.Is(syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB), syscall.EWOULDBLOCK)
}

// SharedDB resolves the shared DB at link to its current version, and returns its digest.
// Mounting the resolved directory keeps a scan on that version during an update.
func SharedDB(link string) (dir, digest string, err error) {
	dir, err = filepath.EvalSymlinks(link)
	if errors.Is(err, fs.ErrNotExist) {
		m, _ := filepath.Glob(filepath.Join(filepath.Dir(link), StagingPattern))
		if slices.ContainsFunc(m, locked) {
			return "", "", ErrDBLoading
		}
		return "", "", ErrNoDB
	}
	if err != nil {
		return "", "", fmt.Errorf("shared vulnerability DB: %w", err)
	}
	digest, err = DBDigest(dir)
	return dir, digest, err
}

// DBDigest returns the identity of the vulnerability DB stored in a local volume's data
// directory (grype writes <schema>/import.json next to vulnerability.db). Reading a file is
// far cheaper than starting a container to ask grype.
func DBDigest(volumeData string) (string, error) {
	matches, _ := filepath.Glob(filepath.Join(volumeData, "*", "import.json"))
	if len(matches) == 0 {
		// No volume at all: the DB was never loaded. A volume without a local _data
		// directory (non-local driver) has an unknown version instead.
		if _, err := os.Stat(filepath.Dir(volumeData)); errors.Is(err, fs.ErrNotExist) {
			return "", ErrNoDB
		}
		if _, err := os.Stat(volumeData); err != nil {
			return "", fmt.Errorf("read DB volume: %w", err)
		}
		return "", ErrNoDB
	}
	// Highest schema directory last ("6" < "10" numerically, not lexically).
	sort.Slice(matches, func(i, j int) bool {
		a, _ := strconv.Atoi(filepath.Base(filepath.Dir(matches[i])))
		b, _ := strconv.Atoi(filepath.Base(filepath.Dir(matches[j])))
		return a < b
	})
	b, err := os.ReadFile(matches[len(matches)-1])
	if err != nil {
		return "", err
	}
	var imp struct {
		Digest string `json:"digest"`
	}
	if err := json.Unmarshal(b, &imp); err != nil || imp.Digest == "" {
		return "", fmt.Errorf("unreadable %s", matches[len(matches)-1])
	}
	return imp.Digest, nil
}
