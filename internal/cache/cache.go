// Package cache stores scan results per image, so an image is scanned once per
// vulnerability DB version instead of on every container start.
//
// The key is the containers/storage image ID: a digest of the image config, so it changes
// whenever the image content changes. The verdict is not cached, only the findings: the
// policy (threshold, ignore list) is applied on every start, so changing it never needs a
// rescan.
package cache

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/axel7083/podman-security-hook/internal/scanner"
)

// Entry is one cached scan.
type Entry struct {
	ImageID      string          `json:"imageId"`
	ImageName    string          `json:"imageName,omitempty"`
	ScannerImage string          `json:"scannerImage"`
	DBDigest     string          `json:"dbDigest,omitempty"`
	ScannedAt    time.Time       `json:"scannedAt"`
	DurationMS   int64           `json:"durationMs"`
	Result       *scanner.Result `json:"result"`
}

// Key identifies what a valid entry must have been produced with.
type Key struct {
	ScannerImage string
	DBDigest     string        // "" when unknown: fall back to TTL
	TTL          time.Duration // used only when DBDigest is ""
}

// Valid reports whether e can be reused for k at time now.
func (e *Entry) Valid(k Key, now time.Time) bool {
	if e == nil || e.Result == nil || e.ScannerImage != k.ScannerImage {
		return false
	}
	if k.DBDigest != "" {
		return e.DBDigest == k.DBDigest
	}
	return k.TTL > 0 && now.Sub(e.ScannedAt) < k.TTL
}

// Store is a directory of <image-id>.json files.
type Store struct{ Dir string }

var idRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s Store) path(imageID, ext string) (string, error) {
	if !idRe.MatchString(imageID) {
		return "", fmt.Errorf("invalid image ID %q", imageID)
	}
	return filepath.Join(s.Dir, imageID+ext), nil
}

// Get returns the entry for imageID, or nil when there is none.
func (s Store) Get(imageID string) (*Entry, error) {
	p, err := s.path(imageID, ".json")
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var e Entry
	if err := json.Unmarshal(b, &e); err != nil || e.Result == nil || e.ImageID != imageID {
		return nil, nil // corrupt entry: treat as a miss, it will be overwritten
	}
	return &e, nil
}

// Put writes e atomically (temp file + rename), so readers never see a partial entry.
func (s Store) Put(e *Entry) error {
	p, err := s.path(e.ImageID, ".json")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, ".entry-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// Lock takes an exclusive per-image lock, so that containers of the same image starting
// together run one scan: the others wait, then read the cache. Call the returned
// function to release it.
func (s Store) Lock(imageID string) (func(), error) {
	p, err := s.path(imageID, ".lock")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	return lockFile(p)
}

// List returns every entry, most recent scan first.
func (s Store) List() ([]*Entry, error) {
	names, err := filepath.Glob(filepath.Join(s.Dir, "*.json"))
	if err != nil {
		return nil, err
	}
	var out []*Entry
	for _, n := range names {
		e, err := s.Get(strings.TrimSuffix(filepath.Base(n), ".json"))
		if err == nil && e != nil {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ScannedAt.After(out[j].ScannedAt) })
	return out, nil
}

// Remove deletes one entry. Removing a missing entry is not an error.
func (s Store) Remove(imageID string) error {
	p, err := s.path(imageID, ".json")
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Clear deletes every entry and lock file.
func (s Store) Clear() error {
	for _, pat := range []string{"*.json", "*.lock"} {
		names, _ := filepath.Glob(filepath.Join(s.Dir, pat))
		for _, n := range names {
			if err := os.Remove(n); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}
