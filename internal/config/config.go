// Package config loads the hook settings file.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// DefaultScannerImage is the grype image the hook runs. Pin a digest in production
// (for example ghcr.io/anchore/grype:v0.121.2@sha256:...).
const DefaultScannerImage = "ghcr.io/anchore/grype:v0.121.2"

// DefaultDB is the default DBVolume. The RPM sets a directory shared by every user
// (-ldflags "-X ...").
var DefaultDB = volumeDB

const volumeDB = "podman-security-hook-db"

// Policy values for OnScanError.
const (
	OnErrorBlock = "block"
	OnErrorAllow = "allow"
)

// Duration is a time.Duration that (un)marshals as a Go duration string ("2m", "168h").
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"2m\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Config is the content of the settings file. Every field is optional.
type Config struct {
	// Threshold blocks a container when a match has a CVSS base score strictly above it.
	Threshold float64 `json:"threshold"`
	// OnlyFixed ignores matches that have no fixed version available.
	OnlyFixed bool `json:"onlyFixed"`
	// Ignore lists vulnerability IDs (CVE-..., GHSA-...) that never block.
	Ignore []string `json:"ignore,omitempty"`
	// ScannerImage is the grype image, pulled when missing.
	ScannerImage string `json:"scannerImage"`
	// DBVolume holds the grype vulnerability DB: a podman volume, or the absolute path of a
	// directory shared by every user.
	DBVolume string `json:"dbVolume"`
	// DBWait is how long to wait for the first download of a shared DB. Less than two
	// minutes, after which many coding agents give up on a command.
	DBWait Duration `json:"dbWait"`
	// Timeout bounds a single scan.
	Timeout Duration `json:"timeout"`
	// OnScanError is "block" or "allow": what to do when the scan fails or times out.
	OnScanError string `json:"onScanError"`
	// StateDir holds cache/ (scan results per image) and reports/ (blocked containers).
	// Empty: <graphroot>/../podman-security-hook, next to the container storage.
	StateDir string `json:"stateDir,omitempty"`
	// AllowSkip honours the skip annotation and mentions it when a container is blocked.
	// False in the system settings file applies to every user.
	AllowSkip bool `json:"allowSkip"`
	// NotifyTTY also writes the verdict to the output of the podman command, because podman
	// does not show a hook's stderr.
	NotifyTTY bool `json:"notifyTTY"`
	// CacheTTL expires cache entries when the DB version can't be read (non-local volume driver).
	CacheTTL Duration `json:"cacheTTL"`
	// Podman is the podman executable used for the nested scan.
	Podman string `json:"podman"`
}

// Default returns the built-in settings.
func Default() Config {
	return Config{
		Threshold:    7.0,
		ScannerImage: DefaultScannerImage,
		DBVolume:     DefaultDB,
		DBWait:       Duration(90 * time.Second),
		Timeout:      Duration(2 * time.Minute),
		OnScanError:  OnErrorBlock,
		CacheTTL:     Duration(7 * 24 * time.Hour),
		Podman:       "podman",
		AllowSkip:    true,
		NotifyTTY:    true,
	}
}

// Load reads path on top of the defaults. A missing file is not an error.
func Load(path string) (Config, error) {
	c := Default()
	if path == "" {
		return c, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // a typo must not silently fall back to a default
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.DBVolume == volumeDB {
		// install writes every default to the settings file. With the RPM, that must not keep
		// using a volume that nothing updates and other users don't have.
		c.DBVolume = DefaultDB
	}
	return c, c.Validate()
}

// LoadWithPolicy loads path, then applies the admin's restrictions from the system settings
// file. On error it returns the defaults, still with those restrictions, so that breaking
// a settings file doesn't lift them.
func LoadWithPolicy(path, system string) (Config, error) {
	c, err := Load(path)
	if err != nil {
		c = Default()
	}
	if path == system {
		if err != nil {
			c.AllowSkip = false // unknown policy
		}
		return c, err
	}
	s, sysErr := Load(system)
	if sysErr != nil || !s.AllowSkip {
		c.AllowSkip = false
	}
	return c, errors.Join(err, sysErr)
}

// SharedDB reports whether the DB is a directory rather than a podman volume.
func (c Config) SharedDB() bool { return filepath.IsAbs(c.DBVolume) }

// Validate checks the values that can't be fixed by a default.
func (c Config) Validate() error {
	if c.OnScanError != OnErrorBlock && c.OnScanError != OnErrorAllow {
		return fmt.Errorf("onScanError must be %q or %q, got %q", OnErrorBlock, OnErrorAllow, c.OnScanError)
	}
	if c.Threshold < 0 || c.Threshold > 10 {
		return fmt.Errorf("threshold must be between 0 and 10, got %v", c.Threshold)
	}
	if c.ScannerImage == "" || c.DBVolume == "" || c.Podman == "" {
		return errors.New("scannerImage, dbVolume and podman must not be empty")
	}
	if c.DBWait < 0 {
		return errors.New("dbWait must not be negative")
	}
	if c.Timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	return nil
}
