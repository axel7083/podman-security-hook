//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/axel7083/podman-security-hook/internal/config"
	"github.com/axel7083/podman-security-hook/internal/scanner"
)

// updateSharedDB updates a DB kept in a directory for every user, cfg.DBVolume. That path is
// a symlink to a versioned directory beside it: a new DB is loaded in a directory of its own,
// then the symlink is switched, so a hook always sees a complete DB.
func updateSharedDB(cfg config.Config) error {
	link := cfg.DBVolume
	base := filepath.Dir(link)
	if err := os.MkdirAll(base, 0o755); err != nil {
		return err
	}
	// The directory may be a symlink to another disk: compare and replace real paths.
	base, err := filepath.EvalSymlinks(base)
	if err != nil {
		return err
	}
	link = filepath.Join(base, filepath.Base(link))
	lock, err := os.OpenFile(filepath.Join(base, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return errors.New("the vulnerability DB is shared by all users: update it with sudo")
		}
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("another update is running")
	}

	current, err := filepath.EvalSymlinks(link)
	if err != nil {
		current = ""
	}
	// Left by an interrupted update.
	old, _ := filepath.Glob(filepath.Join(base, scanner.StagingPattern))
	for _, d := range old {
		if d != current {
			if err := os.RemoveAll(d); err != nil {
				return err
			}
		}
	}

	if current != "" {
		if err := ensureImage(cfg); err != nil {
			return err
		}
		available, err := updateAvailable(cfg, current)
		if err != nil {
			// Perhaps the current DB is the problem: a new one repairs that.
			fmt.Fprintf(os.Stderr, "%v; downloading the DB again\n", err)
		} else if !available {
			fmt.Println("the vulnerability DB is up to date")
			return nil
		}
	}

	staging, err := os.MkdirTemp(base, scanner.StagingPattern)
	if err != nil {
		return err
	}
	// Before anything slow: hooks wait for the first DB while this directory is locked. Only
	// a signal, so a failure doesn't matter; the kernel releases it however this ends.
	if err := os.Chmod(staging, 0o755); err != nil {
		return err
	}
	if f, err := os.Open(staging); err == nil {
		defer f.Close()
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	done := false
	defer func() {
		if !done {
			os.RemoveAll(staging)
		}
	}()
	if err := ensureImage(cfg); err != nil {
		return err
	}
	if err := grypeDB(cfg, staging+":/db", true, "update"); err != nil {
		return err
	}
	if _, err := scanner.DBDigest(staging); err != nil {
		return fmt.Errorf("the new DB is unusable: %w", err)
	}
	if err := makeReadable(staging); err != nil {
		return err
	}
	tmp := link + ".new"
	_ = os.Remove(tmp)
	if err := os.Symlink(filepath.Base(staging), tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, link); err != nil {
		return err
	}
	done = true
	fmt.Println("the vulnerability DB was updated")

	if current != "" {
		// Scans that already mounted the previous DB may still open it.
		wait := time.Duration(cfg.Timeout) + scanner.PullTimeout
		fmt.Printf("removing the previous version in %s, once running scans are done with it\n", wait)
		sleep(wait)
		return os.RemoveAll(current)
	}
	return nil
}

// sleep is replaced in tests.
var sleep = time.Sleep

func updateAvailable(cfg config.Config, dir string) (bool, error) {
	// Exits with an error status when there is an update, so only the output counts.
	cmd := grypeDBCommand(cfg, dir+":/db:ro", true, "check", "-o", "json")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	var res struct {
		UpdateAvailable *bool `json:"updateAvailable"`
	}
	if json.Unmarshal(out, &res) != nil || res.UpdateAvailable == nil {
		return false, fmt.Errorf("check for a DB update: unexpected output (%v): %s", err, strings.TrimSpace(stderr.String()))
	}
	return *res.UpdateAvailable, nil
}

// makeReadable lets every user read the DB: grype creates private directories.
func makeReadable(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // chmod would follow it
		}
		if d.IsDir() {
			return os.Chmod(p, 0o755)
		}
		return os.Chmod(p, 0o644)
	})
}
