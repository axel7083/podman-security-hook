//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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
			return err
		}
		if !available {
			fmt.Println("the vulnerability DB is up to date")
			return nil
		}
	}

	// Created before anything slow: hooks wait for the first DB while this directory exists.
	staging, err := os.MkdirTemp(base, scanner.StagingPattern)
	if err != nil {
		return err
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
	if err := grypeDB(cfg, staging+":/db", "update"); err != nil {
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
		time.Sleep(time.Duration(cfg.Timeout))
		return os.RemoveAll(current)
	}
	return nil
}

func updateAvailable(cfg config.Config, dir string) (bool, error) {
	// Exits with an error status when there is an update, so only the output counts.
	out, err := grypeDBCommand(cfg, dir+":/db:ro", "check", "-o", "json").Output()
	var res struct {
		UpdateAvailable *bool `json:"updateAvailable"`
	}
	if json.Unmarshal(out, &res) != nil || res.UpdateAvailable == nil {
		return false, fmt.Errorf("check for a DB update: %w", err)
	}
	return *res.UpdateAvailable, nil
}

// makeReadable lets every user read the DB: grype creates private directories.
func makeReadable(dir string) error {
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0o755)
		}
		return os.Chmod(p, 0o644)
	})
}
