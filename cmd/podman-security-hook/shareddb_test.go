//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/axel7083/podman-security-hook/internal/config"
	"github.com/axel7083/podman-security-hook/internal/scanner"
)

// fakePodman stands in for "podman run ... grype db check|update": check reports $AVAILABLE,
// update writes a DB with digest $DIGEST in the mounted directory, privately as grype does.
const fakePodman = `#!/bin/sh
[ "$1" = image ] && exit 0
while [ $# -gt 0 ]; do
	[ "$1" = -v ] && mount=${2%%:*}
	case "$1" in
	check) [ "$AVAILABLE" = broken ] && { echo oops >&2; exit 1; }; echo "{\"updateAvailable\":$AVAILABLE}"; exit 100 ;;
	update) [ -n "$DIGEST" ] || exit 1; umask 077; mkdir "$mount/6"; echo "{\"digest\":\"$DIGEST\"}" >"$mount/6/import.json"; exit 0 ;;
	esac
	shift
done
`

func TestUpdateSharedDB(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "podman")
	if err := os.WriteFile(bin, []byte(fakePodman), 0o755); err != nil {
		t.Fatal(err)
	}
	sleep = func(time.Duration) {}
	defer func() { sleep = time.Sleep }()
	// A symlinked directory, as when the DB was moved to another disk.
	base := filepath.Join(t.TempDir(), "lib")
	if err := os.Symlink(t.TempDir(), base); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Podman, cfg.DBVolume, cfg.Timeout = bin, filepath.Join(base, "db"), 1

	os.Mkdir(filepath.Join(base, "db-interrupted"), 0o700)

	step := func(name, available, digest, want string, wantErr bool) string {
		t.Helper()
		t.Setenv("AVAILABLE", available)
		t.Setenv("DIGEST", digest)
		if err := updateSharedDB(cfg); (err != nil) != wantErr {
			t.Fatalf("%s: err = %v", name, err)
		}
		dir, got, _ := scanner.SharedDB(cfg.DBVolume)
		if got != want {
			t.Errorf("%s: digest = %q, want %q", name, got, want)
		}
		kept := 0
		if want != "" {
			kept = 1
		}
		if m, _ := filepath.Glob(filepath.Join(base, scanner.StagingPattern)); len(m) != kept {
			t.Errorf("%s: left %v", name, m)
		}
		return dir
	}

	step("first download fails", "true", "", "", true)
	first := step("first download", "true", "one", "one", false)
	if st, err := os.Stat(filepath.Join(first, "6")); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("other users can't read the DB: %v %v", st, err)
	}
	if again := step("no update", "false", "two", "one", false); again != first {
		t.Error("the DB was replaced without an update")
	}
	step("failed update keeps the DB", "true", "", "one", true)
	step("update", "true", "two", "two", false)
	step("unreadable DB is replaced", "broken", "three", "three", false)
}
