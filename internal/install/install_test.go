package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/axel7083/podman-security-hook/internal/config"
)

func TestRunWritesFiles(t *testing.T) {
	home := t.TempDir()
	p := DefaultPaths(true, home)
	self := filepath.Join(t.TempDir(), "bin")
	os.WriteFile(self, []byte("#!/bin/true\n"), 0o755)

	var out strings.Builder
	if err := Run(p, config.Default(), self, &out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(p.HooksDir, HookFileName))
	if err != nil {
		t.Fatal(err)
	}
	var h struct {
		Hook struct {
			Path string   `json:"path"`
			Args []string `json:"args"`
		} `json:"hook"`
		Stages []string `json:"stages"`
	}
	if err := json.Unmarshal(b, &h); err != nil {
		t.Fatal(err)
	}
	if h.Hook.Path != p.Binary || h.Stages[0] != "precreate" || h.Hook.Args[1] != "hook" || h.Hook.Args[3] != p.Config {
		t.Errorf("hook JSON = %s", b)
	}
	if st, err := os.Stat(p.Binary); err != nil || st.Mode()&0o111 == 0 {
		t.Errorf("binary not installed executable: %v", err)
	}
	if d, _ := os.ReadFile(p.DropIn); !strings.Contains(string(d), `hooks_dir = ["`+p.HooksDir+`", {append=true}]`) {
		t.Errorf("drop-in = %s", d)
	}

	// A user-edited settings file survives a reinstall.
	os.WriteFile(p.Config, []byte(`{"threshold":9}`), 0o644)
	if err := Run(p, config.Default(), self, &out); err != nil {
		t.Fatal(err)
	}
	if c, _ := os.ReadFile(p.Config); string(c) != `{"threshold":9}` {
		t.Errorf("settings overwritten: %s", c)
	}

	if err := Uninstall(p, &out); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{p.Binary, p.Quadlet, p.Timer, p.DropIn} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s not removed", f)
		}
	}
}

// Rootless podman reads /etc/containers/containers.conf.d too, so a rootful install there
// would enable the hook for every user.
func TestRootfulDoesNotAffectRootless(t *testing.T) {
	p := DefaultPaths(false, "")
	if filepath.Dir(p.DropIn) != "/etc/containers/containers.rootful.conf.d" {
		t.Errorf("drop-in = %s", p.DropIn)
	}
	b, err := HookJSON(p)
	if err != nil || !strings.Contains(string(b), `"--rootful"`) {
		t.Errorf("hook JSON = %s, %v", b, err)
	}
}

func TestQuadletFollowsSettings(t *testing.T) {
	cfg := config.Default()
	cfg.ScannerImage, cfg.DBVolume = "example.com/grype@sha256:abc", "my-db"
	q := QuadletContent(cfg)
	for _, want := range []string{
		"Image=example.com/grype@sha256:abc\n",
		"Volume=my-db:/db\n",
		"Annotation=io.podman-security-hook.scanner=true ", // or the hook blocks its own DB update
	} {
		if !strings.Contains(q, want) {
			t.Errorf("missing %q in:\n%s", want, q)
		}
	}
}

// Package upgrades must update the binary the hook runs, and only the package may delete it.
func TestPackagedBinaryIsUsedInPlace(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "podman-security-hook")
	if err := os.WriteFile(bin, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	p := DefaultPaths(true, home).ForPackage(bin)
	var out strings.Builder
	if err := Run(p, config.Default(), bin, &out); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(p.HooksDir, HookFileName)); !strings.Contains(string(b), `"path": "`+bin+`"`) {
		t.Errorf("hook JSON = %s", b)
	}
	if _, err := os.Stat(DefaultPaths(true, home).Binary); !os.IsNotExist(err) {
		t.Error("the packaged binary was copied")
	}
	if err := Uninstall(p, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Errorf("uninstall deleted the packaged binary: %v", err)
	}
}
