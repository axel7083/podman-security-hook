package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunWritesFiles(t *testing.T) {
	home := t.TempDir()
	p := DefaultPaths(true, home)
	self := filepath.Join(t.TempDir(), "bin")
	os.WriteFile(self, []byte("#!/bin/true\n"), 0o755)

	var out strings.Builder
	if err := Run(p, self, &out); err != nil {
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
	if d, _ := os.ReadFile(p.DropIn); !strings.Contains(string(d), `hooks_dir = ["`+p.HooksDir+`"]`) {
		t.Errorf("drop-in = %s", d)
	}

	// A user-edited settings file survives a reinstall.
	os.WriteFile(p.Config, []byte(`{"threshold":9}`), 0o644)
	if err := Run(p, self, &out); err != nil {
		t.Fatal(err)
	}
	if c, _ := os.ReadFile(p.Config); string(c) != `{"threshold":9}` {
		t.Errorf("settings overwritten: %s", c)
	}

	if err := Uninstall(p, &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.Binary); !os.IsNotExist(err) {
		t.Error("binary not removed")
	}
}
