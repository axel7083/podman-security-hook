package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	if c, err := Load(filepath.Join(dir, "missing.json")); err != nil || c.Threshold != 7.0 {
		t.Errorf("missing file: %+v %v", c, err)
	}
	p := filepath.Join(dir, "c.json")
	os.WriteFile(p, []byte(`{"threshold":9,"timeout":"30s","onlyFixed":true}`), 0o644)
	c, err := Load(p)
	if err != nil || c.Threshold != 9 || time.Duration(c.Timeout) != 30*time.Second || !c.OnlyFixed || c.DBVolume == "" {
		t.Errorf("got %+v %v", c, err)
	}
	for _, bad := range []string{`{"onScanError":"maybe"}`, `{"threshold":11}`, `{"timeout":"soon"}`, `{"timeout":5}`, `{"only_fixed":true}`, `{"dbWait":"-1s"}`} {
		os.WriteFile(p, []byte(bad), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: expected an error", bad)
		}
	}
}

func TestAdminPolicy(t *testing.T) {
	dir := t.TempDir()
	user, system := filepath.Join(dir, "user.json"), filepath.Join(dir, "system.json")
	cases := []struct {
		name, user, system string
		allow, err         bool
	}{
		{"no system file", `{}`, "", true, false},
		{"user disables it", `{"allowSkip":false}`, "", false, false},
		{"admin disables it", `{"allowSkip":true}`, `{"allowSkip":false}`, false, false},
		{"broken user file doesn't lift it", `{`, `{"allowSkip":false}`, false, true},
		{"broken system file", `{}`, `{`, false, true},
	}
	for _, c := range cases {
		os.WriteFile(user, []byte(c.user), 0o644)
		os.Remove(system)
		if c.system != "" {
			os.WriteFile(system, []byte(c.system), 0o644)
		}
		got, err := LoadWithPolicy(user, system)
		if got.AllowSkip != c.allow || (err != nil) != c.err {
			t.Errorf("%s: allowSkip = %v, err = %v", c.name, got.AllowSkip, err)
		}
	}
}

func TestOldDefaultDBFollowsThePackage(t *testing.T) {
	defer func(old string) { DefaultDB = old }(DefaultDB)
	DefaultDB = "/var/lib/shared/db"
	p := filepath.Join(t.TempDir(), "c.json")
	for in, want := range map[string]string{volumeDB: DefaultDB, "my-volume": "my-volume"} {
		os.WriteFile(p, []byte(`{"dbVolume":"`+in+`"}`), 0o644)
		if c, err := Load(p); err != nil || c.DBVolume != want {
			t.Errorf("%s: got %q, %v", in, c.DBVolume, err)
		}
	}
}
