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
	for _, bad := range []string{`{"onScanError":"maybe"}`, `{"threshold":11}`, `{"timeout":"soon"}`, `{"timeout":5}`, `{"only_fixed":true}`} {
		os.WriteFile(p, []byte(bad), 0o644)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: expected an error", bad)
		}
	}
}
