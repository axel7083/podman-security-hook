package scanner

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func load(t *testing.T) *Result {
	t.Helper()
	b, err := os.ReadFile("testdata/grype.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestParse(t *testing.T) {
	r := load(t)
	if r.Distro != "alpine 3.24.2" {
		t.Errorf("distro = %q", r.Distro)
	}
	if len(r.Findings) != 4 {
		t.Fatalf("got %d findings", len(r.Findings))
	}
	// Highest score first; related vulnerability scores count.
	if f := r.Findings[0]; f.ID != "CVE-2026-0001" || f.Score != 9.8 || f.FixState != "fixed" {
		t.Errorf("first finding = %+v", f)
	}
	if f := r.Findings[3]; f.ID != "GHSA-xxxx" || f.Score != 0 {
		t.Errorf("last finding = %+v", f)
	}
}

func ids(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}

func TestPolicy(t *testing.T) {
	r := load(t)
	cases := []struct {
		name string
		p    Policy
		want []string
	}{
		{"strictly above threshold", Policy{Threshold: 7.0}, []string{"CVE-2026-0001", "CVE-2026-0002"}},
		{"high threshold", Policy{Threshold: 9.0}, []string{"CVE-2026-0001"}},
		{"only fixed", Policy{Threshold: 7.0, OnlyFixed: true}, []string{"CVE-2026-0001"}},
		{"ignore, case-insensitive", Policy{Threshold: 7.0, Ignore: []string{"cve-2026-0001"}}, []string{"CVE-2026-0002"}},
		{"ignore by related ID", Policy{Threshold: 7.0, Ignore: []string{"CVE-2026-9999"}}, []string{"CVE-2026-0002"}},
		{"threshold 10 never blocks", Policy{Threshold: 10}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ids(c.p.Blocking(r.Findings)); !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestArgs(t *testing.T) {
	a := Args(Options{Image: "img@sha256:abc", DBVolume: "db", RootPath: "/r"})
	for _, want := range []string{"--pull=never", "--network=none", "label=disable", "db:/db:ro", "/r:/scan:ro", "io.podman-security-hook.scanner=true"} {
		if !slices.Contains(a, want) {
			t.Errorf("missing %q in %v", want, a)
		}
	}
	// The image must be followed by "dir:/scan": the hook's scanner skip rule relies on
	// process.args starting with /grype dir:/scan.
	i := slices.Index(a, "img@sha256:abc")
	if i < 0 || a[i+1] != "dir:/scan" {
		t.Errorf("image not followed by dir:/scan: %v", a)
	}
}

func TestDBDigest(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "vol", "_data")

	if _, err := DBDigest(data); err != ErrNoDB {
		t.Errorf("missing volume: err = %v, want ErrNoDB", err)
	}
	if err := os.MkdirAll(data, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := DBDigest(data); err != ErrNoDB {
		t.Errorf("empty volume: err = %v, want ErrNoDB", err)
	}
	for schema, digest := range map[string]string{"5": "old", "6": "six", "10": "ten"} {
		os.MkdirAll(filepath.Join(data, schema), 0o755)
		os.WriteFile(filepath.Join(data, schema, "import.json"), []byte(`{"digest":"`+digest+`"}`), 0o644)
	}
	if d, err := DBDigest(data); err != nil || d != "ten" {
		t.Errorf("got %q, %v; want highest schema (numeric) digest", d, err)
	}
}

func TestSharedDB(t *testing.T) {
	base := t.TempDir()
	link := filepath.Join(base, "db")
	if _, _, err := SharedDB(link); err != ErrNoDB {
		t.Errorf("nothing there: %v", err)
	}
	dir := filepath.Join(base, "db-123")
	os.MkdirAll(filepath.Join(dir, "6"), 0o755)
	if _, _, err := SharedDB(link); err != ErrNoDB {
		t.Errorf("leftover of an interrupted download: %v", err)
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
	if _, _, err := SharedDB(link); err != ErrDBLoading {
		t.Errorf("first download: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "6", "import.json"), []byte(`{"digest":"d"}`), 0o644)
	if err := os.Symlink("db-123", link); err != nil {
		t.Fatal(err)
	}
	got, digest, err := SharedDB(link)
	want, _ := filepath.EvalSymlinks(dir)
	if err != nil || got != want || digest != "d" {
		t.Errorf("got %q %q %v", got, digest, err)
	}
}
