package cache

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/axel7083/podman-security-hook/internal/scanner"
)

var id = strings.Repeat("a", 64)

func TestValid(t *testing.T) {
	now := time.Now()
	e := &Entry{ScannerImage: "s", DBDigest: "d1", ScannedAt: now.Add(-time.Hour), Result: &scanner.Result{}}
	cases := []struct {
		name string
		k    Key
		want bool
	}{
		{"same DB", Key{ScannerImage: "s", DBDigest: "d1"}, true},
		{"DB updated", Key{ScannerImage: "s", DBDigest: "d2"}, false},
		{"scanner changed", Key{ScannerImage: "s2", DBDigest: "d1"}, false},
		{"unknown DB, within TTL", Key{ScannerImage: "s", TTL: 2 * time.Hour}, true},
		{"unknown DB, expired", Key{ScannerImage: "s", TTL: 30 * time.Minute}, false},
	}
	for _, c := range cases {
		if got := e.Valid(c.k, now); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
	var nilEntry *Entry
	if nilEntry.Valid(Key{ScannerImage: "s"}, now) {
		t.Error("nil entry must be invalid")
	}
}

func TestStoreRoundTrip(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if e, err := s.Get(id); e != nil || err != nil {
		t.Fatalf("empty store: %v %v", e, err)
	}
	in := &Entry{ImageID: id, ScannerImage: "s", Result: &scanner.Result{Findings: []scanner.Finding{{ID: "CVE-1", Score: 9}}}}
	if err := s.Put(in); err != nil {
		t.Fatal(err)
	}
	out, err := s.Get(id)
	if err != nil || out == nil || out.Result.Findings[0].ID != "CVE-1" {
		t.Fatalf("got %+v %v", out, err)
	}
	if l, _ := s.List(); len(l) != 1 {
		t.Errorf("list = %d entries", len(l))
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.Get(id); e != nil {
		t.Error("entry survived Clear")
	}
	os.WriteFile(filepath.Join(s.Dir, id+".json"), []byte(`{"imageId":"x","result":null}`), 0o600)
	if e, err := s.Get(id); e != nil || err != nil {
		t.Errorf("malformed entry: %v %v, want a miss", e, err)
	}
	if _, err := s.Get("../etc/passwd"); err == nil {
		t.Error("expected invalid ID to be rejected")
	}
}

func TestLockSerializes(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	var inside, maxInside int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			unlock, err := s.Lock(id)
			if err != nil {
				t.Error(err)
				return
			}
			n := atomic.AddInt32(&inside, 1)
			for {
				m := atomic.LoadInt32(&maxInside)
				if n <= m || atomic.CompareAndSwapInt32(&maxInside, m, n) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			atomic.AddInt32(&inside, -1)
			unlock()
		}()
	}
	wg.Wait()
	if maxInside != 1 {
		t.Errorf("%d holders at once", maxInside)
	}
}
