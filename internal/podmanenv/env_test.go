package podmanenv

import (
	"slices"
	"strings"
	"testing"
)

func TestHostIDForRoot(t *testing.T) {
	cases := []struct {
		m      string
		id     int
		nested bool
	}{
		{"         0          0 4294967295\n", 0, false},
		{"         0    1234567          1\n         1      10000      65536\n", 1234567, true},
		{"         0       1000          1\n", 1000, true},
	}
	for _, c := range cases {
		id, nested, err := hostIDForRoot(strings.NewReader(c.m))
		if err != nil || id != c.id || nested != c.nested {
			t.Errorf("%q: got %d %v %v", c.m, id, nested, err)
		}
	}
}

func TestBuildRootless(t *testing.T) {
	env := Build(Identity{Rootless: true, UID: 2147000001, GID: 2147000002}, []string{"PATH=/usr/bin"}, "/nonexistent-home/u/.local/share/containers/storage")
	for _, want := range []string{"PATH=/usr/bin", "_CONTAINERS_USERNS_CONFIGURED=done", "_CONTAINERS_ROOTLESS_UID=2147000001", "_CONTAINERS_ROOTLESS_GID=2147000002", "HOME=/nonexistent-home/u"} {
		if !slices.Contains(env, want) {
			t.Errorf("missing %q in %v", want, env)
		}
	}
}

func TestBuildRootful(t *testing.T) {
	env := Build(Identity{}, nil, "/var/lib/containers/storage")
	if !slices.Contains(env, "HOME=/root") {
		t.Errorf("rootful HOME missing: %v", env)
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "_CONTAINERS_") {
			t.Errorf("rootful env must not claim a user namespace: %s", kv)
		}
	}
}

func TestBuildRootfulInContainer(t *testing.T) {
	env := Build(Identity{Rootless: true, UID: 1234, GID: 1234}, nil, "/var/lib/containers/storage")
	if !slices.Contains(env, "HOME=/root") || slices.Contains(env, "_CONTAINERS_USERNS_CONFIGURED=done") {
		t.Errorf("got %v", env)
	}
}

func TestFilterCaller(t *testing.T) {
	got := filterCaller("HOME=/h\x00SECRET=x\x00XDG_DATA_HOME=\x00https_proxy=http://p\x00")
	if !slices.Equal(got, []string{"HOME=/h", "https_proxy=http://p"}) {
		t.Errorf("got %v", got)
	}
}
