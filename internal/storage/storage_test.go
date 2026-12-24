package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	layer = "0a201b6016328f7703782fc4959d72752cb25e365ae55e8b47570ecce4fdba7c"
	ctrID = "23485fa6fc9f902ea782a29b6d575adcf201293cdaefb5bcb55ca13fd3753603"
	imgID = "320994c3b997e2ec6433f717f153e108023c5bec8fefa8d76b83451d16d05ea8"
)

func TestLocateRoot(t *testing.T) {
	cases := map[string]Location{
		"/home/u/.local/share/containers/storage/overlay/" + layer + "/merged": {"/home/u/.local/share/containers/storage", "overlay", layer},
		"/var/lib/containers/storage/vfs/dir/" + layer:                         {"/var/lib/containers/storage", "vfs", layer},
		"/var/lib/containers/storage/btrfs/subvolumes/" + layer + "/":          {"/var/lib/containers/storage", "btrfs", layer},
	}
	for p, want := range cases {
		got, err := LocateRoot(p)
		if err != nil || got != want {
			t.Errorf("%s: got %+v %v", p, got, err)
		}
	}
	for _, p := range []string{"/my/rootfs", "/x/overlay/notanid/merged", "/x/overlay/" + layer + "/diff"} {
		if _, err := LocateRoot(p); err == nil {
			t.Errorf("%s: expected an error", p)
		}
	}
}

func TestContainerIDFromDir(t *testing.T) {
	if got := ContainerIDFromDir("/s/overlay-containers/" + ctrID + "/userdata"); got != ctrID {
		t.Errorf("got %q", got)
	}
	for _, d := range []string{"/", "/s/overlay-containers/" + ctrID, "/s/other/" + ctrID + "/userdata"} {
		if got := ContainerIDFromDir(d); got != "" {
			t.Errorf("%s: got %q", d, got)
		}
	}
}

func writeStore(t *testing.T, file string) Location {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "overlay-containers")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "containers.json"), []byte(`[{"id":"other","layer":"x","image":"y"}]`), 0o644)
	rec := `[{"id":"` + ctrID + `","image":"` + imgID + `","layer":"` + layer + `","metadata":"{\"image-name\":\"docker.io/library/alpine:latest\"}"}]`
	os.WriteFile(filepath.Join(dir, file), []byte(rec), 0o644)
	os.MkdirAll(filepath.Join(root, "overlay-images"), 0o755)
	os.WriteFile(filepath.Join(root, "overlay-images", "images.json"), []byte(`[{"id":"`+imgID+`","names":["ghcr.io/anchore/grype:v1","localhost:5000/grype:latest"],"digest":"sha256:aaa","digests":["sha256:aaa","sha256:bbb"]}]`), 0o644)
	return Location{GraphRoot: root, Driver: "overlay", Layer: layer}
}

func TestLookupVolatile(t *testing.T) {
	// podman run --rm containers live in volatile-containers.json.
	loc := writeStore(t, "volatile-containers.json")
	for _, id := range []string{ctrID, ""} { // by ID, then by layer
		c, err := Lookup(loc, id)
		if err != nil || c.ImageID != imgID || c.ImageName != "docker.io/library/alpine:latest" {
			t.Errorf("id %q: got %+v %v", id, c, err)
		}
	}
}

func TestLookupLayerMismatch(t *testing.T) {
	loc := writeStore(t, "volatile-containers.json")
	loc.Layer = strings.Repeat("f", 64)
	if _, err := Lookup(loc, ctrID); err == nil {
		t.Error("expected an error when root.path and the record disagree")
	}
}

func TestImageMatches(t *testing.T) {
	img, err := LookupImage(writeStore(t, "containers.json"), imgID)
	if err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]bool{
		"ghcr.io/anchore/grype:v1":            true,
		"localhost:5000/grype":                true, // no tag means latest
		"ghcr.io/anchore/grype:v2":            false,
		"ghcr.io/anchore/grype:v1@sha256:bbb": true,
		"ghcr.io/anchore/grype@sha256:aaa":    true,
		"ghcr.io/anchore/grype:v1@sha256:ccc": false, // the digest decides
	} {
		if got := img.Matches(ref); got != want {
			t.Errorf("%s: got %v", ref, got)
		}
	}
}
