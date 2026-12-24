// Package storage resolves which image a container comes from by reading
// containers/storage metadata files directly.
//
// The hook runs while podman holds the container lock, so it must not call
// "podman inspect" on the starting container (deadlock). Reading containers.json is
// lock-free: containers/storage replaces it atomically.
package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Container is what the hook learns about the starting container.
type Container struct {
	ID        string
	ImageID   string // empty for --rootfs containers
	ImageName string // name the container was created from, when recorded
	Layer     string
}

// Location of the container in containers/storage.
type Location struct {
	GraphRoot string // e.g. /var/lib/containers/storage
	Driver    string // e.g. overlay
	Layer     string // the container's read-write layer ID
}

var idRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// LocateRoot parses root.path. Supported shapes:
//
//	<graphroot>/overlay/<layer>/merged
//	<graphroot>/vfs/dir/<layer>
//	<graphroot>/btrfs/subvolumes/<layer>
//	<graphroot>/zfs/graph/<layer>
func LocateRoot(rootPath string) (Location, error) {
	p := filepath.Clean(rootPath)
	parts := strings.Split(p, string(filepath.Separator))
	n := len(parts)
	try := func(driver string, tail ...string) (Location, bool) {
		// parts: ... driver [mid] <id> [merged]
		k := len(tail)
		if n < k+2 {
			return Location{}, false
		}
		idx := -1
		for i, t := range tail {
			if t == "<id>" {
				idx = i
			} else if parts[n-k+i] != t {
				return Location{}, false
			}
		}
		if parts[n-k-1] != driver || !idRe.MatchString(parts[n-k+idx]) {
			return Location{}, false
		}
		return Location{
			GraphRoot: string(filepath.Separator) + filepath.Join(parts[:n-k-1]...),
			Driver:    driver,
			Layer:     parts[n-k+idx],
		}, true
	}
	for _, c := range [][]string{
		{"overlay", "<id>", "merged"},
		{"vfs", "dir", "<id>"},
		{"btrfs", "subvolumes", "<id>"},
		{"zfs", "graph", "<id>"},
	} {
		if l, ok := try(c[0], c[1:]...); ok {
			return l, nil
		}
	}
	return Location{}, fmt.Errorf("root.path %q is not inside a known containers/storage layout (--rootfs container?)", rootPath)
}

// ContainerIDFromDir extracts the container ID from podman's hook working directory,
// <graphroot>/<driver>-containers/<id>/userdata. Returns "" if dir doesn't match.
func ContainerIDFromDir(dir string) string {
	dir = filepath.Clean(dir)
	if filepath.Base(dir) != "userdata" {
		return ""
	}
	id := filepath.Base(filepath.Dir(dir))
	if !idRe.MatchString(id) || !strings.HasSuffix(filepath.Base(filepath.Dir(filepath.Dir(dir))), "-containers") {
		return ""
	}
	return id
}

type record struct {
	ID       string `json:"id"`
	Image    string `json:"image"`
	Layer    string `json:"layer"`
	Metadata string `json:"metadata"`
}

// containerFiles are the records containers/storage keeps per driver: containers.json for
// regular containers and volatile-containers.json for transient ones (podman run --rm).
var containerFiles = []string{"containers.json", "volatile-containers.json"}

// Lookup finds the container in <graphroot>/<driver>-containers/{,volatile-}containers.json,
// by ID when known, otherwise by its read-write layer.
func Lookup(loc Location, containerID string) (Container, error) {
	dir := filepath.Join(loc.GraphRoot, loc.Driver+"-containers")
	var firstErr error
	for _, name := range containerFiles {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			if firstErr == nil && !errors.Is(err, fs.ErrNotExist) {
				firstErr = err
			}
			continue
		}
		var recs []record
		if err := json.Unmarshal(b, &recs); err != nil {
			return Container{}, fmt.Errorf("parse %s: %w", name, err)
		}
		for _, r := range recs {
			if (containerID != "" && r.ID == containerID) || (containerID == "" && r.Layer == loc.Layer) {
				return r.container(loc)
			}
		}
	}
	if firstErr != nil {
		return Container{}, firstErr
	}
	return Container{}, errors.New("container not found in containers/storage")
}

func (r record) container(loc Location) (Container, error) {
	if r.Layer != loc.Layer {
		return Container{}, fmt.Errorf("container %s uses layer %s, root.path points at %s", r.ID, r.Layer, loc.Layer)
	}
	c := Container{ID: r.ID, ImageID: r.Image, Layer: r.Layer}
	var md struct {
		ImageName string `json:"image-name"`
	}
	if json.Unmarshal([]byte(r.Metadata), &md) == nil {
		c.ImageName = md.ImageName
	}
	return c, nil
}

// VolumeDataDir returns the host directory of a local-driver podman volume.
func VolumeDataDir(graphRoot, volume string) string {
	return filepath.Join(graphRoot, "volumes", volume, "_data")
}

// Image is what containers/storage records about an image.
type Image struct {
	ID      string   `json:"id"`
	Names   []string `json:"names"`
	Digest  string   `json:"digest"`
	Digests []string `json:"digests"`
}

// LookupImage reads <graphroot>/<driver>-images/images.json.
func LookupImage(loc Location, imageID string) (Image, error) {
	b, err := os.ReadFile(filepath.Join(loc.GraphRoot, loc.Driver+"-images", "images.json"))
	if err != nil {
		return Image{}, err
	}
	var imgs []Image
	if err := json.Unmarshal(b, &imgs); err != nil {
		return Image{}, fmt.Errorf("parse images.json: %w", err)
	}
	for _, i := range imgs {
		if i.ID == imageID {
			return i, nil
		}
	}
	return Image{}, errors.New("image not found in images.json")
}

// Matches reports whether the image is ref ("name:tag", "name@sha256:...", or
// "name:tag@sha256:..."). With a digest, the digest decides; otherwise the name does.
func (i Image) Matches(ref string) bool {
	name, digest, _ := strings.Cut(ref, "@")
	if digest != "" {
		if i.Digest == digest {
			return true
		}
		for _, d := range i.Digests {
			if d == digest {
				return true
			}
		}
		return false
	}
	// Names in storage always have a tag.
	if !strings.Contains(name[strings.LastIndex(name, "/")+1:], ":") {
		name += ":latest"
	}
	for _, n := range i.Names {
		if n == name {
			return true
		}
	}
	return false
}
