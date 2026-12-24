// Package podmanenv builds the environment for the nested "podman run".
//
// Podman gives hooks only the variables listed in the hook JSON's "env" field. For rootless
// podman the hook runs as uid 0 inside the user's user namespace, and a nested podman would
// then believe it is rootful. We rebuild the variables podman uses to detect that it is
// already inside its rootless namespace.
package podmanenv

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// Identity describes the user podman runs for.
type Identity struct {
	Rootless bool
	UID, GID int // host IDs; meaningful when Rootless
}

// hostIDForRoot returns the host ID mapped to ID 0 in an id_map file, and whether the
// map is a partial (rootless) mapping.
func hostIDForRoot(r io.Reader) (int, bool, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 || f[0] != "0" {
			continue
		}
		host, err := strconv.Atoi(f[1])
		if err != nil {
			return 0, false, err
		}
		size, err := strconv.ParseUint(f[2], 10, 64)
		if err != nil {
			return 0, false, err
		}
		// The initial namespace maps 0 0 4294967295.
		return host, !(host == 0 && size == 4294967295), nil
	}
	return 0, false, sc.Err()
}

func readMap(path string) (int, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false, err
	}
	defer f.Close()
	return hostIDForRoot(f)
}

// Detect inspects /proc/self/{uid,gid}_map. On systems without /proc (not Linux) it
// reports rootful.
func Detect() Identity {
	uid, nested, err := readMap("/proc/self/uid_map")
	if err != nil || !nested || uid == 0 {
		return Identity{}
	}
	gid, _, err := readMap("/proc/self/gid_map")
	if err != nil {
		gid = uid
	}
	return Identity{Rootless: true, UID: uid, GID: gid}
}

// Build returns the environment for the nested podman. graphRoot is used to guess HOME
// when the passwd entry can't be read.
func Build(id Identity, base []string, graphRoot string) []string {
	env := map[string]string{}
	for _, kv := range base {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	if env["PATH"] == "" {
		env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	// The user namespace of rootful podman in a container looks rootless; its storage doesn't.
	if graphRoot == "/var/lib/containers/storage" {
		id = Identity{}
	}
	if id.Rootless {
		env["_CONTAINERS_USERNS_CONFIGURED"] = "done"
		env["_CONTAINERS_ROOTLESS_UID"] = strconv.Itoa(id.UID)
		env["_CONTAINERS_ROOTLESS_GID"] = strconv.Itoa(id.GID)
		if env["HOME"] == "" {
			env["HOME"] = homeFor(id.UID, graphRoot)
		}
		if env["XDG_RUNTIME_DIR"] == "" {
			if d := fmt.Sprintf("/run/user/%d", id.UID); isDir(d) {
				env["XDG_RUNTIME_DIR"] = d
			}
		}
	} else if env["HOME"] == "" {
		env["HOME"] = "/root"
	}
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	return out
}

func homeFor(uid int, graphRoot string) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil && u.HomeDir != "" {
		return u.HomeDir
	}
	// Default rootless graphroot: $HOME/.local/share/containers/storage
	suffix := filepath.Join(".local", "share", "containers", "storage")
	if strings.HasSuffix(graphRoot, string(filepath.Separator)+suffix) {
		return strings.TrimSuffix(graphRoot, string(filepath.Separator)+suffix)
	}
	return "/"
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}
