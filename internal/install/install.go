// Package install puts the hook in place on a Linux host (or inside a podman machine).
package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/axel7083/podman-security-hook/internal/config"
)

// Paths says where each file goes.
type Paths struct {
	Binary   string // the hook executable
	Config   string // settings file
	HooksDir string // directory holding the hook JSON
	DropIn   string // containers.conf drop-in setting hooks_dir; "" for rootful
}

// HookFileName is the hook JSON file name inside HooksDir.
const HookFileName = "podman-security-hook.json"

// DefaultPaths returns the standard locations. Rootless podman loads no hooks unless
// hooks_dir is set in containers.conf, hence the drop-in.
func DefaultPaths(rootless bool, home string) Paths {
	if !rootless {
		return Paths{
			Binary:   "/usr/local/libexec/podman-security-hook",
			Config:   "/etc/podman-security-hook/config.json",
			HooksDir: "/etc/containers/oci/hooks.d",
		}
	}
	return Paths{
		Binary:   filepath.Join(home, ".local", "libexec", "podman-security-hook"),
		Config:   filepath.Join(home, ".config", "podman-security-hook", "config.json"),
		HooksDir: filepath.Join(home, ".config", "containers", "oci", "hooks.d"),
		DropIn:   filepath.Join(home, ".config", "containers", "containers.conf.d", "50-podman-security-hook.conf"),
	}
}

// HookJSON is the OCI hook definition (podman hooks schema 1.0.0).
func HookJSON(p Paths) ([]byte, error) {
	h := map[string]any{
		"version": "1.0.0",
		"hook": map[string]any{
			"path": p.Binary,
			"args": []string{"podman-security-hook", "hook", "--config", p.Config},
			"env":  []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		},
		"when":   map[string]any{"always": true},
		"stages": []string{"precreate"},
	}
	return json.MarshalIndent(h, "", "  ")
}

// DropInContent sets hooks_dir for rootless podman.
func DropInContent(hooksDir string) string {
	b, _ := json.Marshal(hooksDir) // a JSON string is a valid TOML basic string here
	return "# Written by podman-security-hook install\n[engine]\nhooks_dir = [" + string(b) + "]\n"
}

// Run installs the files. self is the running executable, copied to p.Binary.
// An existing settings file is kept.
func Run(p Paths, self string, out io.Writer) error {
	if err := copyExecutable(self, p.Binary); err != nil {
		return fmt.Errorf("install binary: %w", err)
	}
	fmt.Fprintf(out, "installed %s\n", p.Binary)

	if _, err := os.Stat(p.Config); errors.Is(err, fs.ErrNotExist) {
		b, _ := json.MarshalIndent(config.Default(), "", "  ")
		if err := writeFile(p.Config, append(b, '\n'), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote %s\n", p.Config)
	} else {
		fmt.Fprintf(out, "kept existing %s\n", p.Config)
	}

	hj, err := HookJSON(p)
	if err != nil {
		return err
	}
	hookFile := filepath.Join(p.HooksDir, HookFileName)
	if err := writeFile(hookFile, append(hj, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "wrote %s\n", hookFile)

	if p.DropIn != "" {
		if err := writeFile(p.DropIn, []byte(DropInContent(p.HooksDir)), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote %s (rootless podman loads no hooks without hooks_dir)\n", p.DropIn)
	}
	return nil
}

// Uninstall removes what Run wrote, except the settings file.
func Uninstall(p Paths, out io.Writer) error {
	for _, f := range []string{filepath.Join(p.HooksDir, HookFileName), p.DropIn, p.Binary} {
		if f == "" {
			continue
		}
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		fmt.Fprintf(out, "removed %s\n", f)
	}
	return nil
}

func writeFile(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func copyExecutable(src, dst string) error {
	if s, err := filepath.EvalSymlinks(src); err == nil {
		src = s
	}
	if d, err := filepath.EvalSymlinks(dst); err == nil && d == src {
		return nil // already running the installed copy
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst) // rename, so a running hook keeps its old inode
}
