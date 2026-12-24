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
	Rootful  bool
	Packaged bool   // Binary belongs to a system package: never copy or delete it
	Binary   string // the hook executable
	Config   string // settings file
	HooksDir string // directory holding the hook JSON
	DropIn   string // containers.conf drop-in setting hooks_dir
	Quadlet  string // quadlet that updates the vulnerability DB
	Timer    string // systemd timer that starts it
}

// HookFileName is the hook JSON file name inside HooksDir.
const HookFileName = "podman-security-hook.json"

// DefaultPaths returns the standard locations. By default podman reads at most
// /usr/share/containers/oci/hooks.d, which belongs to packages, hence the drop-in.
// The rootful one goes in containers.rootful.conf.d (podman 6+): rootless podman also reads
// /etc/containers/containers.conf.d, and would load the hook for every user.
func DefaultPaths(rootless bool, home string) Paths {
	if !rootless {
		return Paths{
			Rootful:  true,
			Binary:   "/usr/local/libexec/podman-security-hook",
			Config:   "/etc/podman-security-hook/config.json",
			HooksDir: "/etc/containers/oci/hooks.d",
			DropIn:   "/etc/containers/containers.rootful.conf.d/50-podman-security-hook.conf",
			Quadlet:  "/etc/containers/systemd/" + QuadletFileName,
			Timer:    "/etc/systemd/system/" + TimerName,
		}
	}
	return Paths{
		Binary:   filepath.Join(home, ".local", "libexec", "podman-security-hook"),
		Config:   filepath.Join(home, ".config", "podman-security-hook", "config.json"),
		HooksDir: filepath.Join(home, ".config", "containers", "oci", "hooks.d"),
		DropIn:   filepath.Join(home, ".config", "containers", "containers.conf.d", "50-podman-security-hook.conf"),
		Quadlet:  filepath.Join(home, ".config", "containers", "systemd", QuadletFileName),
		Timer:    filepath.Join(home, ".config", "systemd", "user", TimerName),
	}
}

// ForPackage returns p for a binary owned by a system package, so that package upgrades
// update what the hook runs.
func (p Paths) ForPackage(binary string) Paths {
	p.Packaged, p.Binary = true, binary
	return p
}

// HookJSON is the OCI hook definition (podman hooks schema 1.0.0).
func HookJSON(p Paths) ([]byte, error) {
	args := []string{"podman-security-hook", "hook", "--config", p.Config}
	if p.Rootful {
		args = append(args, "--rootful")
	}
	h := map[string]any{
		"version": "1.0.0",
		"hook": map[string]any{
			"path": p.Binary,
			"args": args,
			"env":  []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		},
		"when":   map[string]any{"always": true},
		"stages": []string{"precreate"},
	}
	return json.MarshalIndent(h, "", "  ")
}

// DropInContent adds hooksDir to podman's hook directories. append keeps the default ones,
// so hooks installed by packages still run.
func DropInContent(hooksDir string) string {
	b, _ := json.Marshal(hooksDir) // a JSON string is a valid TOML basic string here
	return "# Written by podman-security-hook install\n[engine]\nhooks_dir = [" + string(b) + ", {append=true}]\n"
}

// Run installs the files. self is the running executable, copied to p.Binary; cfg is the
// loaded settings. An existing settings file is kept.
func Run(p Paths, cfg config.Config, self string, out io.Writer) error {
	if !p.Packaged {
		if err := copyExecutable(self, p.Binary); err != nil {
			return fmt.Errorf("install binary: %w", err)
		}
		fmt.Fprintf(out, "installed %s\n", p.Binary)
	}

	if _, err := os.Stat(p.Config); errors.Is(err, fs.ErrNotExist) {
		b, _ := json.MarshalIndent(cfg, "", "  ")
		if err := writeFile(p.Config, append(b, '\n'), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote %s\n", p.Config)
	} else {
		fmt.Fprintf(out, "kept existing %s\n", p.Config)
	}

	for path, content := range map[string]string{p.Quadlet: QuadletContent(cfg), p.Timer: TimerContent} {
		if err := writeFile(path, []byte(content), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote %s\n", path)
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

	if err := writeFile(p.DropIn, []byte(DropInContent(p.HooksDir)), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(out, "wrote %s\n", p.DropIn)
	return nil
}

// Uninstall removes what Run wrote, except the settings file.
func Uninstall(p Paths, out io.Writer) error {
	files := []string{filepath.Join(p.HooksDir, HookFileName), p.DropIn, p.Timer, p.Quadlet}
	if !p.Packaged {
		files = append(files, p.Binary)
	}
	for _, f := range files {
		if err := os.Remove(f); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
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
