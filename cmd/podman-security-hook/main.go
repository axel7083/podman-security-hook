//go:build linux

// Command podman-security-hook is a podman precreate hook that blocks containers whose
// image has vulnerabilities above a CVSS threshold, scanning with grype through podman
// and caching results per image.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/axel7083/podman-security-hook/internal/cache"
	"github.com/axel7083/podman-security-hook/internal/config"
	"github.com/axel7083/podman-security-hook/internal/hook"
	"github.com/axel7083/podman-security-hook/internal/install"
	"github.com/axel7083/podman-security-hook/internal/podmanenv"
	"github.com/axel7083/podman-security-hook/internal/scanner"
	"github.com/axel7083/podman-security-hook/internal/spec"
)

// Set by the release build (-ldflags "-X main.version=...").
var (
	version = "dev"
	commit  = "none"
	// packaged is "true" in the RPM, which enables the hook for every user itself.
	packaged = ""
)

const usage = `podman-security-hook: block podman containers with vulnerable images.

Usage:
  podman-security-hook install [--skip-db]                     without the RPM: enable the hook for this user (root: for rootful podman)
  podman-security-hook uninstall                              undo install (keeps the settings file)
  podman-security-hook db update [--config FILE]              pull the scanner image and refresh the vulnerability DB
  podman-security-hook db status [--config FILE]              show the DB version the hook will use
  podman-security-hook last                                   show why the last container was blocked
  podman-security-hook cache list|show ID|rm ID|clear|dir     inspect or reset cached scan results
  podman-security-hook hook [--config FILE] [--rootful]       run as a precreate hook (called by podman)
  podman-security-hook version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "hook":
		err = runHook(args)
	case "install":
		err = runInstall(args)
	case "uninstall":
		err = runUninstall(args)
	case "db":
		err = runDB(args)
	case "cache":
		err = runCache(args)
	case "last":
		err = runLast(args)
	case "version", "--version":
		fmt.Printf("podman-security-hook %s (%s) %s/%s\n", version, commit, runtime.GOOS, runtime.GOARCH)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		if !errors.Is(err, hook.ErrBlocked) && !errors.Is(err, errReported) {
			fmt.Fprintf(os.Stderr, "podman-security-hook: %v\n", err)
		}
		os.Exit(1)
	}
}

// errReported means the message was already printed.
var errReported = errors.New("reported")

// defaultConfigPath is the user's own settings file while that user's own install is active,
// and the system one otherwise, as for the hook. A hook enabled for every user always gets the system one: rootless
// podman runs hooks as root in its user namespace.
func defaultConfigPath() string {
	system := install.DefaultPaths(false, "").Config
	if os.Geteuid() == 0 {
		return system
	}
	home, _ := os.UserHomeDir()
	own := install.DefaultPaths(true, home)
	if _, err := os.Stat(filepath.Join(own.HooksDir, install.HookFileName)); err != nil {
		return system
	}
	return own.Config
}

func loadConfig(fs *flag.FlagSet, args []string) (config.Config, error) {
	path := fs.String("config", defaultConfigPath(), "settings file")
	if err := fs.Parse(args); err != nil {
		return config.Config{}, err
	}
	return config.LoadWithPolicy(*path, install.DefaultPaths(false, "").Config)
}

func runHook(args []string) error {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	rootful := fs.Bool("rootful", false, "podman is rootful (default: detect from the user namespace)")
	verbose := fs.Bool("verbose", false, "log decisions to stderr")
	cfg, err := loadConfig(fs, args)
	h := &hook.Hook{
		Config:       cfg,
		Verbose:      *verbose,
		Stdout:       os.Stdout,
		Stderr:       os.Stderr,
		BaseEnv:      append(os.Environ(), podmanenv.CallerEnv()...),
		Getwd:        os.Getwd,
		Now:          time.Now,
		Ident:        podmanenv.Detect,
		Scan:         scanner.Scan,
		CallerOutput: openCallerOutput,
	}
	if *rootful {
		// The user namespace can't tell rootful podman inside a container from rootless.
		h.Ident = func() podmanenv.Identity { return podmanenv.Identity{} }
	}
	if err != nil {
		h.ConfigErr = err
	}
	err = h.Run(os.Stdin)
	if err != nil {
		return errReported // the hook already explained on stderr
	}
	return nil
}

func installPaths() (install.Paths, error) {
	if os.Geteuid() == 0 {
		return install.DefaultPaths(false, ""), nil
	}
	home, err := os.UserHomeDir()
	return install.DefaultPaths(true, home), err
}

func runInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	skipDB := fs.Bool("skip-db", false, "don't wait for the scanner image and vulnerability DB (the timer loads them)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if packaged == "true" {
		return errors.New("nothing to do: the package already enables the hook for every user.\nSettings are in /etc/podman-security-hook/config.json. If you used install before, run uninstall to remove your own setup")
	}
	p, err := installPaths()
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cfg, err := config.Load(p.Config) // defaults when the file doesn't exist yet
	if err != nil {
		return err
	}
	if p.Rootful {
		// Older versions ignore containers.rootful.conf.d: the hook would silently never run.
		v, err := podmanOutput(cfg, "version", "--format", "{{.Client.Version}}")
		if err != nil {
			return err
		}
		major, _, _ := strings.Cut(v, ".")
		if n, err := strconv.Atoi(major); err != nil || n < 6 {
			return fmt.Errorf("rootful install needs podman 6 or later, found %s", v)
		}
	}
	// Load the DB before enabling the hook: once the hook is active, every container start
	// needs the DB.
	if !*skipDB {
		if err := dbUpdate(cfg); err != nil {
			return fmt.Errorf("load the vulnerability DB (hook not installed): %w", err)
		}
	}
	if err := install.Run(p, cfg, self, os.Stdout); err != nil {
		return err
	}
	if err := enableTimer(); err != nil {
		// The hook itself works without systemd.
		fmt.Fprintf(os.Stderr, "warning: automatic DB updates are off: %v\nrun `%s db update` regularly instead\n", err, p.Binary)
	} else {
		fmt.Println("enabled", install.TimerName, "(DB update at boot and every 12 hours)")
		if u, err := user.Current(); err == nil && os.Geteuid() != 0 {
			if _, err := os.Stat("/var/lib/systemd/linger/" + u.Username); err != nil {
				fmt.Println("note: it runs while you are logged in; to run it from boot: loginctl enable-linger")
			}
		}
	}
	if *skipDB {
		fmt.Printf("skipped DB: containers may be blocked until it is loaded; to load it now: %s db update\n", p.Binary)
	}
	return nil
}

// systemctl talks to the user's systemd for rootless podman, the system one for root.
func systemctl(args ...string) error {
	if os.Geteuid() != 0 {
		args = append([]string{"--user"}, args...)
	}
	if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func enableTimer() error {
	if err := systemctl("daemon-reload"); err != nil { // generates the service from the quadlet
		return err
	}
	return systemctl("enable", "--now", install.TimerName)
}

func runUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	p, err := installPaths()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p.Timer); err == nil {
		if err := systemctl("disable", "--now", install.TimerName); err != nil {
			fmt.Fprintf(os.Stderr, "warning: %v\n", err)
		}
		defer func() {
			_ = systemctl("daemon-reload")
			if packaged == "true" && p.Rootful {
				// The package has a timer of the same name, which was disabled too.
				if err := systemctl("enable", "--now", install.TimerName); err != nil {
					fmt.Fprintf(os.Stderr, "warning: %v\n", err)
				}
			}
		}()
	}
	return install.Uninstall(p, os.Stdout)
}

// podman runs podman with the user's terminal for progress output.
func podman(cfg config.Config, args ...string) error {
	cmd := exec.Command(cfg.Podman, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func podmanOutput(cfg config.Config, args ...string) (string, error) {
	var out, errb bytes.Buffer
	cmd := exec.Command(cfg.Podman, args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("podman %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// ownContainer keeps the hook away from the DB maintenance containers: they must run even
// when the DB is missing or stale, and when allowSkip is false. The skip annotation is for
// hooks up to v0.1.0, which may still be active during an upgrade.
var ownContainer = []string{
	"--annotation=" + spec.AnnotationScanner + "=true",
	"--annotation=" + spec.AnnotationSkip + "=true",
}

func dbUpdate(cfg config.Config) error {
	if cfg.SharedDB() {
		return updateSharedDB(cfg)
	}
	if err := ensureImage(cfg); err != nil {
		return err
	}
	if _, err := podmanOutput(cfg, "volume", "create", "--ignore", cfg.DBVolume); err != nil {
		return err
	}
	// Results cached with the previous DB are invalidated by digest on the next start.
	return grypeDB(cfg, cfg.DBVolume+":/db", true, "update")
}

func ensureImage(cfg config.Config) error {
	if _, err := podmanOutput(cfg, "image", "exists", cfg.ScannerImage); err == nil {
		return nil
	}
	return podman(cfg, "pull", cfg.ScannerImage)
}

// grypeDBCommand prepares "grype db ARGS" with the DB mount given.
func grypeDBCommand(cfg config.Config, mount string, network bool, args ...string) *exec.Cmd {
	a := append([]string{"run", "--rm", "--pull=never", "--security-opt", "label=disable"}, ownContainer...)
	if !network {
		a = append(a, "--network=none")
	}
	a = append(a, "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false", "-e", "GRYPE_DB_CACHE_DIR=/db", "-v", mount, cfg.ScannerImage, "db")
	return exec.Command(cfg.Podman, append(a, args...)...)
}

func grypeDB(cfg config.Config, mount string, network bool, args ...string) error {
	cmd := grypeDBCommand(cfg, mount, network, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func runDB(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: db update|status")
	}
	cfg, err := loadConfig(flag.NewFlagSet("db", flag.ContinueOnError), args[1:])
	if err != nil {
		return err
	}
	switch args[0] {
	case "update":
		return dbUpdate(cfg)
	case "status":
		var mount, digest string
		if cfg.SharedDB() {
			mount, digest, err = scanner.SharedDB(cfg.DBVolume)
		} else {
			mount = cfg.DBVolume
			var mp string
			if mp, err = podmanOutput(cfg, "volume", "inspect", "--format", "{{.Mountpoint}}", cfg.DBVolume); err == nil {
				digest, err = scanner.DBDigest(mp)
			}
		}
		if err != nil {
			return err
		}
		fmt.Printf("DB     %s\ndigest %s\n", mount, digest)
		if err := ensureImage(cfg); err != nil { // the DB service pulls it for root only
			return err
		}
		return grypeDB(cfg, mount+":/db:ro", false, "status")
	}
	return fmt.Errorf("unknown db command %q", args[0])
}

func stateDir(cfg config.Config) (string, error) {
	if cfg.StateDir != "" {
		return cfg.StateDir, nil
	}
	root, err := podmanOutput(cfg, "info", "--format", "{{.Store.GraphRoot}}")
	if err != nil {
		return "", err
	}
	return hook.StateDir(cfg, root), nil
}

func cacheStore(cfg config.Config) (cache.Store, error) {
	dir, err := stateDir(cfg)
	return cache.Store{Dir: hook.CacheDir(dir)}, err
}

func runLast(args []string) error {
	cfg, err := loadConfig(flag.NewFlagSet("last", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	dir, err := stateDir(cfg)
	if err != nil {
		return err
	}
	r, err := hook.LastReport(hook.ReportsDir(dir))
	if err != nil {
		return err
	}
	if r == nil {
		fmt.Println("no container has been blocked")
		return nil
	}
	fmt.Printf("time      %s\ncontainer %s\nimage     %s %s\n", r.Time.Local().Format(time.DateTime), r.ContainerID, r.ImageName, r.ImageID)
	if r.Error != "" {
		fmt.Printf("reason    scan failed: %s\n", r.Error)
		return nil
	}
	fmt.Printf("reason    %d vulnerabilities with CVSS > %.1f\n\n", len(r.Blocking), r.Threshold)
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tCVSS\tSEVERITY\tPACKAGE\tVERSION\tFIX")
	for _, f := range r.Blocking {
		fmt.Fprintf(w, "%s\t%.1f\t%s\t%s\t%s\t%s\n", f.ID, f.Score, f.Severity, f.Package, f.Version, strings.Join(f.FixVersions, ","))
	}
	return w.Flush()
}

func findEntry(s cache.Store, prefix string) (*cache.Entry, error) {
	entries, err := s.List()
	if err != nil {
		return nil, err
	}
	var found *cache.Entry
	for _, e := range entries {
		if strings.HasPrefix(e.ImageID, prefix) || e.ImageName == prefix {
			if found != nil {
				return nil, fmt.Errorf("%q matches several images", prefix)
			}
			found = e
		}
	}
	if found == nil {
		return nil, fmt.Errorf("no cached scan for %q", prefix)
	}
	return found, nil
}

func runCache(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cache list|show ID|rm ID|clear|dir")
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("cache", flag.ContinueOnError)
	cfg, err := loadConfig(fs, rest)
	if err != nil {
		return err
	}
	rest = fs.Args()
	s, err := cacheStore(cfg)
	if err != nil {
		return err
	}
	policy := scanner.Policy{Threshold: cfg.Threshold, OnlyFixed: cfg.OnlyFixed, Ignore: cfg.Ignore}
	switch sub {
	case "list":
		entries, err := s.List()
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "IMAGE ID\tIMAGE\tFINDINGS\tBLOCKING\tSCANNED\tTOOK")
		for _, e := range entries {
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%s\t%s\n", e.ImageID[:12], e.ImageName, len(e.Result.Findings),
				len(policy.Blocking(e.Result.Findings)), e.ScannedAt.Local().Format(time.DateTime),
				(time.Duration(e.DurationMS) * time.Millisecond).String())
		}
		return w.Flush()
	case "show":
		if len(rest) != 1 {
			return errors.New("usage: cache show IMAGE-ID-PREFIX")
		}
		e, err := findEntry(s, rest[0])
		if err != nil {
			return err
		}
		fmt.Printf("image   %s %s\ndistro  %s\nscanned %s with %s (db %s)\n\n", e.ImageID, e.ImageName,
			e.Result.Distro, e.ScannedAt.Local().Format(time.DateTime), e.ScannerImage, e.DBDigest)
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tCVSS\tSEVERITY\tPACKAGE\tVERSION\tFIX\tBLOCKS")
		for _, f := range e.Result.Findings {
			b := ""
			if policy.Blocks(f) {
				b = "yes"
			}
			fmt.Fprintf(w, "%s\t%.1f\t%s\t%s\t%s\t%s\t%s\n", f.ID, f.Score, f.Severity, f.Package, f.Version,
				strings.Join(f.FixVersions, ","), b)
		}
		return w.Flush()
	case "rm":
		if len(rest) != 1 {
			return errors.New("usage: cache rm IMAGE-ID-PREFIX")
		}
		e, err := findEntry(s, rest[0])
		if err != nil {
			return err
		}
		return s.Remove(e.ImageID)
	case "clear":
		return s.Clear()
	case "dir":
		fmt.Println(filepath.Clean(s.Dir))
		return nil
	}
	return fmt.Errorf("unknown cache command %q", sub)
}
