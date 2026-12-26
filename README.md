# podman-security-hook

A [podman precreate hook](https://github.com/containers/common/blob/main/pkg/hooks/docs/oci-hooks.5.md) that
blocks a container from starting when its image has a vulnerability with a CVSS base score above a threshold
(default `7.0`). It scans with [grype](https://github.com/anchore/grype) **through podman**, so there is no
grype binary or vulnerability DB to manage on the host.

Scans are **cached per image**: an image is scanned once per vulnerability DB version, so later starts skip
the scan.

```console
$ podman run --rm alpine echo hello
podman-security-hook: blocked docker.io/library/alpine:latest: 45 vulnerabilities with CVSS > 7.0
  CVE-2026-4738         9.4 Critical  zlib 1.3.2-r0 (fixed in 1.4-r0)
  ...
Fix: update the image. Pull a newer version or tag, or rebuild it on an up-to-date base image (podman build --pull=always --no-cache ...)
Details: podman-security-hook last
Bypass (not a security boundary): podman run --annotation io.podman-security-hook.skip=true ...
Error: setting up OCI Hooks: executing [podman-security-hook hook --config ...]: exit status 1
```

## Install

Hooks run where podman runs containers: on a Linux host directly, or **inside the podman machine's Linux VM** on
macOS and Windows. So the binary is Linux-only (`linux/amd64`, `linux/arm64`); hosts get installer scripts.

### Fedora 44 and later (COPR)

```sh
sudo dnf copr enable axel7083/podman-security-hook
sudo dnf install podman-security-hook
```

That's all: the hook is on for **every user of the machine**, rootless and rootful. The package also starts
downloading the vulnerability DB in the background (4 GB on disk, shared by all users). It usually takes a few
minutes; containers started meanwhile wait up to 90 seconds, then are blocked with an explanation.

- **Settings:** `/etc/podman-security-hook/config.json`, for the whole machine (see [Settings](#settings)).
- **DB updates:** `podman-security-hook-db.timer`, at boot and every 12 hours. To update now:
  `sudo systemctl start podman-security-hook-db.service`.
- **Upgrades** come with `dnf upgrade`; each published release is built.
- **Removal:** `sudo dnf remove podman-security-hook` turns everything off and deletes the DB. Each user's cache stays
  in `~/.local/share/containers/podman-security-hook/`.
- **Used `podman-security-hook install` before?** Your own setup takes precedence over the package. Remove it with
  `podman-security-hook uninstall`.

### macOS, Windows (podman machine)

The scripts are attached to each release. They find the VM's architecture, download the matching binary
(checking it against `checksums.txt`), copy it in with `podman machine ssh`, and run `install` there:
rootless as the machine user, or with `sudo` when the machine is rootful.

```sh
./install-machine.sh                     # macOS / Linux host: default machine
./install-machine.sh --all --mode both   # every running machine, rootless and rootful
./install-machine.sh --uninstall
```

```powershell
.\install-machine.ps1                    # Windows (WSL or Hyper-V machines)
.\install-machine.ps1 -All -Mode both
.\install-machine.ps1 -Uninstall
```

Options: `--version vX.Y.Z` / `-Version` (default: latest), `--binary PATH` / `-Binary` (a local build instead
of a download), `--skip-db` / `-SkipDb`. Rerun after `podman machine init` or `reset`, which create a fresh VM.

### Other Linux hosts

Download `podman-security-hook_linux_<arch>.tar.gz` from the release, then:

```sh
podman-security-hook install       # as your user: rootless podman
sudo podman-security-hook install  # as root: rootful podman
```

### What install does (without the RPM)

`install` pulls the scanner image and loads the vulnerability DB first (`--skip-db` to leave that to the timer
below), because once the hook is active every container start needs the DB. Then it copies the binary and writes a settings
file (kept if it already exists) and the hook definition. A
drop-in adds the hook's directory to podman's `hooks_dir`, keeping the default one so other hooks still run.

Rootful installs need podman 6 or later: the drop-in goes in `containers.rootful.conf.d`, because rootless podman
also reads `/etc/containers/containers.conf.d` and would load the hook for every user.

| | rootless | rootful |
|---|---|---|
| binary | `~/.local/libexec/podman-security-hook` | `/usr/local/libexec/podman-security-hook` |
| settings | `~/.config/podman-security-hook/config.json` | `/etc/podman-security-hook/config.json` |
| hook JSON | `~/.config/containers/oci/hooks.d/` | `/etc/containers/oci/hooks.d/` |
| `hooks_dir` drop-in | `~/.config/containers/containers.conf.d/50-podman-security-hook.conf` | `/etc/containers/containers.rootful.conf.d/50-podman-security-hook.conf` |
| DB update quadlet | `~/.config/containers/systemd/podman-security-hook-db.container` | `/etc/containers/systemd/podman-security-hook-db.container` |
| DB update timer | `~/.config/systemd/user/podman-security-hook-db.timer` | `/etc/systemd/system/podman-security-hook-db.timer` |
| cache and reports | `~/.local/share/containers/podman-security-hook/` | `/var/lib/containers/podman-security-hook/` |

### Automatic DB updates (without the RPM)

A [quadlet](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html) runs `grype db update`, and a
systemd timer starts it shortly after boot and every 12 hours (00:00 and 12:00). A failed update is retried after
10 minutes.

```sh
systemctl --user list-timers podman-security-hook-db.timer    # without --user for rootful
systemctl --user start podman-security-hook-db.service        # update now
journalctl --user -u podman-security-hook-db
```

- Rootless: user timers only run while you are logged in. `loginctl enable-linger` makes them run from boot.
- The quadlet copies `scannerImage` and `dbVolume` from the settings: run `install` again after changing them.
- Without systemd, `install` prints a warning; run `podman-security-hook db update` regularly instead.

## Commands

```text
install [--skip-db]               install the hook for this user (or system-wide as root)
uninstall                         remove the hook (keeps the settings file)
db update | db status             refresh / show the vulnerability DB
last                              show why the last container was blocked
cache list | show ID | rm ID | clear | dir
hook [--config FILE] [--rootful] [--verbose]  the hook itself (called by podman)
version
```

## Settings

All fields are optional.

```json
{
  "threshold": 7.0,
  "onlyFixed": false,
  "ignore": ["CVE-2026-84782"],
  "scannerImage": "ghcr.io/anchore/grype:v0.121.2",
  "dbVolume": "podman-security-hook-db",
  "dbWait": "90s",
  "timeout": "2m",
  "onScanError": "block",
  "cacheTTL": "168h",
  "allowSkip": true,
  "notifyTTY": true,
  "podman": "podman"
}
```

- `threshold`: block when a match's highest CVSS base score (including related records) is **strictly above**
  this value.
- `onlyFixed`: ignore matches that have no fixed version. Without it, most base images are blocked by CVEs
  nobody can fix yet.
- `ignore`: vulnerability IDs that never block. Related IDs count too: ignoring a CVE also ignores its GHSA.
- `scannerImage`: a full reference to a grype image, registry included. Pin a digest in production (`...:v0.121.2@sha256:...`). It is pulled when missing.
- Unknown or invalid settings block every container, so a typo can't weaken the policy unnoticed.
- `dbVolume`: a podman volume, or the absolute path of a DB shared by every user. The RPM uses
  `/var/lib/podman-security-hook/db`.
- `dbWait`: how long to wait for the first download of a shared DB.
- `onScanError`: `block` (default) or `allow` when the scan fails, times out, or the DB is missing.
- `cacheTTL`: only used when the DB version can't be read (non-local volume driver).
- `stateDir`: overrides the cache/reports location.

Opt a single container out with `--annotation io.podman-security-hook.skip=true`. The block message mentions it.
An admin can turn it off for every user, for example so that coding agents don't use it, with
`{"allowSkip": false}` in `/etc/podman-security-hook/config.json`: the annotation is then ignored and no longer
mentioned. This is still not a security boundary: a user can run rootless podman with another `--hooks-dir`.

## How it works

```text
podman run ──► precreate hook (spec on stdin)
                 │ skip annotation? ───────────────────────────► echo spec, exit 0
                 │ container ID = hook cwd (<graphroot>/overlay-containers/<id>/userdata)
                 │ image ID     = {volatile-,}containers.json        (no podman call: its lock is held)
                 │ DB version   = <graphroot>/volumes/<db>/_data/6/import.json digest
                 ▼
             cache/<image-id>.json valid for (scanner image, DB digest)?
                 │ yes ──────────────────────────────────────┐
                 │ no: flock(image) ─► recheck ─► podman run grype dir:/scan (rootfs, read-only)
                 ▼                                            │
             apply policy (threshold, onlyFixed, ignore) ◄────┘
                 │ pass  ─► echo spec unchanged, exit 0
                 │ block ─► message on stderr + the podman command's output, reports/<time>-<id>.json, exit 1
```

### Cache

- **Key: the containers/storage image ID**, a digest of the image config. New image content means a new key.
  Podman doesn't pass the image to hooks, but it runs hooks with their working
  directory in the container's storage directory, and `containers.json` (or `volatile-containers.json` for
  `--rm`) maps the container to its image. Reading these files takes no podman lock, so there's no deadlock.
- **Invalidation:** an entry is valid for one scanner image and one DB digest. `db update` changes the digest, so
  each image is rescanned once on its next start.
- **Findings are cached, not verdicts.** Changing `threshold`, `onlyFixed` or `ignore` applies at once without
  a rescan.
- **One scan per image at a time:** containers of the same image starting together wait on a per-image `flock`
  and read the result of a single scan.
- `--rootfs` containers have no image: they are scanned every time.

Measured on rootless podman 6.2, alpine, warm DB:

| | time of the whole `podman run` |
|---|---|
| first start (scan) | ~2.6 s |
| cached | ~0.14 s |
| 4 cold starts at once | ~2.8 s total, 1 scan |

### Scanner container

```sh
podman run --rm --pull=never --network=none --security-opt label=disable \
  --annotation io.podman-security-hook.scanner=true \
  -e GRYPE_DB_CACHE_DIR=/db -e GRYPE_DB_AUTO_UPDATE=false -e GRYPE_CHECK_FOR_APP_UPDATE=false \
  -v podman-security-hook-db:/db:ro -v <root.path>:/scan:ro \
  ghcr.io/anchore/grype:v0.121.2 dir:/scan -o json -q
```

- `label=disable` instead of `:Z`: relabeling would change the SELinux label on the starting container's rootfs.
- No network, and the DB volume is read-only: scans never download anything, and concurrent scans can't race on the DB.
- The hook skips its own scanner container (annotation + `/grype dir:/scan` + image matches `scannerImage`);
  otherwise the nested `podman run` would trigger the hook forever.
- Rootless: the hook runs as uid 0 inside the user's namespace with only the hook JSON's `env`. It rebuilds
  `_CONTAINERS_USERNS_CONFIGURED`, `_CONTAINERS_ROOTLESS_UID/GID`, `HOME` and `XDG_RUNTIME_DIR` so the nested
  podman uses the user's storage.

### How the verdict reaches the user

Podman 6.2 doesn't show a hook's stderr: the user only sees `exit status 1`. The hook therefore writes the verdict
to the stderr of the `podman` process that called it, so it also reaches scripts and coding agents that have no
terminal (`notifyTTY`, which falls back to `/dev/tty`). It also writes a JSON report under `reports/`, which
`podman-security-hook last` and other tools can read.

## Limitations

- A `dir:` scan uses grype's directory catalogers, which also read lockfiles and manifests (`package-lock.json`,
  `requirements.txt`). Those can report packages that aren't installed. We found no grype setting to
  force the image catalogers.
- Tested with podman 6.2 on a Linux host (rootless), and podman 6.2 and 5.8 in containers (rootless and rootful). The
  machine installer scripts are **untested**: no install into a podman machine has completed yet, and the
  PowerShell script is only syntax-checked.
- With the default `onScanError: block`, new images are blocked when the scan can't run. That includes grype
  rejecting a vulnerability DB it considers too old, for example after a long time offline.
- Findings without a CVSS score count as 0 and never block.
- Without the RPM, `db update` writes the DB volume while hooks may read it. The shared DB is replaced atomically.
- The shared DB has not been tested with SELinux enforcing yet.

## Development

```sh
go test -race ./...
go build ./cmd/podman-security-hook
goreleaser release --snapshot --clean   # linux/amd64 + linux/arm64 into dist/
scripts/install-machine.sh --binary dist/podman-security-hook_linux_amd64_v1/podman-security-hook
```

The `cmd` package builds for Linux only; the `internal` packages also build and test on macOS.

Releases: push a `v*` tag. GitHub Actions runs GoReleaser and creates a draft release with
`podman-security-hook_linux_{amd64,arm64}.tar.gz`, `checksums.txt` and the two `install-machine` scripts. Archive
names carry no version, so `releases/latest/download/...` always works.

### The RPM

When a draft release is published, [Packit](https://packit.dev) has COPR build it into
[`axel7083/podman-security-hook`](https://copr.fedorainfracloud.org/coprs/axel7083/podman-security-hook/)
(`.packit.yaml`). Pre-releases are refused. That COPR project gives Packit the `builder` role and lists this
repository in its *Packit allowed forge projects*, so this repository holds no COPR token. It also means that anyone
who can write to this repository can publish a package.

To build the RPM of any commit yourself:

```sh
make -f .copr/Makefile srpm outdir=/tmp/rpm
sudo dnf builddep /tmp/rpm/*.src.rpm && rpmbuild --rebuild /tmp/rpm/*.src.rpm
```
