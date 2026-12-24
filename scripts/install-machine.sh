#!/bin/sh
# Install podman-security-hook inside podman machines, from a macOS or Linux host.
#
# Podman hooks run where podman runs containers: inside the machine's Linux VM. This script
# gets the Linux binary matching each VM's architecture, copies it in through
# "podman machine ssh", and runs "podman-security-hook install" there for the machine's
# mode (rootless as the machine user, rootful with sudo).
#
# Usage: install-machine.sh [options] [MACHINE...]
#   MACHINE             machines to install into (default: the default machine)
#   --all               every running machine
#   --mode MODE         auto (default: follow the machine's rootful setting), rootless, rootful, both
#   --version VERSION   release tag, e.g. v0.1.0 (default: latest)
#   --binary PATH       use this local Linux binary instead of downloading (must match the VM arch)
#   --skip-db           don't wait for the scanner image and vulnerability DB (a timer loads them)
#   --uninstall         remove the hook instead
set -eu

REPO="${PODMAN_SECURITY_HOOK_REPO:-axel7083/podman-security-hook}"
NAME=podman-security-hook
VERSION=latest
MODE=auto
BINARY=
ALL=
ACTION=install
INSTALL_ARGS=
MACHINES=

die() { echo "install-machine: $*" >&2; exit 1; }
log() { echo "==> $*"; }

while [ $# -gt 0 ]; do
	case "$1" in
	--all) ALL=1 ;;
	--mode) MODE="${2:?--mode needs a value}"; shift ;;
	--version) VERSION="${2:?--version needs a value}"; shift ;;
	--binary) BINARY="${2:?--binary needs a value}"; shift ;;
	--skip-db) INSTALL_ARGS="--skip-db" ;;
	--uninstall) ACTION=uninstall ;;
	-h | --help) sed -n '2,/^set -eu/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
	-*) die "unknown option $1" ;;
	*) MACHINES="$MACHINES $1" ;;
	esac
	shift
done

case "$MODE" in auto | rootless | rootful | both) ;; *) die "--mode must be auto, rootless, rootful or both" ;; esac
command -v podman >/dev/null || die "podman not found"
[ -z "$BINARY" ] || [ -f "$BINARY" ] || die "$BINARY not found"

if [ -n "$ALL" ]; then
	MACHINES=$(podman machine list --format '{{.Name}} {{.Running}}' | awk '$2 == "true" { sub(/\*$/, "", $1); print $1 }')
	[ -n "$MACHINES" ] || die "no running machine"
elif [ -z "$MACHINES" ]; then
	MACHINES=$(podman machine list --format '{{.Name}} {{.Default}}' | awk '$2 == "true" { sub(/\*$/, "", $1); print $1 }')
	[ -n "$MACHINES" ] || die "no default machine; pass a machine name"
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

sha256() {
	if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# fetch ARCH: prints the path of a verified binary for linux/ARCH, downloading once per arch.
fetch() {
	arch=$1
	out="$TMP/$NAME-$arch"
	if [ -f "$out" ]; then echo "$out"; return; fi
	if [ "$VERSION" = latest ]; then
		base="https://github.com/$REPO/releases/latest/download"
	else
		base="https://github.com/$REPO/releases/download/$VERSION"
	fi
	archive="${NAME}_linux_$arch.tar.gz"
	log "downloading $base/$archive" >&2
	curl -fsSL -o "$TMP/$archive" "$base/$archive" || die "download failed: $base/$archive"
	curl -fsSL -o "$TMP/checksums.txt" "$base/checksums.txt" || die "download failed: $base/checksums.txt"
	want=$(awk -v f="$archive" '$2 == f { print $1 }' "$TMP/checksums.txt")
	[ -n "$want" ] || die "$archive is not listed in checksums.txt"
	[ "$(sha256 "$TMP/$archive")" = "$want" ] || die "checksum mismatch for $archive"
	tar -xzf "$TMP/$archive" -C "$TMP" "$NAME"
	mv "$TMP/$NAME" "$out"
	echo "$out"
}

# ssh MACHINE CMD...: run a command in the machine.
mssh() {
	m=$1; shift
	podman machine ssh "$m" "$@"
}

for m in $MACHINES; do
	log "machine $m"
	[ "$(podman machine inspect --format '{{.State}}' "$m")" = running ] || die "machine $m is not running (podman machine start $m)"

	mode=$MODE
	if [ "$mode" = auto ]; then
		if [ "$(podman machine inspect --format '{{.Rootful}}' "$m")" = true ]; then mode=rootful; else mode=rootless; fi
	fi
	case "$mode" in
	rootless) prefixes="env" ;;
	rootful) prefixes="sudo" ;;
	both) prefixes="env sudo" ;;
	esac

	if [ "$ACTION" = uninstall ]; then
		for p in $prefixes; do
			if [ "$p" = sudo ]; then
				bin=/usr/local/libexec/$NAME
			else
				# shellcheck disable=SC2016 # $HOME expands in the machine
				bin='$HOME/.local/libexec/'$NAME
			fi
			log "uninstalling ($([ "$p" = sudo ] && echo rootful || echo rootless))"
			mssh "$m" "if [ -x $bin ]; then $p $bin uninstall; else echo 'not installed'; fi"
		done
		continue
	fi

	case "$(mssh "$m" uname -m | tr -d '\r')" in
	x86_64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) die "unsupported architecture in machine $m" ;;
	esac

	bin=${BINARY:-$(fetch "$arch")}
	# base64 over stdin: survives any ssh/terminal translation, and needs nothing in the VM
	# beyond coreutils.
	remote="/tmp/$NAME.$$"
	log "copying the linux/$arch binary"
	base64 <"$bin" | mssh "$m" "base64 -di > $remote && chmod 755 $remote"
	mssh "$m" "$remote version" | grep -q "linux/$arch" || die "the binary does not run in machine $m (wrong architecture?)"

	for p in $prefixes; do
		log "installing ($([ "$p" = sudo ] && echo rootful || echo rootless))"
		mssh "$m" "$p $remote install $INSTALL_ARGS"
	done
	mssh "$m" "rm -f $remote"
done
log "done"
