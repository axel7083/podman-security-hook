#!/usr/bin/bash
# Makes the source package of the commit checked out, in the directory given.
set -euo pipefail

outdir=$1
mkdir -p "$outdir"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# COPR's checkout belongs to another user.
git() { command git -c safe.directory='*' "$@"; }

# v1.0.0 is 1.0.0 and v1.0.0-rc.1 is 1.0.0~rc.1, which comes before 1.0.0. A commit after a
# tag is <version>^<date>.git<hash>: newer than that version, older than the next one.
tag=$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || true)
version=${tag#v}
version=${version:-0}
version=${version/-/\~}
if [ -z "$tag" ] || [ "$(git rev-parse HEAD)" != "$(git rev-parse "$tag^{commit}")" ]; then
    version+="^$(TZ=UTC git log -1 --date=format-local:%Y%m%d%H%M%S --format=%cd.git%h)"
fi

git archive --prefix="podman-security-hook-$version/" -o "$work/podman-security-hook-$version.tar.gz" HEAD
sed -e "s/^Version:.*/Version:        $version/" -e "s/@COMMIT@/$(git rev-parse --short HEAD)/" \
    rpm/podman-security-hook.spec > "$work/podman-security-hook.spec"
rpmbuild -bs --define "_sourcedir $work" --define "_srcrpmdir $outdir" "$work/podman-security-hook.spec"
