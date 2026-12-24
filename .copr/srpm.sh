#!/usr/bin/bash
# Makes the source package of the commit checked out.
#
#   .copr/srpm.sh <outdir>    the source package, of any commit
#   .copr/srpm.sh --packit    only what goes in it, in rpm/, where Packit makes the package itself.
#                             The last line printed is the archive. Releases only.
#   .copr/srpm.sh --version   the version of the last release
set -euo pipefail

outdir=$1
# COPR's checkout belongs to another user.
git() { command git -c safe.directory='*' "$@"; }

# Pre-releases (v1.0.0-rc.1) are not versions here: they must not reach the repository users
# install from.
tag=$(git describe --tags --abbrev=0 --match 'v[0-9]*' --exclude '*-*' 2>/dev/null || echo v0.0.0)
version=${tag#v}
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version for an RPM: '$version'" >&2; exit 1; }
if [ "$outdir" = --version ]; then
    echo "$version"
    exit
fi

if [ "$(git rev-parse HEAD)" != "$(git rev-parse -q --verify "$tag^{commit}")" ]; then
    [ "$outdir" != --packit ] || { echo "not a release: HEAD has no vX.Y.Z tag" >&2; exit 1; }
    # A snapshot: newer than the last release, older than the next one.
    version+="^$(TZ=UTC git log -1 --date=format-local:%Y%m%d%H%M%S --format=%cd.git%h)"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
name=podman-security-hook
git archive --prefix="$name-$version/" -o "$work/$name-$version.tar.gz" HEAD
sed -e "s/^\(Version: *\)0$/\1$version/" -e "s/^\(%global commit \)none$/\1$(git rev-parse --short HEAD)/" \
    rpm/$name.spec > "$work/$name.spec"
grep -qxF "Version:        $version" "$work/$name.spec" ||
    { echo "rpm/$name.spec: no placeholder for the version" >&2; exit 1; }
if [ "$outdir" = --packit ]; then
    mv "$work"/$name* rpm/
    echo "rpm/$name-$version.tar.gz"
    exit
fi
mkdir -p "$outdir"
rpmbuild -bs --define "_sourcedir $work" --define "_srcrpmdir $outdir" "$work/$name.spec"
