#!/bin/sh
# build-rpm.sh VERSION PKGREL: the RPM packages of MattX, into dist/. RPMBUILD_FLAGS is passed on to rpmbuild.
set -e
VERSION=$1 PKGREL=$2
TOP=$(cd "$(dirname "$0")/.." && pwd)
WORK=$TOP/build/rpm
rm -rf "$WORK"
mkdir -p "$WORK/SOURCES" "$TOP/dist"
"$TOP/packaging/mksrc.sh" "$WORK/mattx-$VERSION"
tar -C "$WORK" -czf "$WORK/SOURCES/mattx-$VERSION.tar.gz" "mattx-$VERSION"
rpmbuild -bb --define "_topdir $WORK" --define "mattx_version $VERSION" --define "release_nr $PKGREL" \
    $RPMBUILD_FLAGS "$TOP/packaging/rpm/mattx.spec"
find "$WORK/RPMS" -name '*.rpm' -exec cp {} "$TOP/dist/" \;
ls "$TOP"/dist/*.rpm
