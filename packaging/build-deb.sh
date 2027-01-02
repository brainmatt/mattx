#!/bin/sh
# build-deb.sh VERSION PKGREL: the Debian/Ubuntu packages of MattX, into dist/
set -e
VERSION=$1 PKGREL=$2
TOP=$(cd "$(dirname "$0")/.." && pwd)
WORK=$TOP/build/deb
SRC=$WORK/mattx-$VERSION
rm -rf "$WORK"
"$TOP/packaging/mksrc.sh" "$SRC"
cp -r "$SRC/packaging/debian" "$SRC/debian"
# the scripts need the DKMS version
sed -i "s/@DKMSVER@/$VERSION-$PKGREL/" "$SRC"/debian/mattx-dkms.postinst "$SRC"/debian/mattx-dkms.prerm
cat > "$SRC/debian/changelog" <<CHANGELOG
mattx ($VERSION-$PKGREL) unstable; urgency=medium

  * MattX $VERSION.

 -- Matthias Rechenburg <mrechenburg@t-online.de>  $(date -R)
CHANGELOG
(cd "$SRC" && PKGREL=$PKGREL dpkg-buildpackage -b -us -uc)
mkdir -p "$TOP/dist"
cp "$WORK"/*.deb "$TOP/dist/"
ls "$TOP"/dist/*.deb
