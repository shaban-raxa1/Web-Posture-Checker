#!/usr/bin/env bash
#
# Build a Debian package (.deb) for this tool. Works on Kali, Parrot, Debian, Ubuntu.
#   ./packaging/build-deb.sh        ->  dist/<name>_<version>_all.deb
# Install with:
#   sudo apt install ./dist/<name>_<version>_all.deb
#
set -euo pipefail

cd "$(dirname "$0")/.."
# shellcheck source=/dev/null
source packaging/deb.env          # NAME, PYMOD, DEPENDS, RECOMMENDS, SUGGESTS, SUMMARY, DESCRIPTION, SECTION

VERSION="$(python3 -c "import re;print(re.search(r'__version__\s*=\s*\"([^\"]+)\"', open('${PYMOD}/__init__.py').read()).group(1))")"
MAINT="${MAINTAINER:-Mehar Muhammad Shaban Raza <noreply@example.com>}"
ROOT="build/deb/${NAME}"
rm -rf "build/deb" && mkdir -p "$ROOT/DEBIAN" dist

# python package -> /usr/lib/python3/dist-packages (on sys.path for Debian's python3)
install -d "$ROOT/usr/lib/python3/dist-packages"
cp -r "$PYMOD" "$ROOT/usr/lib/python3/dist-packages/"
find "$ROOT" -name '__pycache__' -prune -exec rm -rf {} +

# launcher
install -d "$ROOT/usr/bin"
cat > "$ROOT/usr/bin/${NAME}" <<EOF
#!/usr/bin/python3
import sys
from ${PYMOD}.cli import main
sys.exit(main())
EOF
chmod 0755 "$ROOT/usr/bin/${NAME}"

# man page + docs
install -d "$ROOT/usr/share/man/man1" "$ROOT/usr/share/doc/${NAME}"
gzip -9n -c "man/${NAME}.1" > "$ROOT/usr/share/man/man1/${NAME}.1.gz"
cp README.md "$ROOT/usr/share/doc/${NAME}/"
{
  echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
  echo "Upstream-Name: ${NAME}"
  echo
  echo "Files: *"
  echo "Copyright: $(date +%Y) Mehar Muhammad Shaban Raza"
  echo "License: MIT"
  sed 's/^/ /; s/^ $/ ./' LICENSE
} > "$ROOT/usr/share/doc/${NAME}/copyright"

{
  echo "${NAME} (${VERSION}) unstable; urgency=medium"
  echo
  echo "  * Release ${VERSION}."
  echo
  echo " -- ${MAINT}  $(date -R)"
} | gzip -9n > "$ROOT/usr/share/doc/${NAME}/changelog.gz"

# optional: config, systemd unit, extra dirs
CONFFILES=""
if [[ -f "etc/${NAME}.toml" ]]; then
  install -d "$ROOT/etc/${NAME}"
  install -m 0644 "etc/${NAME}.toml" "$ROOT/etc/${NAME}/${NAME}.toml"
  CONFFILES="/etc/${NAME}/${NAME}.toml"
fi
if [[ -f "etc/${NAME}.service" ]]; then
  install -d "$ROOT/usr/lib/systemd/system"
  install -m 0644 "etc/${NAME}.service" "$ROOT/usr/lib/systemd/system/${NAME}.service"
fi
[[ -n "$CONFFILES" ]] && echo "$CONFFILES" > "$ROOT/DEBIAN/conffiles"

SIZE_KB="$(du -sk "$ROOT" | cut -f1)"
cat > "$ROOT/DEBIAN/control" <<EOF
Package: ${NAME}
Version: ${VERSION}
Section: ${SECTION:-net}
Priority: optional
Architecture: all
Depends: ${DEPENDS}
${RECOMMENDS:+Recommends: ${RECOMMENDS}}
${SUGGESTS:+Suggests: ${SUGGESTS}}
Installed-Size: ${SIZE_KB}
Maintainer: ${MAINT}
Homepage: ${HOMEPAGE:-https://github.com/}
Description: ${SUMMARY}
$(echo "${DESCRIPTION}" | fold -s -w 78 | sed 's/^/ /; s/^ $/ ./')
EOF
sed -i '/^$/d' "$ROOT/DEBIAN/control"

# maintainer scripts: byte-compile on install, clean on removal; systemd via debhelper-style helpers
HAS_UNIT=0
[[ -f "etc/${NAME}.service" ]] && HAS_UNIT=1
{
  echo '#!/bin/sh'
  echo 'set -e'
  echo "python3 -m compileall -q /usr/lib/python3/dist-packages/${PYMOD} >/dev/null 2>&1 || true"
  if [[ $HAS_UNIT == 1 ]]; then
    echo 'if [ "$1" = "configure" ] && command -v deb-systemd-helper >/dev/null 2>&1; then'
    echo "    deb-systemd-helper update-state ${NAME}.service >/dev/null || true"
    echo 'fi'
    echo 'if [ -d /run/systemd/system ]; then systemctl --system daemon-reload >/dev/null || true; fi'
  fi
  echo 'exit 0'
} > "$ROOT/DEBIAN/postinst"
{
  echo '#!/bin/sh'
  echo 'set -e'
  if [[ $HAS_UNIT == 1 ]]; then
    echo 'if [ -d /run/systemd/system ] && command -v deb-systemd-invoke >/dev/null 2>&1; then'
    echo "    deb-systemd-invoke stop ${NAME}.service >/dev/null || true"
    echo 'fi'
  fi
  echo "find /usr/lib/python3/dist-packages/${PYMOD} -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true"
  echo 'exit 0'
} > "$ROOT/DEBIAN/prerm"
{
  echo '#!/bin/sh'
  echo 'set -e'
  echo 'if [ "$1" = "purge" ]; then'
  echo "    rm -rf /var/lib/${NAME} /var/log/${NAME}"
  if [[ $HAS_UNIT == 1 ]]; then
    echo "    if command -v deb-systemd-helper >/dev/null 2>&1; then deb-systemd-helper purge ${NAME}.service >/dev/null || true; fi"
  fi
  echo 'fi'
  if [[ $HAS_UNIT == 1 ]]; then
    echo 'if [ -d /run/systemd/system ]; then systemctl --system daemon-reload >/dev/null || true; fi'
  fi
  echo 'exit 0'
} > "$ROOT/DEBIAN/postrm"
chmod 0755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"

# normalise permissions
find "$ROOT" -type d -exec chmod 0755 {} +
find "$ROOT/usr/lib" "$ROOT/usr/share" -type f -exec chmod 0644 {} +

OUT="dist/${NAME}_${VERSION}_all.deb"
dpkg-deb --root-owner-group --build "$ROOT" "$OUT" >/dev/null
echo "built $OUT"
