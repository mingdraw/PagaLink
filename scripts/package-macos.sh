#!/bin/bash
# Local development package. No Developer ID, notarization or network publishing.
set -euo pipefail
cd "$(dirname "$0")/.."
profile=${1:-release}
PAGALINK_BUILD_NUMBER=$(plutil -extract CFBundleVersion raw -o - packaging/macos/Info.plist)
export PAGALINK_BUILD_NUMBER
dist="$PWD/dist"
if [[ -n "${PAGALINK_APP_BUILD:-}" ]]; then
    [[ "$PAGALINK_APP_BUILD" == "$PAGALINK_BUILD_NUMBER" ]] || { echo 'app staging build does not match Info.plist' >&2; exit 2; }
    dist="$dist/build-$PAGALINK_APP_BUILD"
fi
python3 scripts/verify-package.py --preflight
target=${CARGO_TARGET_DIR:-target}
case "$profile" in
  debug) cargo build --locked -p pagalink-session -p pagalink-desktop ;;
  release) python3 scripts/build-release.py ;;
  *) echo 'usage: package-macos.sh [debug|release]' >&2; exit 2 ;;
esac
helper="$target/$profile/PagaLinkTunnel"
if [[ -n "${PAGALINK_COMPONENTS:-}" && -f "$PAGALINK_COMPONENTS/PagaLinkTunnel" ]]; then
    helper="$PAGALINK_COMPONENTS/PagaLinkTunnel"
else
    version=$(python3 -c 'from pathlib import Path; print(Path("packaging/network-version.txt").read_text().strip())')
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 2
    /usr/bin/clang -Wall -Wextra -Werror -O2 -mmacosx-version-min=15.0 "-DPAGALINK_NETWORK_VERSION=\"$version\"" packaging/macos/tunnel.c \
        -framework SystemConfiguration -framework CoreFoundation -framework Security -o "$helper"
fi
app="$dist/PagaLink.app"
contents="$app/Contents"
mkdir -p "$contents/MacOS" "$contents/Resources"
cp packaging/macos/Info.plist "$contents/Info.plist"
plutil -lint "$contents/Info.plist"
cp packaging/macos/PagaLink.icns "$contents/Resources/"
install -m 755 "$target/$profile/pagalink-desktop" "$contents/MacOS/PagaLink"
install -m 755 "$helper" "$contents/MacOS/PagaLinkTunnel"
"$contents/MacOS/PagaLinkTunnel" --self-test
python3 scripts/plugins.py "$target/$profile" "$contents/MacOS"
python3 scripts/notices.py "$contents/Resources"
if [[ "$helper" == "$target/$profile/PagaLinkTunnel" ]]; then
    codesign --force --sign - --options runtime --timestamp=none "$contents/MacOS/PagaLinkTunnel"
fi
codesign --force --sign - --options runtime --timestamp=none "$app"
codesign --verify --deep --strict "$app"
if [[ "$profile" == release ]]; then
    python3 scripts/verify-package.py --app-only
fi
echo "$app"
