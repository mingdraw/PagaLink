#!/bin/bash
# Portable GPUI desktop and session binaries. Does not install or change system settings.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "$(uname -s)" == Linux ]] || { echo 'Build on a Linux host' >&2; exit 2; }
target=${CARGO_TARGET_DIR:-target}
folder=$(python3 scripts/targets.py)
stage="$PWD/dist/$folder"
python3 scripts/verify-package.py --preflight
python3 scripts/build-release.py
mkdir -p "$stage/Resources"
install -m 755 "$target/release/pagalink-desktop" "$stage/PagaLink"
helper="$target/release/pagalink-network-service"
if [[ -n "${PAGALINK_COMPONENTS:-}" && -f "$PAGALINK_COMPONENTS/pagalink-network-service" ]]; then
    helper="$PAGALINK_COMPONENTS/pagalink-network-service"
fi
install -m 755 "$helper" "$stage/pagalink-network-service"
install -m 644 packaging/linux/{pagalink-network.service,app.pagalink.network.policy} "$stage/Resources/"
install -m 644 packaging/PagaLink.png "$stage/Resources/PagaLink.png"
python3 scripts/plugins.py "$target/release" "$stage"
python3 scripts/notices.py "$stage/Resources"
python3 scripts/verify-package.py --app-only
echo "$stage"
