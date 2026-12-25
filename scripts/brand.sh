#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p target/icon-cache
CLANG_MODULE_CACHE_PATH="$PWD/target/icon-cache" swift -module-cache-path "$PWD/target/icon-cache" scripts/brand.swift
iconutil -c icns -o packaging/macos/PagaLink.icns target/PagaLink.iconset
