#!/usr/bin/env bash
# Build only the feature-selected embedded runtime. Desktop session executables
# and installers must never enter an extension or an Android APK.
set -euo pipefail
cd "$(dirname "$0")/.."
platform=${1:-all}
profile=${2:-release}
case "$platform" in all|android|ios|bindings) ;; *) echo "usage: $0 [all|android|ios|bindings] [debug|release]" >&2; exit 2;; esac
case "$profile" in debug) cargo_profile=dev;; release) cargo_profile=release;; *) exit 2;; esac
case "$(uname -s)" in
  Darwin) suffix=dylib;;
  Linux) suffix=so;;
  *) echo "Use a macOS or Linux build host." >&2; exit 2;;
esac
if [[ "$platform" == ios || "$platform" == all ]]; then
  [[ "$suffix" == dylib ]] || { echo "The iOS build needs Xcode." >&2; exit 2; }
fi
target=${CARGO_TARGET_DIR:-"$PWD/target"}
mkdir -p "$target/mobile"
target=$(cd "$target" && pwd)
out=$(mktemp -d "$target/mobile/$profile.XXXXXXXX")
examples="$PWD/crates/mobile-ffi/examples"
# Use the native, unstripped cdylib for metadata. The exported API is identical
# across architectures, including callback signatures for both native hosts.
cargo build --locked -p pagalink-mobile-ffi --lib
cargo build --locked -p pagalink-mobile-ffi --features bindings --bin pagalink-uniffi
"$target/debug/pagalink-uniffi" generate -n -l swift -l kotlin --metadata-no-deps \
  -o "$out/bindings" "$target/debug/libpagalink_mobile.$suffix"
mkdir -p "$out/Headers"
cp "$out/bindings/PagaLinkCoreFFI.h" "$out/Headers/"
cp "$out/bindings/PagaLinkCoreFFI.modulemap" "$out/Headers/module.modulemap"
if [[ "$suffix" == dylib ]]; then
  xcrun swiftc -parse-as-library -module-cache-path "$target/swift-cache" \
    -I "$out/Headers" -L "$target/debug" -lpagalink_mobile \
    "$out/bindings/PagaLinkCore.swift" "$examples/smoke/Smoke.swift" -o "$out/swift-smoke"
  "$out/swift-smoke"
fi
if [[ "$platform" == android || "$platform" == all ]]; then
  cargo ndk -t arm64-v8a --platform 26 build --locked -p pagalink-mobile-ffi --lib --profile "$cargo_profile"
  cp -R "$examples/android" "$out/android"
  mkdir -p "$out/android/src/main/res/mipmap-xxxhdpi"
  cp packaging/PagaLink.png "$out/android/src/main/res/mipmap-xxxhdpi/pagalink.png"
  mkdir -p "$out/android/src/main/jniLibs/arm64-v8a"
  cp "$target/aarch64-linux-android/$profile/libpagalink_mobile.so" "$out/android/src/main/jniLibs/arm64-v8a/"
  cp -R "$out/bindings/app" "$out/android/src/main/kotlin/"
fi
if [[ "$platform" == ios || "$platform" == all ]]; then
  # Keep C dependencies (including SQLite) at the package deployment target.
  IPHONEOS_DEPLOYMENT_TARGET=15.0 cargo build --locked -p pagalink-mobile-ffi --lib \
    --target aarch64-apple-ios --target aarch64-apple-ios-sim --profile "$cargo_profile"
  cp -R "$examples/ios" "$out/ios"
  mkdir -p "$out/ios/Generated" "$out/ios/Artifacts"
  cp "$out/bindings/PagaLinkCore.swift" "$out/ios/Generated/"
  xcodebuild -create-xcframework \
    -library "$target/aarch64-apple-ios/$profile/libpagalink_mobile.a" -headers "$out/Headers" \
    -library "$target/aarch64-apple-ios-sim/$profile/libpagalink_mobile.a" -headers "$out/Headers" \
    -output "$out/ios/Artifacts/PagaLinkCore.xcframework"
  for sdk in iphoneos iphonesimulator; do
    triple=arm64-apple-ios15.0
    slice=ios-arm64
    if [[ "$sdk" == iphonesimulator ]]; then
      triple="$triple-simulator"
      slice="$slice-simulator"
    fi
    library="$out/ios/Artifacts/PagaLinkCore.xcframework/$slice"
    xcrun --sdk "$sdk" swiftc -parse-as-library -application-extension -target "$triple" \
      -sdk "$(xcrun --sdk "$sdk" --show-sdk-path)" -module-cache-path "$target/swift-cache" \
      -I "$library/Headers" -L "$library" -lpagalink_mobile -liconv -framework Security \
      -Xlinker -fatal_warnings "$out/ios/Generated/PagaLinkCore.swift" \
      "$examples/smoke/Smoke.swift" -o "$out/link-$sdk"
  done
fi
printf 'PagaLink mobile SDK %s\n' "$out"
