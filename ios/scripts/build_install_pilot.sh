#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Compile the in-app installer, original pairing and the existing peer with a single Rust runtime.
set -euo pipefail
ios=$(cd "$(dirname "$0")/.." && pwd -P)
husk="$HUSK"
rev=a1c8039673101202e96566110d407ff9408cd3a1
stage="$ios/build/install-pilot"
mkdir -p "$stage/src" "$ios/deps/lib"
export CARGO_TARGET_DIR="$stage/target" HENGE_EMP_KEYS="$ios/build/emproxy/profile"
unset SDKROOT MACOSX_DEPLOYMENT_TARGET IPHONEOS_DEPLOYMENT_TARGET
test -s "$HENGE_EMP_KEYS/server_privatekey" || { echo "Run build_emproxy.sh first"; exit 1; }
cp "$ios/install-pilot/Cargo.toml" "$stage/"
cp "$ios/install-pilot/src/lib.rs" "$ios/install-pilot/src/file_test.rs" "$stage/src/"
# Read the pinned source object. Do not write to the Husk cache or use uncommitted code.
git -C "$husk" show "$rev:src/rppairing-ios/src/lib.rs" > "$stage/src/husk.rs"
test "$(git hash-object "$stage/src/husk.rs")" = e01a7501cd1fafbf52d48c799ed269af0a254e71
# The app crate uses edition 2024. The existing extension remains edition 2021.
sed 's/^#\[no_mangle\]$/#[unsafe(no_mangle)]/' "$ios/emproxy/src/lib.rs" > "$stage/src/peer.rs"
test "$(grep -c '^#\[unsafe(no_mangle)\]' "$stage/src/peer.rs")" = 2
cd "$stage"
if [ ! -s Cargo.lock ]; then
    git -C "$husk" show "$rev:src/rppairing-ios/Cargo.lock" > Cargo.lock
    cargo metadata --format-version 1 --filter-platform aarch64-apple-ios > /dev/null
fi
if [ "$#" -gt 0 ] && [ "$1" = --test ]; then
    cargo test --locked --release --lib -- --test-threads=1
fi
IPHONEOS_DEPLOYMENT_TARGET=17.0 cargo build --locked --release --lib --target aarch64-apple-ios
lib="$CARGO_TARGET_DIR/aarch64-apple-ios/release/libhenge_pilot.a"
test -s "$lib"
cp "$lib" "$ios/deps/lib/libhenge_pilot.a"
echo 'Henge Install Pilot 3 / device library built'
