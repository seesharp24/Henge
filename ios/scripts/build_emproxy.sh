#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Build the helper's WireGuard peer only. Never access a user's VPN config.
set -euo pipefail
ios=$(cd "$(dirname "$0")/.." && pwd -P)
src="$ios/emproxy"
cache="$ios/build/emproxy"
export HENGE_EMP_KEYS="$cache/profile"
export CARGO_TARGET_DIR="$cache/target"
mkdir -p "$ios/deps/lib" "$HENGE_EMP_KEYS"
unset SDKROOT IPHONEOS_DEPLOYMENT_TARGET MACOSX_DEPLOYMENT_TARGET
# Only the standard profile data from this revision is used. No source,
# build script or binary from the profile repository is run.
rev=f7104143278a907305103de848dadbb4189fa7ea
repo="$cache/profile.git"
if [ ! -d "$repo" ]; then git init -q --bare "$repo"; fi
if ! git --git-dir="$repo" cat-file -e "$rev^{commit}" 2>/dev/null; then
    git --git-dir="$repo" fetch -q --no-tags --depth=1 https://github.com/jkcoxson/em_proxy.git "$rev"
fi
python3 - "$repo" "$rev" "$HENGE_EMP_KEYS" <<'PROFILE'
import base64, pathlib, subprocess, sys
repo, rev, target = sys.argv[1:]
for name in ("server_privatekey", "client_publickey", "client_privatekey"):
    data = subprocess.check_output(["git", "--git-dir=" + repo, "show", rev + ":keys/" + name])
    data = base64.b64decode(data.strip(), validate=True)
    if len(data) != 32:
        raise SystemExit("Unexpected public loopback profile data: " + name)
    p = pathlib.Path(target, name)
    if not p.exists() or p.read_bytes() != data:
        p.write_bytes(data)
PROFILE
cd "$src"
/usr/bin/xcrun --sdk macosx clang -std=gnu11 -Wall -Wextra -Werror session_test.c -o "$cache/session-test"
"$cache/session-test"
if [ ! -s Cargo.lock ]; then cargo generate-lockfile; fi
cargo test --locked --release --lib -- --test-threads=1
IPHONEOS_DEPLOYMENT_TARGET=26.0 cargo build --locked --release --lib --target aarch64-apple-ios
lib="$CARGO_TARGET_DIR/aarch64-apple-ios/release/libhenge_emproxy.a"
test -s "$lib"
cp "$lib" "$ios/deps/lib/libhenge_emproxy.a"
printf 'EMProxy iOS static library  %s\n' "$ios/deps/lib/libhenge_emproxy.a"
