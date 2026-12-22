#!/bin/sh
# Build the browser version into web/dist (or the folder given):
#   index.html, connection-manager.js, connection-manager_bg.wasm, icon.
# Needs: rustup target add wasm32-unknown-unknown, and wasm-bindgen-cli at the
# same version as the wasm-bindgen crate in Cargo.lock.
set -eu
cd "$(dirname "$0")/.."
out=${1:-web/dist}
profile=${PROFILE:-release}

want=$(sed -n '/^name = "wasm-bindgen"$/{n;s/version = "\(.*\)"/\1/p;}' Cargo.lock)
have=$(wasm-bindgen --version 2>/dev/null | cut -d' ' -f2 || true)
if [ "$want" != "$have" ]; then
    echo "need wasm-bindgen-cli $want (have ${have:-none}):" >&2
    echo "  cargo install wasm-bindgen-cli --version $want --locked" >&2
    exit 1
fi

# wasm-bindgen reads the section that a full strip removes.
CARGO_PROFILE_RELEASE_STRIP=debuginfo \
    cargo build --profile "$profile" --target wasm32-unknown-unknown --bin connection-manager
dir=$profile
[ "$profile" = dev ] && dir=debug
mkdir -p "$out"
wasm-bindgen --target web --no-typescript --remove-name-section --out-dir "$out" \
    --out-name connection-manager \
    "target/wasm32-unknown-unknown/$dir/connection-manager.wasm"
cp web/index.html "$out/"
cp packaging/connection-manager.svg "$out/"
ls -l "$out"
