#!/bin/sh
# Build the Android app: android/build.sh [output.apk]
#
# Needs a JDK, the Android SDK (platform, build-tools and NDK) in ANDROID_HOME,
# and the Rust target: rustup target add aarch64-linux-android
#
# Environment:
#   ABIS       which processors to build for (default arm64-v8a, which is
#              every current phone; x86_64 is for the emulator)
#   PROFILE    cargo profile (default release)
#   KEYSTORE, KEYSTORE_PASSWORD
#              the key to sign with (alias "connection-manager"). Android only
#              installs an update signed with the same key as the installed
#              app. Without it a throwaway key in target/ is used.
set -eu
cd "$(dirname "$0")/.."
out=${1:-target/android/connection-manager.apk}
profile=${PROFILE:-release}
: "${ANDROID_HOME:?set it to the Android SDK folder}"
newest() { find "$1" -mindepth 1 -maxdepth 1 | sort -V | tail -n 1; }
tools=$(newest "$ANDROID_HOME/build-tools")
platform=$(newest "$ANDROID_HOME/platforms")/android.jar
ndk=$(newest "$ANDROID_HOME/ndk")/toolchains/llvm/prebuilt/linux-x86_64/bin
min_sdk=26

work=target/android/work
rm -rf "$work"
mkdir -p "$work/apk" "$work/classes" "$(dirname "$out")"

for abi in ${ABIS:-arm64-v8a}; do
    case $abi in
        arm64-v8a) target=aarch64-linux-android ;;
        x86_64) target=x86_64-linux-android ;;
        *) echo "unknown ABI $abi" >&2; exit 1 ;;
    esac
    var=$(echo "$target" | tr a-z- A-Z_)
    cc=$ndk/$target$min_sdk-clang
    env "CARGO_TARGET_${var}_LINKER=$cc" "CC_$target=$cc" "AR_$target=$ndk/llvm-ar" \
        cargo rustc --profile "$profile" --target "$target" --lib --crate-type cdylib
    dir=$profile
    [ "$profile" = dev ] && dir=debug
    mkdir -p "$work/apk/lib/$abi"
    "$ndk/llvm-strip" -o "$work/apk/lib/$abi/libconnection_manager.so" \
        "target/$target/$dir/libconnection_manager.so"
done

version=$(sed -n '/^version = "/{s/.*"\(.*\)".*/\1/p;q;}' Cargo.toml)
code=$(echo "$version" | awk -F. '{ print $1 * 10000 + $2 * 100 + $3 }')
"$tools/aapt2" compile --dir android/res -o "$work/res.zip"
"$tools/aapt2" link -I "$platform" --manifest android/AndroidManifest.xml \
    --version-name "$version" --version-code "$code" -o "$work/base.apk" "$work/res.zip"
javac -nowarn -source 8 -target 8 -Xlint:-options -bootclasspath "$platform:$tools/core-lambda-stubs.jar" \
    -d "$work/classes" $(find android/java -name '*.java')
"$tools/d8" --release --lib "$platform" --min-api $min_sdk --output "$work/apk" \
    $(find "$work/classes" -name '*.class')
(cd "$work/apk" && zip -q -r ../base.apk classes.dex lib)
"$tools/zipalign" -f -P 16 4 "$work/base.apk" "$work/aligned.apk"

if [ -z "${KEYSTORE:-}" ]; then
    KEYSTORE=target/android/test.keystore
    KEYSTORE_PASSWORD=android
    [ -f "$KEYSTORE" ] || keytool -genkeypair -keystore "$KEYSTORE" -storepass android \
        -alias connection-manager -keyalg RSA -keysize 3072 -validity 10000 \
        -dname "CN=Connection Manager test build" 2>/dev/null
fi
export KEYSTORE_PASSWORD
"$tools/apksigner" sign --ks "$KEYSTORE" --ks-pass env:KEYSTORE_PASSWORD \
    --ks-key-alias connection-manager --out "$out" "$work/aligned.apk"
"$tools/apksigner" verify "$out"
rm -f "$out.idsig"
ls -l "$out"
