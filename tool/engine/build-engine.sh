#!/usr/bin/env bash
set -euo pipefail
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
OUTPUT=${1:-"$HERE/../resources"}
NDK_PREBUILT=${NDK_PREBUILT:-/workspace/android-validation/android-ndk-r27d/toolchains/llvm/prebuilt/linux-x86_64}
ANDROID_API=${ANDROID_API:-"$ROOT/compile-api"}
DX_JAR=${DX_JAR:-/workspace/assets-upgrade/dx-modern.jar}
PINE_AAR=${PINE_AAR:-"$HERE/../pine16k/out/core-0.3.0-pine16k.aar"}
CLANG=${CLANG:-clang-18}
DEXLIB_CP=${DEXLIB_CP:-/usr/share/java/dexlib2.jar:/usr/share/java/guava.jar}
STRIPPER=${STRIPPER:-"$ROOT/MigrateAssets.java"}

for file in "$NDK_PREBUILT/sysroot/usr/include/jni.h" "$NDK_PREBUILT/lib/clang/18/lib/linux/libclang_rt.builtins-aarch64-android.a" \
    "$NDK_PREBUILT/lib/clang/18/lib/linux/libclang_rt.builtins-arm-android.a" \
    "$ANDROID_API/android/content/Context.class" "$ANDROID_API/android/content/ContextWrapper.class" \
    "$ANDROID_API/android/content/res/AssetManager.class" "$ANDROID_API/android/content/res/AssetFileDescriptor.class" \
    "$ANDROID_API/android/os/ParcelFileDescriptor.class" "$DX_JAR" "$PINE_AAR" "$STRIPPER"; do
    if [[ ! -f "$file" ]]; then printf 'Missing build prerequisite: %s\n' "$file" >&2; exit 1; fi
done
for command in "$CLANG" javac java jar unzip zip cp mktemp; do
    command -v "$command" >/dev/null || { printf 'Missing build command: %s\n' "$command" >&2; exit 1; }
done
mkdir -p "$OUTPUT"
OUTPUT=$(CDPATH= cd -- "$OUTPUT" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
mkdir -p "$WORK/pine" "$WORK/stubs" "$WORK/classes" "$WORK/stripper" "$WORK/dex-in"
unzip -q "$PINE_AAR" classes.jar jni/arm64-v8a/libpine.so jni/armeabi-v7a/libpine.so -d "$WORK/pine"

# Only engine templates and Pine are dexed. Compile-only Android APIs never enter the JAR.
javac -g:none --release 8 -cp "$ANDROID_API" -d "$WORK/stubs" \
    "$HERE/stubs/android/app/Application.java"
javac -g:none --release 8 -cp "$WORK/stubs:$ANDROID_API:$WORK/pine/classes.jar" \
    -d "$WORK/classes" "$HERE/java/assetcrypt/template/Boot.java" "$HERE/java/assetcrypt/template/Bridge.java"
unzip -q "$WORK/pine/classes.jar" 'top/*' -d "$WORK/classes"
jar cf "$WORK/runtime.jar" -C "$WORK/classes" .
java -cp "$DX_JAR" com.android.dx.command.Main --dex --min-sdk-version=29 \
    --output="$WORK/dex-in/classes.dex" "$WORK/runtime.jar"
# With only two arguments, the existing migration helper strips debug data without rewriting calls.
javac --release 17 -cp "$DEXLIB_CP" -d "$WORK/stripper" "$STRIPPER"
(cd "$WORK/dex-in" && zip -q "$WORK/generated.zip" classes.dex)
java -cp "$WORK/stripper:$DEXLIB_CP" MigrateAssets "$WORK/generated.zip" "$WORK/stripped"
cp "$WORK/stripped/classes.dex" "$OUTPUT/runtime.dex"

# The NDK's x86 host executables are not used on this arm64 build host. Host clang18 uses
# the NDK sysroot and matching target compiler-rt archives. No original APK native library is touched.
HOST_RESOURCE=$($CLANG -print-resource-dir)
for abi in arm64-v8a armeabi-v7a; do
    case "$abi" in
        arm64-v8a) target=aarch64-linux-android29 ;;
        armeabi-v7a) target=armv7a-linux-androideabi29 ;;
    esac
    "$CLANG" --target="$target" --sysroot="$NDK_PREBUILT/sysroot" \
        -resource-dir "$NDK_PREBUILT/lib/clang/18" -isystem "$HOST_RESOURCE/include" \
        -rtlib=compiler-rt -fuse-ld=lld -std=c11 -D_GNU_SOURCE \
        -shared -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections -O2 \
        -Wl,--gc-sections -Wl,--strip-all -Wl,--no-undefined \
        -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 \
        -I"$HERE/native" "$HERE/native/runtime.c" "$HERE/native/monocypher.c" \
        -landroid -o "$OUTPUT/runtime-$abi.so"
    cp "$WORK/pine/jni/$abi/libpine.so" "$OUTPUT/pine-$abi.so"
done
printf 'Runtime resources written to %s\n' "$OUTPUT"
