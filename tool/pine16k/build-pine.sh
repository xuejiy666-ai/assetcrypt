#!/usr/bin/env bash
set -euo pipefail
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUTPUT=${1:-"$HERE/out"}
NDK_PREBUILT=${NDK_PREBUILT:-/workspace/android-validation/android-ndk-r27d/toolchains/llvm/prebuilt/linux-x86_64}
CLANG=${CLANG:-clang-18}
CLANGXX=${CLANGXX:-clang++-18}
API=${PINE_ANDROID_API:-29}
PINE_REV=533500f532c6f9582f485273e7b5d0babfb1194d
XZ_REV=d4a9bc83c72d8087fe36ff388e89599626da7873
for command in "$CLANG" "$CLANGXX" patch tar unzip zip sha256sum mktemp cp; do
    command -v "$command" >/dev/null || { printf 'Missing build command: %s\n' "$command" >&2; exit 1; }
done
case "$API" in ''|*[!0-9]*) printf 'Invalid PINE_ANDROID_API: %s\n' "$API" >&2; exit 1;; esac
if (( API < 29 )); then printf 'Pine runtime build requires API >= 29\n' >&2; exit 1; fi
for target in aarch64 arm; do
    file="$NDK_PREBUILT/lib/clang/18/lib/linux/libclang_rt.builtins-$target-android.a"
    [[ -f "$file" ]] || { printf 'Missing build prerequisite: %s\n' "$file" >&2; exit 1; }
done
[[ -f "$NDK_PREBUILT/sysroot/usr/include/jni.h" ]] || { printf 'Missing NDK sysroot: %s\n' "$NDK_PREBUILT" >&2; exit 1; }
(cd "$HERE/vendor" && sha256sum -c "$HERE/SHA256SUMS")
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
mkdir -p "$WORK/source" "$WORK/cxx" "$WORK/result" "$WORK/aar/jni/arm64-v8a" "$WORK/aar/jni/armeabi-v7a"
tar -xf "$HERE/vendor/pine-$PINE_REV.tar.gz" -C "$WORK/source"
SOURCE="$WORK/source/pine-$PINE_REV"
patch --batch --forward -p1 -d "$SOURCE" -i "$HERE/pine-pages.patch"
tar -xf "$HERE/vendor/xz-embedded-$XZ_REV.tar.gz" -C "$SOURCE/core/src/main/cpp/external/xz-embedded" --strip-components=1
unzip -q "$HERE/vendor/cxx-1.2.0.aar" 'prefab/*' -d "$WORK/cxx"
CXX="$WORK/cxx/prefab/modules/cxx"
CPP="$SOURCE/core/src/main/cpp"
HOST_RESOURCE=$("$CLANG" -print-resource-dir)
COMMON=(-O2 -DNDEBUG -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections
    -flto=thin -fstack-protector-strong --sysroot="$NDK_PREBUILT/sysroot"
    -resource-dir "$NDK_PREBUILT/lib/clang/18" -idirafter "$HOST_RESOURCE/include"
    -I"$CPP/external/xz-embedded/linux/include/linux" -I"$CPP/external/xz-embedded/userspace")
SOURCES=(pine.cpp ruler.cpp android.cpp jni_bridge.cpp art/art_method.cpp art/thread.cpp art/jit.cpp
    trampoline/trampoline_installer.cpp utils/memory.cpp utils/scoped_memory_access_protection.cpp
    utils/elf_image.cpp utils/well_known_classes.cpp)
XZ_SOURCES=(xz_crc32.c xz_dec_lzma2.c xz_dec_stream.c)
for abi in arm64-v8a armeabi-v7a; do
    case "$abi" in
        arm64-v8a) target="aarch64-linux-android$API"; arch=arm64; atomic=aarch64; ARCH_FLAGS=(-ffixed-x18) ;;
        armeabi-v7a) target="armv7a-linux-androideabi$API"; arch=thumb2; atomic=arm; ARCH_FLAGS=(-mthumb -march=armv7-a -mfpu=neon -mfloat-abi=softfp) ;;
    esac
    OBJDIR="$WORK/obj-$abi"
    mkdir -p "$OBJDIR"
    OBJECTS=()
    for file in "${SOURCES[@]}" "trampoline/arch/$arch.cpp"; do
        object="$OBJDIR/${file//\//_}.o"
        "$CLANGXX" --target="$target" "${COMMON[@]}" "${ARCH_FLAGS[@]}" \
            -std=c++17 -nostdinc++ -isystem "$CXX/include" -fno-exceptions -fno-rtti \
            -fvisibility-inlines-hidden -c "$CPP/$file" -o "$object"
        OBJECTS+=("$object")
    done
    for file in "${XZ_SOURCES[@]}"; do
        object="$OBJDIR/$file.o"
        "$CLANG" --target="$target" "${COMMON[@]}" "${ARCH_FLAGS[@]}" \
            -std=c11 -c "$CPP/external/xz-embedded/linux/lib/xz/$file" -o "$object"
        OBJECTS+=("$object")
    done
    object="$OBJDIR/trampoline.S.o"
    "$CLANG" --target="$target" "${COMMON[@]}" "${ARCH_FLAGS[@]}" \
        -c "$CPP/trampoline/arch/$arch.S" -o "$object"
    OBJECTS+=("$object")
    # Use the release's own no-exception libc++ archive and headers. Do not add a
    # new libc++_shared.so dependency or mix NDK libc++ headers with this archive.
    "$CLANGXX" --target="$target" "${COMMON[@]}" "${ARCH_FLAGS[@]}" \
        -nostdlib++ -rtlib=compiler-rt -fuse-ld=lld -shared "${OBJECTS[@]}" \
        "$CXX/libs/android.$abi/libcxx.a" \
        "$NDK_PREBUILT/lib/clang/18/lib/linux/$atomic/libatomic.a" \
        -llog -ldl -lm -Wl,--hash-style=both -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,-Bsymbolic \
        -Wl,--no-undefined -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack \
        -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 \
        -Wl,--build-id=sha1 -Wl,--strip-all -Wl,-soname,libpine.so \
        -o "$WORK/result/pine-$abi.so"
    cp "$WORK/result/pine-$abi.so" "$WORK/aar/jni/$abi/libpine.so"
done
# Preserve every Java/JNI class from the official 0.3.0 AAR, replacing only libpine.so.
cp "$HERE/vendor/core-0.3.0.aar" "$WORK/result/core-0.3.0-pine16k.aar"
(cd "$WORK/aar" && zip -q "$WORK/result/core-0.3.0-pine16k.aar" jni/arm64-v8a/libpine.so jni/armeabi-v7a/libpine.so)
mkdir -p "$OUTPUT"
cp "$WORK/result/pine-arm64-v8a.so" "$WORK/result/pine-armeabi-v7a.so" "$WORK/result/core-0.3.0-pine16k.aar" "$OUTPUT/"
printf 'Rebuilt Pine native libraries and unchanged-Java AAR written to %s\n' "$OUTPUT"
