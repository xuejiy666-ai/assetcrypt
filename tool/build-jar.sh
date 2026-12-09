#!/usr/bin/env bash
set -euo pipefail
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
JAVA_HOME="${JAVA_HOME:-}"
JAVAC="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
JAR="${JAVA_HOME:+$JAVA_HOME/bin/}jar"
DEXLIB2="${DEXLIB2_JAR:-/usr/share/java/dexlib2.jar}"
GUAVA="${GUAVA_JAR:-/usr/share/java/guava.jar}"
APKSIG="${APKSIG_JAR:-/usr/share/java/apksig.jar}"
JSR305="${JSR305_JAR:-/usr/share/java/jsr305.jar}"
for dep in "$DEXLIB2" "$GUAVA" "$APKSIG" "$JSR305"; do
    [[ -f "$dep" ]] || { printf 'Missing build dependency: %s\n' "$dep" >&2; exit 1; }
done
for resource in runtime.dex runtime-arm64-v8a.so runtime-armeabi-v7a.so pine-arm64-v8a.so pine-armeabi-v7a.so; do
    [[ -s "$ROOT/resources/$resource" ]] || { printf 'Missing engine resource: %s (run build-engine.sh first)\n' "$resource" >&2; exit 1; }
done
STAGE="$(mktemp -d "$ROOT/.jar-build.XXXXXXXX")"
trap 'rm -rf -- "$STAGE"' EXIT
mkdir -p "$STAGE/classes"
CP="$DEXLIB2:$GUAVA:$APKSIG:$JSR305"
"$JAVAC" --release 17 -encoding UTF-8 -classpath "$CP" -d "$STAGE/classes" \
    "$ROOT/AssetCrypt.java" "$ROOT/BinaryManifest.java" "$ROOT/RuntimeDex.java" "$ROOT/ElfAlignment.java"
for dep in "$DEXLIB2" "$GUAVA" "$APKSIG" "$JSR305"; do
    (cd "$STAGE/classes" && "$JAR" xf "$dep")
done
# Dependency archive signatures are invalid after merging; the final JAR is unsigned.
if [[ -d "$STAGE/classes/META-INF" ]]; then
    find "$STAGE/classes/META-INF" -type f \( -iname '*.sf' -o -iname '*.rsa' -o -iname '*.dsa' -o -iname '*.ec' -o -name MANIFEST.MF \) -delete
fi
cp -R -- "$ROOT/resources/." "$STAGE/classes/"
if [[ -f "$ROOT/THIRD-PARTY-NOTICES.txt" ]]; then cp -- "$ROOT/THIRD-PARTY-NOTICES.txt" "$STAGE/classes/"; fi
if [[ -d "$ROOT/licenses" ]]; then cp -R -- "$ROOT/licenses" "$STAGE/classes/"; fi
"$JAR" --create --file "$STAGE/assetcrypt.jar" --main-class AssetCrypt -C "$STAGE/classes" .
mv -- "$STAGE/assetcrypt.jar" "$ROOT/assetcrypt.jar"
printf 'Built %s\n' "$ROOT/assetcrypt.jar"
