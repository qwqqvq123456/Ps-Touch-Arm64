#!/usr/bin/env sh
# Build the V39 APK from the supported Photoshop Touch 1.3.7 source.
#
#   tools/build-v39.sh <source.apk> [output.apk] [key-dir]
#
# The embedded bundle (app/src/main/assets/bundle.at64) is bound to the source
# variant listed in README.md, so the source has to be that exact APK.
set -eu

SOURCE=${1:?usage: tools/build-v39.sh <source.apk> [output.apk] [key-dir]}
OUTPUT=${2:-ps-touch-v39.apk}
KEYS=${3:-build/keys}

./gradlew :engine:installDist --console=plain
ENGINE=engine/build/install/engine/bin/engine

exec "$ENGINE" \
    --package-name air.org.psccrevived.pstouch \
    "$SOURCE" app/src/main/assets/bundle.at64 "$OUTPUT" "$KEYS"
