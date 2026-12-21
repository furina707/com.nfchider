#!/usr/bin/env bash
# Build NFC Hider APK with the Android SDK command line tools (no Gradle).
#
# Required environment:
#   ANDROID_HOME (or ANDROID_SDK_ROOT) with platforms/android-36 and build-tools/36.0.0
#   JDK 17+ (javac, jar, keytool) on PATH
#
# Optional signing environment:
#   KEYSTORE_BASE64 + KEYSTORE_PASSWORD + KEY_ALIAS (+ KEY_PASSWORD)
#   or KEYSTORE_FILE (path to a PKCS12/JKS keystore)
# Without signing secrets an ephemeral debug key is generated under build/signing/.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$ANDROID_HOME" ]; then
  echo "error: ANDROID_HOME (or ANDROID_SDK_ROOT) is not set" >&2
  exit 1
fi

case "$(uname -s 2>/dev/null || echo unknown)" in
  MINGW*|MSYS*|CYGWIN*) CP_SEP=';' ;;
  *) CP_SEP=':' ;;
esac

PLATFORM="${ANDROID_PLATFORM:-android-36}"
BUILD_TOOLS_VERSION="${ANDROID_BUILD_TOOLS:-36.0.0}"
MIN_SDK="${MIN_SDK:-29}"
TARGET_SDK="${TARGET_SDK:-36}"
LIBXPOSED_VERSION="${LIBXPOSED_VERSION:-102.0.0}"
LIBXPOSED_REPO="${LIBXPOSED_REPO:-https://repo.maven.apache.org/maven2/io/github/libxposed}"

ANDROID_JAR="$ANDROID_HOME/platforms/$PLATFORM/android.jar"
BUILD_TOOLS="$ANDROID_HOME/build-tools/$BUILD_TOOLS_VERSION"

[ -f "$ANDROID_JAR" ] || { echo "error: missing $ANDROID_JAR" >&2; exit 1; }
[ -d "$BUILD_TOOLS" ] || { echo "error: missing $BUILD_TOOLS" >&2; exit 1; }

find_tool() {
  local name="$1" candidate
  for candidate in "$BUILD_TOOLS/$name" "$BUILD_TOOLS/$name.exe" "$BUILD_TOOLS/$name.bat"; do
    if [ -f "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  echo "error: $name not found in $BUILD_TOOLS" >&2
  return 1
}

AAPT2="$(find_tool aapt2)"
D8="$(find_tool d8)"
ZIPALIGN="$(find_tool zipalign)"
APKSIGNER="$(find_tool apksigner)"

if ! command -v javac >/dev/null 2>&1 && [ -n "${JAVA_HOME:-}" ]; then
  export PATH="$JAVA_HOME/bin:$PATH"
fi
command -v javac >/dev/null 2>&1 || { echo "error: javac not found (JDK 17+ required)" >&2; exit 1; }
command -v keytool >/dev/null 2>&1 || { echo "error: keytool not found (JDK 17+ required)" >&2; exit 1; }

prop() {
  sed -n "s/^$1=//p" module.prop | tr -d '\r' | head -n 1
}

VERSION_NAME="$(prop version)"
VERSION_CODE="$(prop versionCode)"
[ -n "$VERSION_NAME" ] || { echo "error: version= missing in module.prop" >&2; exit 1; }
case "$VERSION_CODE" in
  ''|*[!0-9]*) echo "error: versionCode= must be a number in module.prop" >&2; exit 1 ;;
esac

for required in \
  src/AndroidManifest.xml \
  src/META-INF/xposed/java_init.list \
  src/META-INF/xposed/module.prop \
  src/res/values/strings.xml; do
  [ -f "$required" ] || { echo "error: missing $required" >&2; exit 1; }
done

if ! grep -q '^minApiVersion=' src/META-INF/xposed/module.prop ||
   ! grep -q '^targetApiVersion=' src/META-INF/xposed/module.prop; then
  echo "error: src/META-INF/xposed/module.prop must define minApiVersion and targetApiVersion" >&2
  exit 1
fi

BUILD_DIR="build"
rm -rf "$BUILD_DIR/classes" "$BUILD_DIR/dex" "$BUILD_DIR/res" "$BUILD_DIR/apk-root" "$BUILD_DIR/dist"
mkdir -p "$BUILD_DIR/classes" "$BUILD_DIR/dex" "$BUILD_DIR/res" "$BUILD_DIR/apk-root/META-INF/xposed" "$BUILD_DIR/dist" "$BUILD_DIR/deps"

# 1. Resolve libxposed AARs (cached in build/deps between local builds).
for artifact in api interface service; do
  if [ ! -f "$BUILD_DIR/deps/$artifact/classes.jar" ]; then
    curl -fsSL "$LIBXPOSED_REPO/$artifact/$LIBXPOSED_VERSION/$artifact-$LIBXPOSED_VERSION.aar" \
      -o "$BUILD_DIR/deps/$artifact.aar"
    unzip -o -q "$BUILD_DIR/deps/$artifact.aar" classes.jar -d "$BUILD_DIR/deps/$artifact"
  fi
done

# 2. Compile module sources against android.jar + libxposed api.
JAVA_SOURCES="$(find src -name '*.java' -print | sort)"
[ -n "$JAVA_SOURCES" ] || { echo "error: no Java sources under src/" >&2; exit 1; }
# shellcheck disable=SC2086
javac --release 17 -encoding UTF-8 \
  -cp "$ANDROID_JAR$CP_SEP$BUILD_DIR/deps/api/classes.jar" \
  -d "$BUILD_DIR/classes" $JAVA_SOURCES

# Every class listed in java_init.list must be present in the compiled output,
# otherwise the framework loads the module and silently finds no entry point.
while IFS= read -r entry_class; do
  entry_class="${entry_class%$'\r'}"
  [ -n "$entry_class" ] || continue
  entry_class_file="$BUILD_DIR/classes/$(printf '%s' "$entry_class" | tr '.' '/').class"
  if [ ! -f "$entry_class_file" ]; then
    echo "error: entry class '$entry_class' from java_init.list was not compiled ($entry_class_file missing)" >&2
    exit 1
  fi
done < src/META-INF/xposed/java_init.list

# 3. Dex module classes together with libxposed service + interface runtime.
#    service contains XposedProvider (declared in the manifest); interface holds
#    the IXposedService/IXposedScopeCallback definitions it references.
CLASS_FILES="$(find "$BUILD_DIR/classes" -name '*.class' -print | sort)"
# shellcheck disable=SC2086
"$D8" --release --min-api "$MIN_SDK" --lib "$ANDROID_JAR" \
  --output "$BUILD_DIR/dex" $CLASS_FILES \
  "$BUILD_DIR/deps/service/classes.jar" \
  "$BUILD_DIR/deps/interface/classes.jar"

[ -f "$BUILD_DIR/dex/classes.dex" ] || { echo "error: d8 did not produce classes.dex" >&2; exit 1; }

# 4. Compile resources + link manifest into a base APK.
"$AAPT2" compile --dir src/res -o "$BUILD_DIR/res/compiled.zip"
"$AAPT2" link \
  -o "$BUILD_DIR/base.apk" \
  -I "$ANDROID_JAR" \
  --manifest src/AndroidManifest.xml \
  --min-sdk-version "$MIN_SDK" \
  --target-sdk-version "$TARGET_SDK" \
  --version-code "$VERSION_CODE" \
  --version-name "$VERSION_NAME" \
  "$BUILD_DIR/res/compiled.zip"

# 5. Add dex + META-INF/xposed metadata without rebuilding the archive from
#    scratch. jar --update preserves existing entry order and compression, so
#    resources.arsc stays STORED as required for targetSdk >= 30.
cp "$BUILD_DIR/base.apk" "$BUILD_DIR/unsigned.apk"
cp "$BUILD_DIR/dex/classes.dex" "$BUILD_DIR/apk-root/classes.dex"
cp src/META-INF/xposed/java_init.list "$BUILD_DIR/apk-root/META-INF/xposed/"
cp src/META-INF/xposed/module.prop "$BUILD_DIR/apk-root/META-INF/xposed/"
if [ -f src/META-INF/xposed/scope.list ]; then
  cp src/META-INF/xposed/scope.list "$BUILD_DIR/apk-root/META-INF/xposed/"
fi
jar --update --no-manifest --file "$BUILD_DIR/unsigned.apk" \
  -C "$BUILD_DIR/apk-root" classes.dex \
  -C "$BUILD_DIR/apk-root" META-INF

# 6. Align, sign, verify.
"$ZIPALIGN" -p -f 4 "$BUILD_DIR/unsigned.apk" "$BUILD_DIR/aligned.apk"

SIGN_KEYSTORE=""
KEY_ALIAS_FINAL=""
KEYSTORE_PASSWORD_FINAL=""
KEY_PASSWORD_FINAL=""
if [ -n "${KEYSTORE_BASE64:-}" ]; then
  : "${KEYSTORE_PASSWORD:?KEYSTORE_PASSWORD is required when KEYSTORE_BASE64 is set}"
  : "${KEY_ALIAS:?KEY_ALIAS is required when KEYSTORE_BASE64 is set}"
  mkdir -p "$BUILD_DIR/signing"
  SIGN_KEYSTORE="$BUILD_DIR/signing/keystore.jks"
  printf '%s' "$KEYSTORE_BASE64" | base64 -d > "$SIGN_KEYSTORE"
  KEY_ALIAS_FINAL="$KEY_ALIAS"
  KEYSTORE_PASSWORD_FINAL="$KEYSTORE_PASSWORD"
  KEY_PASSWORD_FINAL="${KEY_PASSWORD:-$KEYSTORE_PASSWORD}"
elif [ -n "${KEYSTORE_FILE:-}" ]; then
  [ -f "$KEYSTORE_FILE" ] || { echo "error: KEYSTORE_FILE not found: $KEYSTORE_FILE" >&2; exit 1; }
  : "${KEYSTORE_PASSWORD:?KEYSTORE_PASSWORD is required when KEYSTORE_FILE is set}"
  : "${KEY_ALIAS:?KEY_ALIAS is required when KEYSTORE_FILE is set}"
  SIGN_KEYSTORE="$KEYSTORE_FILE"
  KEY_ALIAS_FINAL="$KEY_ALIAS"
  KEYSTORE_PASSWORD_FINAL="$KEYSTORE_PASSWORD"
  KEY_PASSWORD_FINAL="${KEY_PASSWORD:-$KEYSTORE_PASSWORD}"
else
  echo "warning: no signing secrets configured; generating an ephemeral debug keystore." >&2
  echo "warning: builds signed with a different key cannot be installed as an update." >&2
  mkdir -p "$BUILD_DIR/signing"
  SIGN_KEYSTORE="$BUILD_DIR/signing/debug.keystore"
  KEY_ALIAS_FINAL="debug"
  KEYSTORE_PASSWORD_FINAL="android"
  KEY_PASSWORD_FINAL="android"
  if [ ! -f "$SIGN_KEYSTORE" ]; then
    keytool -genkeypair -noprompt \
      -alias "$KEY_ALIAS_FINAL" -keyalg RSA -keysize 2048 -validity 10000 \
      -keystore "$SIGN_KEYSTORE" \
      -storepass "$KEYSTORE_PASSWORD_FINAL" -keypass "$KEY_PASSWORD_FINAL" \
      -dname "CN=NFC Hider, O=furina707, C=CN" >/dev/null 2>&1
  fi
fi

APK_NAME="NfcHider-v${VERSION_NAME}-${VERSION_CODE}-release.apk"
APK_OUT="$BUILD_DIR/dist/$APK_NAME"
"$APKSIGNER" sign \
  --ks "$SIGN_KEYSTORE" \
  --ks-key-alias "$KEY_ALIAS_FINAL" \
  --ks-pass "pass:$KEYSTORE_PASSWORD_FINAL" \
  --key-pass "pass:$KEY_PASSWORD_FINAL" \
  --v1-signing-enabled true \
  --v2-signing-enabled true \
  --v3-signing-enabled true \
  --out "$APK_OUT" \
  "$BUILD_DIR/aligned.apk"

"$ZIPALIGN" -c 4 "$APK_OUT"
"$APKSIGNER" verify --print-certs "$APK_OUT" >/dev/null

echo "apk:    $APK_OUT"
if command -v sha256sum >/dev/null 2>&1; then
  echo "sha256: $(sha256sum "$APK_OUT" | cut -d' ' -f1)"
fi
