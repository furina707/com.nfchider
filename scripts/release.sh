#!/usr/bin/env bash
# Publish the built APK as a GitHub Release in the Xposed-Modules-Repo format:
#   tag        = <versionCode>-<versionName>   (from module.prop)
#   title      = <versionName>
#   body       = section for <versionName> in CHANGELOG.md
#   asset      = dist/NfcHider-v<versionName>-<versionCode>-release.apk
# Requires GH_TOKEN (or `gh auth login` locally) and dist/ populated by the
# workflow's download-artifact step.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

prop() {
  sed -n "s/^$1=//p" module.prop | tr -d '\r' | head -n 1
}

VERSION_NAME="$(prop version)"
VERSION_CODE="$(prop versionCode)"
[ -n "$VERSION_NAME" ] || { echo "error: version= missing in module.prop" >&2; exit 1; }
case "$VERSION_CODE" in
  ''|*[!0-9]*) echo "error: versionCode= must be a number in module.prop" >&2; exit 1 ;;
esac

TAG="${VERSION_CODE}-${VERSION_NAME}"
APK="dist/NfcHider-v${VERSION_NAME}-${VERSION_CODE}-release.apk"

if [ ! -f "$APK" ]; then
  echo "error: $APK not found; dist/ contains:" >&2
  ls -la dist >&2 || true
  exit 1
fi

if [ "${GITHUB_REF_TYPE:-}" = "tag" ] && [ "${GITHUB_REF_NAME:-}" != "$TAG" ]; then
  echo "error: tag '${GITHUB_REF_NAME}' does not match module.prop." >&2
  echo "       Xposed-Modules-Repo requires tag '<versionCode>-<versionName>' = '$TAG'." >&2
  exit 1
fi

mkdir -p build
NOTES="build/release-notes.md"
: > "$NOTES"
if [ -f CHANGELOG.md ]; then
  awk -v heading="## ${VERSION_NAME}" '
    $0 == heading || index($0, heading " ") == 1 || index($0, heading "[") == 1 { capture = 1; next }
    capture && /^## / { exit }
    capture { print }
  ' CHANGELOG.md > "$NOTES"
fi
if [ ! -s "$NOTES" ]; then
  printf 'NFC Hider %s\n' "$VERSION_NAME" > "$NOTES"
fi

if gh release view "$TAG" >/dev/null 2>&1; then
  gh release edit "$TAG" --title "$VERSION_NAME" --notes-file "$NOTES"
  gh release upload "$TAG" "$APK" --clobber
else
  if [ "${GITHUB_REF_TYPE:-}" = "tag" ]; then
    gh release create "$TAG" "$APK" --title "$VERSION_NAME" --notes-file "$NOTES" --verify-tag
  else
    gh release create "$TAG" "$APK" --title "$VERSION_NAME" --notes-file "$NOTES" \
      --target "${GITHUB_SHA:-$(git rev-parse HEAD)}"
  fi
fi

echo "release: $TAG"
