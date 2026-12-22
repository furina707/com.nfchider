#!/usr/bin/env bash
# Publish the built APK as a GitHub Release in the Xposed-Modules-Repo format:
#   tag        = <versionCode>-<versionName>   (from module.prop)
#   title      = <versionName>
#   body       = section for <versionName> in CHANGELOG.md
#   asset      = dist/NfcHider-v<versionName>-<versionCode>-release.apk
# Requires GH_TOKEN (or `gh auth login` locally) and dist/ populated by the
# workflow's download-artifact step.
#
# Optional distribution target:
#   RELEASE_REPO=Xposed-Modules-Repo/com.nfchider
#     Publish into that repository instead of the current one. Its tag is
#     created from RELEASE_BRANCH (default: main) because source repo tags do
#     not exist there, and README.md / SUMMARY / module.prop / CHANGELOG.md are
#     synced to RELEASE_BRANCH so the module index sees current metadata.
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
TARGET_REPO="${RELEASE_REPO:-}"
RELEASE_BRANCH="${RELEASE_BRANCH:-main}"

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

GH=(gh)
if [ -n "$TARGET_REPO" ]; then
  GH=(gh -R "$TARGET_REPO")
fi

# Sync repository metadata required by Xposed-Modules-Repo to the target repo.
if [ -n "$TARGET_REPO" ]; then
  for file in README.md SUMMARY module.prop CHANGELOG.md; do
    [ -f "$file" ] || continue
    api_path="repos/$TARGET_REPO/contents/$file"
    sha="$(gh api "$api_path?ref=$RELEASE_BRANCH" --jq '.sha' 2>/dev/null || true)"
    content_b64="$(base64 < "$file" | tr -d '\r\n')"
    args=(--method PUT "$api_path"
      -f "message=chore: sync $file for $TAG"
      -f "content=$content_b64"
      -f "branch=$RELEASE_BRANCH")
    if [ -n "$sha" ]; then
      args+=(-f "sha=$sha")
    fi
    gh api "${args[@]}" >/dev/null
    echo "synced: $file -> $TARGET_REPO@$RELEASE_BRANCH"
  done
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

if "${GH[@]}" release view "$TAG" >/dev/null 2>&1; then
  "${GH[@]}" release edit "$TAG" --title "$VERSION_NAME" --notes-file "$NOTES"
  "${GH[@]}" release upload "$TAG" "$APK" --clobber
else
  if [ -n "$TARGET_REPO" ]; then
    # The tag does not exist in the distribution repo yet; create it from the
    # target branch rather than the source repo's SHA.
    "${GH[@]}" release create "$TAG" "$APK" \
      --title "$VERSION_NAME" --notes-file "$NOTES" --target "$RELEASE_BRANCH"
  elif [ "${GITHUB_REF_TYPE:-}" = "tag" ]; then
    "${GH[@]}" release create "$TAG" "$APK" \
      --title "$VERSION_NAME" --notes-file "$NOTES" --verify-tag
  elif git ls-remote --tags origin "refs/tags/$TAG" 2>/dev/null | grep -q .; then
    # Tag already exists in this repository (e.g. mirrored from the source
    # repo on workflow_dispatch): attach the release to it as-is.
    "${GH[@]}" release create "$TAG" "$APK" \
      --title "$VERSION_NAME" --notes-file "$NOTES" --verify-tag
  else
    "${GH[@]}" release create "$TAG" "$APK" \
      --title "$VERSION_NAME" --notes-file "$NOTES" \
      --target "${GITHUB_SHA:-$(git rev-parse HEAD)}"
  fi
fi

echo "release: $TAG${TARGET_REPO:+ ($TARGET_REPO)}"
