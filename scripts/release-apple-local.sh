#!/usr/bin/env bash
set -euo pipefail

# Unified local Xcode release helper for Apple platforms (macOS Universal + iOS IPA).
# Standard ProxyVane release workflow:
#   1. Tag push (vX.Y.Z) builds Windows + Linux (x64/arm64) on GitHub Actions.
#   2. Run this script on a local Mac with Xcode + xcodegen to build & upload
#      macOS Universal (.zip) and iOS (.ipa), and optionally publish the Release.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TAG=""
DO_MACOS=1
DO_IOS=1
DO_UPLOAD=0
DO_PUBLISH=0
DO_INSTALL_MACOS=0
SKIP_TESTS=0
CLEANUP_ARTIFACT=0
REPO="tianliangxing/proxy-vane"

usage() {
  cat <<'EOF'
Usage: scripts/release-apple-local.sh [options]

Options:
  --tag <vX.Y.Z>       Release tag (e.g. v0.1.0; required for --upload / --publish)
  --macos-only         Build only macOS Universal archive
  --ios-only           Build only iOS unsigned IPA
  --upload             Upload built Apple artifact(s) to GitHub Release via gh
  --publish            Publish the GitHub Release (--draft=false --latest) after upload
  --install-macos      Ad-hoc self-sign and install /Applications/ProxyVane.app locally
  --skip-tests         Skip standalone Swift logic tests
  --cleanup-artifact   Remove local build archives after upload
  --repo <owner/repo>  Target GitHub repository (default: tianliangxing/proxy-vane)
  -h, --help           Show this help
EOF
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --tag) TAG="${2:-}"; shift 2 ;;
      --macos-only) DO_MACOS=1; DO_IOS=0; shift ;;
      --ios-only) DO_MACOS=0; DO_IOS=1; shift ;;
      --upload) DO_UPLOAD=1; shift ;;
      --publish) DO_PUBLISH=1; DO_UPLOAD=1; shift ;;
      --install-macos) DO_INSTALL_MACOS=1; shift ;;
      --skip-tests) SKIP_TESTS=1; shift ;;
      --cleanup-artifact) CLEANUP_ARTIFACT=1; shift ;;
      --repo) REPO="${2:-}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
  done

  if [ "$DO_UPLOAD" -eq 1 ] && [ -z "$TAG" ]; then
    echo "Error: --upload / --publish requires --tag <vX.Y.Z>" >&2
    exit 2
  fi
}

main() {
  parse_args "$@"

  local common_args=(--repo "$REPO")
  if [ -n "$TAG" ]; then common_args+=(--tag "$TAG"); fi
  if [ "$DO_UPLOAD" -eq 1 ]; then common_args+=(--upload); fi
  if [ "$SKIP_TESTS" -eq 1 ]; then common_args+=(--skip-tests); fi
  if [ "$CLEANUP_ARTIFACT" -eq 1 ]; then common_args+=(--cleanup-artifact); fi

  if [ "$DO_UPLOAD" -eq 1 ]; then
    if ! gh -R "$REPO" release view "$TAG" >/dev/null 2>&1; then
      echo "Error: GitHub Release $TAG does not exist yet on $REPO." >&2
      echo "Push tag $TAG first (so Windows/Linux CI creates the draft release), or create it via gh release create." >&2
      exit 1
    fi
  fi

  if [ "$DO_MACOS" -eq 1 ]; then
    echo "=== [Apple Local Release] Building macOS Universal via local Xcode ==="
    local mac_args=("${common_args[@]}")
    if [ "$DO_INSTALL_MACOS" -eq 1 ]; then mac_args+=(--install-selfsigned); fi
    bash "$REPO_ROOT/MacOS/scripts/release-local.sh" "${mac_args[@]}"
  fi

  if [ "$DO_IOS" -eq 1 ]; then
    echo "=== [Apple Local Release] Building iOS unsigned IPA via local Xcode ==="
    bash "$REPO_ROOT/iOS/scripts/release-local.sh" "${common_args[@]}"
  fi

  if [ "$DO_PUBLISH" -eq 1 ]; then
    echo "=== [Apple Local Release] Publishing GitHub Release $TAG ==="
    gh -R "$REPO" release edit "$TAG" --draft=false --latest
    gh -R "$REPO" release view "$TAG" --json tagName,name,isDraft,publishedAt,url,assets \
      --jq '{tagName, name, isDraft, publishedAt, url, assets: [.assets[] | {name, size}]}'
  fi
}

main "$@"
