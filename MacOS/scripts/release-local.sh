#!/usr/bin/env bash
set -euo pipefail

# Modular local macOS Universal unsigned app build, optional ad-hoc self-sign
# install, and GitHub Release upload helper for ProxyVane.
# Replaces congested GitHub Actions macOS runners with fast local Xcode builds.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MACOS_ROOT="$REPO_ROOT/MacOS/ProxyVane"
OUTPUT_DIR="$MACOS_ROOT/output"

TAG=""
VERSION=""
DO_UPLOAD=0
DO_INSTALL_SELFSIGNED=0
SKIP_TESTS=0
CLEANUP_ARTIFACT=0
REPO="tianliangxing/proxy-vane"
WORK_DIR=""
ARTIFACT_PATH=""
CREATED_APP_XCCONFIG=0
CREATED_EXT_XCCONFIG=0

usage() {
  cat <<'EOF'
Usage: MacOS/scripts/release-local.sh [options]

Options:
  --tag <vX.Y.Z>         Release tag to name and upload the archive (e.g. v0.1.0)
  --upload               Upload resulting Universal zip to GitHub Release via gh
  --install-selfsigned   Ad-hoc self-sign (without Apple restricted entitlements)
                         and install to /Applications/ProxyVane.app
  --skip-tests           Skip standalone macOS Swift logic tests
  --cleanup-artifact     Remove local zip in MacOS/ProxyVane/output/ after upload
  --repo <owner/repo>    Target GitHub repository (default: tianliangxing/proxy-vane)
  -h, --help             Show this help
EOF
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --tag) TAG="${2:-}"; shift 2 ;;
      --upload) DO_UPLOAD=1; shift ;;
      --install-selfsigned) DO_INSTALL_SELFSIGNED=1; shift ;;
      --skip-tests) SKIP_TESTS=1; shift ;;
      --cleanup-artifact) CLEANUP_ARTIFACT=1; shift ;;
      --repo) REPO="${2:-}"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
  done

  if [ "$DO_UPLOAD" -eq 1 ] && [ -z "$TAG" ]; then
    echo "Error: --upload requires --tag <vX.Y.Z>" >&2
    exit 2
  fi

  local build_ver
  build_ver="$(grep -m1 '^VERSION=' "$MACOS_ROOT/build.sh" | cut -d'"' -f2)"
  local proj_vers
  proj_vers="$(grep "MARKETING_VERSION" "$MACOS_ROOT/ProxyVane.xcodeproj/project.pbxproj" | sed -E 's/.*= *([^;]+);.*/\1/' | sort -u)"
  if [ "$proj_vers" != "$build_ver" ]; then
    echo "Error: macOS version mismatch (build.sh=$build_ver, pbxproj=$proj_vers)" >&2
    exit 1
  fi

  if [ -n "$TAG" ]; then
    VERSION="${TAG#v}"
    if [ "$VERSION" != "$build_ver" ]; then
      echo "Error: --tag version ($VERSION) does not match macOS source version ($build_ver)" >&2
      exit 1
    fi
  else
    VERSION="$build_ver"
  fi
}

cleanup() {
  if [ "$CREATED_APP_XCCONFIG" -eq 1 ]; then
    rm -f "$MACOS_ROOT/Signing-Config-app.xcconfig"
  fi
  if [ "$CREATED_EXT_XCCONFIG" -eq 1 ]; then
    rm -f "$MACOS_ROOT/Signing-Config-ext.xcconfig"
  fi
  if [ -n "$WORK_DIR" ] && [ -d "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}

run_tests() {
  if [ "$SKIP_TESTS" -eq 1 ]; then
    echo "Skipping macOS logic tests (--skip-tests)."
    return
  fi
  echo "Running standalone macOS Swift logic tests..."
  bash "$REPO_ROOT/MacOS/tests/logic/run.sh"
}

prepare_xcconfigs() {
  if [ ! -f "$MACOS_ROOT/Signing-Config-app.xcconfig" ]; then
    cat <<'EOF' > "$MACOS_ROOT/Signing-Config-app.xcconfig"
PRODUCT_NAME = ProxyVane
PRODUCT_BUNDLE_IDENTIFIER = io.github.shuangxingtian.proxyvane
PRODUCT_MODULE_NAME = ProxyVane
EOF
    CREATED_APP_XCCONFIG=1
  fi
  if [ ! -f "$MACOS_ROOT/Signing-Config-ext.xcconfig" ]; then
    cat <<'EOF' > "$MACOS_ROOT/Signing-Config-ext.xcconfig"
PRODUCT_NAME = io.github.shuangxingtian.proxyvane.extension
PRODUCT_BUNDLE_IDENTIFIER = io.github.shuangxingtian.proxyvane.extension
PRODUCT_MODULE_NAME = ProxyVaneExtension
EOF
    CREATED_EXT_XCCONFIG=1
  fi
}

assert_universal() {
  local binary="$1"
  local archs
  archs="$(lipo -archs "$binary" 2>/dev/null || echo "")"
  if [[ "$archs" != *"arm64"* || "$archs" != *"x86_64"* ]]; then
    echo "Error: $binary is not universal (found: ${archs:-none})" >&2
    exit 1
  fi
  echo "  universal ok: $binary ($archs)"
}

build_macos_app() {
  local dev_dir="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
  echo "Building unsigned Universal macOS Release app via local Xcode..."
  DEVELOPER_DIR="$dev_dir" xcodebuild \
    -project "$MACOS_ROOT/ProxyVane.xcodeproj" \
    -scheme ProxyVane \
    -configuration Release \
    -derivedDataPath "$WORK_DIR/DerivedData" \
    ARCHS="arm64 x86_64" \
    ONLY_ACTIVE_ARCH=NO \
    CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO \
    CODE_SIGN_IDENTITY="" \
    PROVISIONING_PROFILE_SPECIFIER="" \
    DEVELOPMENT_TEAM="" \
    clean build

  local app_path="$WORK_DIR/DerivedData/Build/Products/Release/ProxyVane.app"
  for notice in LICENSE THIRD_PARTY_NOTICES.md; do
    if [ ! -f "$app_path/Contents/Resources/$notice" ]; then
      echo "Error: missing $notice in $app_path/Contents/Resources/" >&2
      exit 1
    fi
  done

  assert_universal "$app_path/Contents/MacOS/ProxyVane"
  local ext_bin="$app_path/Contents/Library/SystemExtensions/io.github.shuangxingtian.proxyvane.extension.systemextension/Contents/MacOS/io.github.shuangxingtian.proxyvane.extension"
  if [ ! -f "$ext_bin" ]; then
    echo "Error: missing embedded system extension binary at $ext_bin" >&2
    exit 1
  fi
  assert_universal "$ext_bin"
}

package_zip() {
  local app_path="$WORK_DIR/DerivedData/Build/Products/Release/ProxyVane.app"
  mkdir -p "$OUTPUT_DIR"
  ARTIFACT_PATH="$OUTPUT_DIR/ProxyVane-macOS-v${VERSION}-Universal-unsigned.zip"
  rm -f "$ARTIFACT_PATH"
  ditto -c -k --keepParent "$app_path" "$ARTIFACT_PATH"
  echo "Packaged macOS Universal archive: $ARTIFACT_PATH"
  ls -lh "$ARTIFACT_PATH"
}

install_selfsigned_app() {
  if [ "$DO_INSTALL_SELFSIGNED" -ne 1 ]; then
    return
  fi

  local built_app="$WORK_DIR/DerivedData/Build/Products/Release/ProxyVane.app"
  local stage_app="$WORK_DIR/ProxyVane-selfsigned.app"
  ditto "$built_app" "$stage_app"

  local ext_bundle="$stage_app/Contents/Library/SystemExtensions/io.github.shuangxingtian.proxyvane.extension.systemextension"
  if [ -d "$ext_bundle" ]; then
    codesign --force --sign - --timestamp=none "$ext_bundle"
  fi
  codesign --force --sign - --timestamp=none "$stage_app"
  codesign --verify --deep --strict --verbose=2 "$stage_app"

  pkill -x ProxyVane 2>/dev/null || true
  sleep 0.5
  rm -rf /Applications/ProxyVane.app
  ditto "$stage_app" /Applications/ProxyVane.app
  xattr -dr com.apple.quarantine /Applications/ProxyVane.app 2>/dev/null || true
  echo "Installed ad-hoc self-signed app to /Applications/ProxyVane.app"
}

upload_artifact() {
  if [ "$DO_UPLOAD" -ne 1 ]; then
    return
  fi

  echo "Uploading $ARTIFACT_PATH to $REPO release $TAG..."
  gh -R "$REPO" release upload "$TAG" "$ARTIFACT_PATH" --clobber
  echo "Upload complete."

  if [ "$CLEANUP_ARTIFACT" -eq 1 ]; then
    rm -f "$ARTIFACT_PATH"
    echo "Removed local artifact after upload: $ARTIFACT_PATH"
  fi
}

main() {
  parse_args "$@"
  trap cleanup EXIT
  WORK_DIR="$(mktemp -d /tmp/pv-macos-release.XXXXXX)"

  run_tests
  prepare_xcconfigs
  build_macos_app
  package_zip
  install_selfsigned_app
  upload_artifact
}

main "$@"
