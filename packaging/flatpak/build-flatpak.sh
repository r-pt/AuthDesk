#!/usr/bin/env bash
set -euo pipefail

APP_ID="com.rod.authdesk"
RUNTIME_ID="org.gnome.Platform"
RUNTIME_BRANCH="51"
ARCH="$(uname -m)"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

TAURI_CONF="${REPO_ROOT}/src-tauri/tauri.conf.json"
APP_VERSION="0.3.0"
if [[ -f "${TAURI_CONF}" ]]; then
  if command -v python3 >/dev/null 2>&1; then
    PARSED_VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("version",""))' "${TAURI_CONF}" 2>/dev/null || true)"
  else
    PARSED_VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${TAURI_CONF}" | head -n1)"
  fi
  if [[ -n "${PARSED_VERSION}" ]]; then
    APP_VERSION="${PARSED_VERSION}"
  fi
fi

BINARY_PATH="${REPO_ROOT}/src-tauri/target/release/authdesk"
DESKTOP_FILE="${SCRIPT_DIR}/${APP_ID}.desktop"
METAINFO_FILE="${SCRIPT_DIR}/${APP_ID}.metainfo.xml"
ICON_32="${REPO_ROOT}/src-tauri/icons/32x32.png"
ICON_128="${REPO_ROOT}/src-tauri/icons/128x128.png"
ICON_256="${REPO_ROOT}/src-tauri/icons/128x128@2x.png"
ICON_512="${REPO_ROOT}/src-tauri/icons/icon.png"
SVG_ICON="${REPO_ROOT}/src/assets/brand/authdesk-icon-color.svg"

DIST_DIR="${REPO_ROOT}/dist-flatpak"
BUNDLE_PATH="${DIST_DIR}/AuthDesk-${APP_VERSION}-${ARCH}.flatpak"

REQUIRED_LIB_SONAMES=(
  "libayatana-appindicator3.so.1"
  "libdbusmenu-glib.so.4"
  "libdbusmenu-gtk3.so.4"
)

resolve_host_lib() {
  local soname="$1"
  local candidate=""

  if command -v ldconfig >/dev/null 2>&1; then
    candidate="$(ldconfig -p 2>/dev/null | awk -v lib="${soname}" '$1 == lib {print $NF; exit}')"
    if [[ -n "${candidate}" && -e "${candidate}" ]]; then
      printf '%s\n' "${candidate}"
      return 0
    fi
  fi

  local dir
  for dir in /usr/lib /usr/lib64 /usr/lib/*-linux-gnu /lib /lib64 /lib/*-linux-gnu; do
    if [[ -e "${dir}/${soname}" ]]; then
      printf '%s\n' "${dir}/${soname}"
      return 0
    fi
  done

  return 1
}

if ! command -v flatpak >/dev/null 2>&1; then
  echo "Error: 'flatpak' CLI not found in PATH." >&2
  exit 1
fi

if [[ ! -x "${BINARY_PATH}" ]]; then
  echo "Error: Release binary not found or not executable at: ${BINARY_PATH}" >&2
  echo "Build it first with: npm run tauri build -- --no-bundle" >&2
  exit 1
fi

if ! flatpak info "${RUNTIME_ID}//${RUNTIME_BRANCH}" >/dev/null 2>&1; then
  echo "Error: Flatpak runtime '${RUNTIME_ID}//${RUNTIME_BRANCH}' is not installed." >&2
  echo "Install it with: flatpak install flathub ${RUNTIME_ID}//${RUNTIME_BRANCH}" >&2
  exit 1
fi

for required_file in "${DESKTOP_FILE}" "${METAINFO_FILE}" "${ICON_32}" "${ICON_128}" "${ICON_256}"; do
  if [[ ! -f "${required_file}" ]]; then
    echo "Error: Required packaging asset not found: ${required_file}" >&2
    exit 1
  fi
done

HOST_LIBS=()
for soname in "${REQUIRED_LIB_SONAMES[@]}"; do
  if ! resolved_lib="$(resolve_host_lib "${soname}")"; then
    echo "Error: Required host shared library '${soname}' not found via ldconfig or /usr/lib{,64,/*-linux-gnu}." >&2
    exit 1
  fi
  HOST_LIBS+=("${resolved_lib}")
done

if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate "${DESKTOP_FILE}"
fi

if command -v appstreamcli >/dev/null 2>&1; then
  appstreamcli validate --no-net "${METAINFO_FILE}"
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/authdesk-flatpak.XXXXXX")"
BUILD_DIR="${WORK_DIR}/build-dir"
REPO_DIR="${WORK_DIR}/repo"

cleanup() {
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "[1/5] Initializing Flatpak staging directory (${RUNTIME_ID}//${RUNTIME_BRANCH})..."
flatpak build-init "${BUILD_DIR}" "${APP_ID}" "${RUNTIME_ID}" "${RUNTIME_ID}" "${RUNTIME_BRANCH}"

echo "[2/5] Installing AuthDesk binary, Ayatana/dbusmenu libraries, desktop entry, metainfo, and icons..."
install -Dm755 "${BINARY_PATH}" "${BUILD_DIR}/files/bin/authdesk"

install -d "${BUILD_DIR}/files/lib"
for lib_path in "${HOST_LIBS[@]}"; do
  lib_name="$(basename "${lib_path}")"
  cp -L "${lib_path}" "${BUILD_DIR}/files/lib/${lib_name}"
  chmod 0755 "${BUILD_DIR}/files/lib/${lib_name}"
done

install -Dm644 "${DESKTOP_FILE}" "${BUILD_DIR}/files/share/applications/${APP_ID}.desktop"
install -Dm644 "${METAINFO_FILE}" "${BUILD_DIR}/files/share/metainfo/${APP_ID}.metainfo.xml"

install -Dm644 "${ICON_32}" "${BUILD_DIR}/files/share/icons/hicolor/32x32/apps/${APP_ID}.png"
install -Dm644 "${ICON_128}" "${BUILD_DIR}/files/share/icons/hicolor/128x128/apps/${APP_ID}.png"
install -Dm644 "${ICON_256}" "${BUILD_DIR}/files/share/icons/hicolor/256x256/apps/${APP_ID}.png"
if [[ -f "${ICON_512}" ]]; then
  install -Dm644 "${ICON_512}" "${BUILD_DIR}/files/share/icons/hicolor/512x512/apps/${APP_ID}.png"
fi
if [[ -f "${SVG_ICON}" ]]; then
  install -Dm644 "${SVG_ICON}" "${BUILD_DIR}/files/share/icons/hicolor/scalable/apps/${APP_ID}.svg"
fi

echo "[3/5] Applying hardened offline Flatpak permissions..."
flatpak build-finish "${BUILD_DIR}" \
  --command=authdesk \
  --share=ipc \
  --socket=wayland \
  --socket=fallback-x11 \
  --device=dri \
  --talk-name=org.freedesktop.secrets \
  --talk-name=org.kde.StatusNotifierWatcher \
  --talk-name=org.freedesktop.ScreenSaver \
  --talk-name=org.kde.screensaver \
  --system-talk-name=org.freedesktop.login1 \
  --env=LD_LIBRARY_PATH=/app/lib

echo "[4/5] Exporting to temporary OSTree repository..."
flatpak build-export "${REPO_DIR}" "${BUILD_DIR}" stable

echo "[5/5] Building Flatpak bundle at ${BUNDLE_PATH}..."
mkdir -p "${DIST_DIR}"
flatpak build-bundle "${REPO_DIR}" "${BUNDLE_PATH}" "${APP_ID}" stable

echo ""
echo "Flatpak bundle created successfully:"
echo "  ${BUNDLE_PATH}"
echo ""
echo "Install (user scope):"
echo "  flatpak install --user \"${BUNDLE_PATH}\""
echo ""
echo "Run / Toggle:"
echo "  flatpak run ${APP_ID}"
echo "  flatpak run ${APP_ID} --toggle"
