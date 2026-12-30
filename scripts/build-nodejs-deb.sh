#!/usr/bin/env bash
set -euo pipefail

# Build sovereign Debian packages for upstream Node.js 24 LTS (amd64 & arm64)
# for publication on https://apt.eluvix.com (Eluvixos/apt).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

NODE_VERSION="${NODE_VERSION:-24.24.0}"
DEB_REV="${DEB_REV:-1eluvix1}"
OUTPUT_DIR="${OUTPUT_DIR:-${REPO_ROOT}/output/nodejs}"
SIGN_KEY=""
PUB_KEY="${REPO_ROOT}/keys/release-signing/apt-packages-signing.pub"
ARCHES="amd64 arm64"

# Pinned official nodejs.org SHA-256 checksums for v24.24.0
SHA256_24_24_0_X64="e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17"
SHA256_24_24_0_ARM64="1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) NODE_VERSION="$2"; shift 2 ;;
    --rev) DEB_REV="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --sign-key) SIGN_KEY="$2"; shift 2 ;;
    --pub-key) PUB_KEY="$2"; shift 2 ;;
    --arch) ARCHES="$2"; shift 2 ;;
    -h|--help)
      echo "Usage: $0 [--version VER] [--rev REV] [--output-dir DIR] [--sign-key PEM] [--pub-key PEM] [--arch 'amd64 arm64']"
      exit 0
      ;;
    *) echo "[!] Unknown option: $1" >&2; exit 1 ;;
  esac
done

mkdir -p "${OUTPUT_DIR}"
WORK_DIR="$(mktemp -d /tmp/eluvix-nodejs-deb.XXXXXX)"
trap 'rm -rf "${WORK_DIR}"' EXIT

SHASUMS_FILE="${WORK_DIR}/SHASUMS256.txt"
curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
  -o "${SHASUMS_FILE}" "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt"

build_arch() {
  local deb_arch="$1"
  local node_arch=""
  local pinned_sha=""
  case "${deb_arch}" in
    amd64)
      node_arch="x64"
      [[ "${NODE_VERSION}" == "24.24.0" ]] && pinned_sha="${SHA256_24_24_0_X64}"
      ;;
    arm64)
      node_arch="arm64"
      [[ "${NODE_VERSION}" == "24.24.0" ]] && pinned_sha="${SHA256_24_24_0_ARM64}"
      ;;
    *)
      echo "[!] Unsupported arch: ${deb_arch}" >&2
      exit 1
      ;;
  esac

  local tar_name="node-v${NODE_VERSION}-linux-${node_arch}.tar.xz"
  local tar_path="${WORK_DIR}/${tar_name}"
  local expected_sha=""
  if [[ -n "${pinned_sha}" ]]; then
    expected_sha="${pinned_sha}"
  else
    expected_sha="$(awk -v f="${tar_name}" '$2 == f {print $1}' "${SHASUMS_FILE}")"
  fi
  if [[ ! "${expected_sha}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "[!] Could not resolve valid SHA-256 for ${tar_name}" >&2
    exit 1
  fi

  echo "[+] Downloading ${tar_name}..."
  curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
    -o "${tar_path}" "https://nodejs.org/dist/v${NODE_VERSION}/${tar_name}"
  echo "${expected_sha}  ${tar_path}" | sha256sum -c -

  local extract_dir="${WORK_DIR}/extract-${deb_arch}"
  local pkg_root="${WORK_DIR}/pkg-${deb_arch}"
  mkdir -p "${extract_dir}" "${pkg_root}/DEBIAN" "${pkg_root}/usr/share/doc/nodejs"
  tar -xJf "${tar_path}" -C "${extract_dir}" --strip-components=1

  cp -a "${extract_dir}/bin" "${extract_dir}/include" "${extract_dir}/lib" "${extract_dir}/share" "${pkg_root}/usr/"
  ln -sf node "${pkg_root}/usr/bin/nodejs"
  if [[ -f "${extract_dir}/LICENSE" ]]; then
    cp "${extract_dir}/LICENSE" "${pkg_root}/usr/share/doc/nodejs/copyright"
  fi

  local installed_kb
  installed_kb="$(du -sk "${pkg_root}/usr" | awk '{print $1}')"
  cat > "${pkg_root}/DEBIAN/control" <<EOF
Package: nodejs
Version: ${NODE_VERSION}-${DEB_REV}
Section: javascript
Priority: optional
Architecture: ${deb_arch}
Multi-Arch: foreign
Installed-Size: ${installed_kb}
Maintainer: EluvixOS Core Team <ops@eluvix.com>
Depends: libc6 (>= 2.28), libgcc-s1 (>= 3.4), libstdc++6 (>= 11), ca-certificates
Provides: nodejs-abi-137, npm, node-corepack
Conflicts: npm, node-corepack, nodejs-doc, libnode-dev, nodejs-legacy
Replaces: nodejs, npm, node-corepack, nodejs-doc, libnode-dev, libnode115, nodejs-legacy
Description: Node.js 24 LTS evented I/O runtime for EluvixOS
 Official upstream Node.js v${NODE_VERSION} LTS runtime packaged for EluvixOS
 (includes npm and corepack).
EOF

  local deb_file="${OUTPUT_DIR}/nodejs_${NODE_VERSION}-${DEB_REV}_${deb_arch}.deb"
  dpkg-deb -Zxz --build --root-owner-group "${pkg_root}" "${deb_file}"
  (cd "${OUTPUT_DIR}" && sha256sum "$(basename "${deb_file}")" > "$(basename "${deb_file}").sha256")
  if [[ -n "${SIGN_KEY}" ]]; then
    openssl dgst -sha256 -sign "${SIGN_KEY}" -out "${deb_file}.sha256.sig" "${deb_file}.sha256"
    openssl dgst -sha256 -verify "${PUB_KEY}" -signature "${deb_file}.sha256.sig" "${deb_file}.sha256" >/dev/null
    echo "[✓] Built, signed & verified $(basename "${deb_file}")"
  else
    echo "[✓] Built (unsigned) $(basename "${deb_file}")"
  fi
}

for arch in ${ARCHES}; do
  build_arch "${arch}"
done
ls -lh "${OUTPUT_DIR}"
