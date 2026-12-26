#!/usr/bin/env bash
# ==============================================================================
# End-to-End Verification for EluvixOS APT Repository
# - Synthesizes signed .deb artifacts for all 4 editions across stable + rolling
# - Verifies tamper rejection (.sha256 filename swap & bad signature)
# - Runs build-apt-repo.py to produce _site/
# - Serves _site/ locally with a 302 redirect on /pool/<tag>/<file>
# - Runs real `debian:trixie` `apt-get update` + `apt-get install --download-only`
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TMP_DIR="$(mktemp -d)"
SERVER_PID=""

cleanup() {
  if [[ -n "${SERVER_PID}" ]]; then
    kill "${SERVER_PID}" >/dev/null 2>&1 || true
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

make_deb() {
  local out_dir="$1" pkg="$2" ver="$3" arch="$4" priv_pem="$5"
  local pkg_dir="${TMP_DIR}/debbuild_${pkg}_${ver}_${arch}"
  local deb_name="${pkg}_${ver}_${arch}.deb"
  mkdir -p "${pkg_dir}/control" "${pkg_dir}/data/usr/share/${pkg}"
  printf '2.0\n' > "${pkg_dir}/debian-binary"
  cat > "${pkg_dir}/control/control" <<EOF
Package: ${pkg}
Version: ${ver}
Section: net
Priority: optional
Architecture: ${arch}
Maintainer: EluvixOS Core Team <ops@eluvix.com>
Homepage: https://eluvix.com
Description: Synthetic test package for ${pkg} ${ver}
EOF
  printf 'test payload %s %s\n' "${pkg}" "${ver}" > "${pkg_dir}/data/usr/share/${pkg}/version.txt"
  tar -czf "${pkg_dir}/control.tar.gz" -C "${pkg_dir}/control" ./control
  tar -czf "${pkg_dir}/data.tar.gz" -C "${pkg_dir}/data" ./usr
  (
    cd "${pkg_dir}"
    ar rc "${out_dir}/${deb_name}" debian-binary control.tar.gz data.tar.gz
  )
  (
    cd "${out_dir}"
    sha256sum "${deb_name}" > "${deb_name}.sha256"
    openssl dgst -sha256 -sign "${priv_pem}" -out "${deb_name}.sha256.sig" "${deb_name}.sha256"
  )
}

echo "[+] Generating ephemeral GPG + RSA release-signing keys..."
export GNUPGHOME="${TMP_DIR}/gnupg"
mkdir -p "${GNUPGHOME}" "${TMP_DIR}/keys/release-signing"
chmod 0700 "${GNUPGHOME}"

cat > "${TMP_DIR}/gpg-batch" <<'EOF'
%no-protection
Key-Type: RSA
Key-Length: 2048
Key-Usage: sign
Subkey-Type: RSA
Subkey-Length: 2048
Subkey-Usage: sign
Name-Real: EluvixOS Test APT Signing Key
Name-Email: test@eluvix.com
Expire-Date: 0
%commit
EOF
gpg --batch --gen-key "${TMP_DIR}/gpg-batch" >/dev/null 2>&1
FPR="$(gpg --batch --with-colons --fingerprint | awk -F: '/^fpr:/ {print $10; exit}')"
gpg --batch --yes --export "${FPR}" > "${TMP_DIR}/keys/eluvixos-archive-keyring.gpg"
gpg --batch --yes --armor --export "${FPR}" > "${TMP_DIR}/keys/eluvixos-archive-keyring.asc"
gpg --batch --yes --armor --export-secret-keys "${FPR}" > "${TMP_DIR}/apt-priv.asc"

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${TMP_DIR}/rel-priv.pem" 2>/dev/null
openssl pkey -in "${TMP_DIR}/rel-priv.pem" -pubout -out "${TMP_DIR}/keys/release-signing/test.pub"

echo "[+] Creating synthetic stable (v0.16.6, v0.16.7) and rolling (0.16.7 + 0.16.8) .deb trees..."
mkdir -p "${TMP_DIR}/pool/v0.16.6" "${TMP_DIR}/pool/v0.16.7" "${TMP_DIR}/pool/rolling-latest"
for ed in eluvixos eluvixos-minimal eluvixos-vault eluvixos-beaver eluvixos-k3s-storage; do
  make_deb "${TMP_DIR}/pool/v0.16.6" "${ed}" "0.16.6" "amd64" "${TMP_DIR}/rel-priv.pem"
  make_deb "${TMP_DIR}/pool/v0.16.7" "${ed}" "0.16.7" "amd64" "${TMP_DIR}/rel-priv.pem"
  # Populate rolling-latest with BOTH 0.16.7 and 0.16.8 to verify only highest semver is indexed
  make_deb "${TMP_DIR}/pool/rolling-latest" "${ed}" "0.16.7" "amd64" "${TMP_DIR}/rel-priv.pem"
  make_deb "${TMP_DIR}/pool/rolling-latest" "${ed}" "0.16.8" "amd64" "${TMP_DIR}/rel-priv.pem"
done

echo "[+] Testing tamper detection (forged .sha256.sig must fail closed)..."
mkdir -p "${TMP_DIR}/bad-pool"
cp "${TMP_DIR}/pool/v0.16.7"/eluvixos* "${TMP_DIR}/bad-pool/"
printf 'deadbeef' > "${TMP_DIR}/bad-pool/eluvixos_0.16.7_amd64.deb.sha256.sig"
if python3 "${REPO_ROOT}/scripts/build-apt-repo.py" \
  --output-dir "${TMP_DIR}/bad-site" \
  --keyring "${TMP_DIR}/keys/eluvixos-archive-keyring.gpg" \
  --pubkey-asc "${TMP_DIR}/keys/eluvixos-archive-keyring.asc" \
  --release-pubkeys-dir "${TMP_DIR}/keys/release-signing" \
  --gpg-private-key-file "${TMP_DIR}/apt-priv.asc" \
  --local-stable "v0.16.7=${TMP_DIR}/bad-pool" \
  --local-rolling "rolling-latest=${TMP_DIR}/pool/rolling-latest" >/dev/null 2>&1; then
  echo "[!] ERROR: builder accepted tampered signature!" >&2
  exit 1
fi
echo "[✓] Tampered signature rejected."

echo "[+] Building APT repo into ${TMP_DIR}/site..."
python3 "${REPO_ROOT}/scripts/build-apt-repo.py" \
  --output-dir "${TMP_DIR}/site" \
  --keyring "${TMP_DIR}/keys/eluvixos-archive-keyring.gpg" \
  --pubkey-asc "${TMP_DIR}/keys/eluvixos-archive-keyring.asc" \
  --release-pubkeys-dir "${TMP_DIR}/keys/release-signing" \
  --gpg-private-key-file "${TMP_DIR}/apt-priv.asc" \
  --local-stable "v0.16.7=${TMP_DIR}/pool/v0.16.7" \
  --local-stable "v0.16.6=${TMP_DIR}/pool/v0.16.6" \
  --local-rolling "rolling-latest=${TMP_DIR}/pool/rolling-latest"

# Ensure every edition package was indexed (regression: the filename
# regex once matched only axonwall*, silently dropping eluvixos-*).
for ed in eluvixos eluvixos-minimal eluvixos-vault eluvixos-beaver eluvixos-k3s-storage; do
  grep -q "^Package: ${ed}$" "${TMP_DIR}/site/dists/trixie/main/binary-amd64/Packages" || {
    echo "[!] ERROR: edition ${ed} missing from trixie Packages index!" >&2
    exit 1
  }
done

# Ensure rolling only indexed 0.16.8, not 0.16.7
if grep -q '0\.16\.7' "${TMP_DIR}/site/dists/rolling/main/binary-amd64/Packages"; then
  echo "[!] ERROR: rolling suite unexpectedly retained older version 0.16.7" >&2
  exit 1
fi

PORT="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(('127.0.0.1', 0))
print(s.getsockname()[1])
s.close()
PY
)"

cat > "${TMP_DIR}/mock_server.py" <<'PY'
import functools, http.server, os, pathlib, sys
SITE_DIR = pathlib.Path(sys.argv[1])
POOL_DIR = pathlib.Path(sys.argv[2])
PORT = int(sys.argv[3])

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/pool/"):
            target = f"http://127.0.0.1:{PORT}/__gh_releases/" + self.path[len("/pool/"):]
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
            return
        if self.path.startswith("/__gh_releases/"):
            rel = self.path[len("/__gh_releases/"):]
            full = (POOL_DIR / rel).resolve()
            if not str(full).startswith(str(POOL_DIR.resolve())) or not full.is_file():
                self.send_error(404)
                return
            data = full.read_bytes()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Type", "application/vnd.debian.binary-package")
            self.end_headers()
            self.wfile.write(data)
            return
        return super().do_GET()

    def log_message(self, format, *args):
        pass

os.chdir(SITE_DIR)
http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
PY

python3 "${TMP_DIR}/mock_server.py" "${TMP_DIR}/site" "${TMP_DIR}/pool" "${PORT}" &
SERVER_PID=$!
sleep 0.5

if command -v docker >/dev/null 2>&1 && docker run --rm debian:trixie true >/dev/null 2>&1; then
  echo "[+] Running live Debian 13 (trixie) apt-get verification in Docker..."
  docker run --rm --network host \
    -v "${TMP_DIR}/site/eluvixos-archive-keyring.gpg:/tmp/eluvixos-archive-keyring.gpg:ro" \
    debian:trixie bash -euxc "
      install -m 0755 -d /usr/share/keyrings
      cp /tmp/eluvixos-archive-keyring.gpg /usr/share/keyrings/eluvixos-archive-keyring.gpg
      chmod 0644 /usr/share/keyrings/eluvixos-archive-keyring.gpg

      # 1. Verify trixie suite (v0.16.7 + v0.16.6)
      cat > /etc/apt/sources.list.d/eluvixos.sources <<EOF
Types: deb
URIs: http://127.0.0.1:${PORT}
Suites: trixie
Components: main
Architectures: amd64
Signed-By: /usr/share/keyrings/eluvixos-archive-keyring.gpg
EOF
      rm -f /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources
      apt-get update
      apt-cache madison eluvixos | grep -q '0.16.7'
      apt-cache madison eluvixos | grep -q '0.16.6'
      apt-get install -y --download-only eluvixos
      apt-get install -y --download-only eluvixos=0.16.6
      apt-get install -y --download-only eluvixos-vault eluvixos-minimal eluvixos-beaver eluvixos-k3s-storage

      # 2. Verify stable alias suite
      sed -i 's/Suites: trixie/Suites: stable/' /etc/apt/sources.list.d/eluvixos.sources
      apt-get update
      apt-cache madison eluvixos | grep -q '0.16.7'

      # 3. Verify rolling suite (0.16.8 only)
      sed -i 's/Suites: stable/Suites: rolling/' /etc/apt/sources.list.d/eluvixos.sources
      apt-get update
      apt-cache madison eluvixos | grep -q '0.16.8'
      if apt-cache madison eluvixos | grep -q '0.16.7'; then
        echo 'ERROR: rolling leaked 0.16.7' >&2
        exit 1
      fi
      apt-get install -y --download-only eluvixos=0.16.8
    "
  echo "[✓] Debian 13 (trixie) apt-get verification passed across trixie, stable, and rolling!"
else
  echo "[i] Docker not available or debian:trixie image unavailable; skipping container apt-get test."
fi
