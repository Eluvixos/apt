# apt.eluvix.com — Official EluvixOS APT Repository

Signed Debian 13 (Trixie) & Ubuntu 24.04 APT repository for [`Eluvixos/eluvixos`](https://github.com/Eluvixos/eluvixos) packages (`eluvixos`, `eluvixos-minimal`, `eluvixos-vault`, `eluvixos-beaver`, `eluvixos-k3s-storage`).

## Architecture (Option A)

- **Metadata & Keys (GitHub Pages)**: This repository's workflow builds and signs `dists/trixie`, `dists/stable`, and `dists/rolling` indexes plus `eluvixos-archive-keyring.gpg` into `_site/` (< 200 KiB total), deploying to GitHub Pages (`apt.eluvix.com`).
  - `trixie` & `stable`: Index the latest **5** stable `v*` GitHub Releases from `Eluvixos/eluvixos`.
  - `rolling`: Indexes the single highest semver version in the `rolling-latest` release.
  - Every ingested `.deb` has its `.deb.sha256` and `.deb.sha256.sig` verified against [`keys/release-signing/release-signing.pub`](./keys/release-signing/release-signing.pub) before indexing.
- **Package Pool (GitHub Releases + Cloudflare Redirect)**: Package entries point to `pool/<tag>/<file>.deb`. Cloudflare serves `/dists/*` and keyrings from GitHub Pages while issuing a `302` redirect on `https://apt.eluvix.com/pool/*/*` to `https://github.com/Eluvixos/eluvixos/releases/download/${1}/${2}`. `apt` natively follows HTTPS redirects and verifies the SHA-256 and GPG `InRelease` signature before invoking `dpkg`.

## Client Usage

```bash
sudo install -m 0755 -d /usr/share/keyrings
curl -fsSL https://apt.eluvix.com/eluvixos-archive-keyring.gpg | sudo tee /usr/share/keyrings/eluvixos-archive-keyring.gpg >/dev/null
curl -fsSL https://apt.eluvix.com/eluvixos.sources | sudo tee /etc/apt/sources.list.d/eluvixos.sources >/dev/null
sudo apt update && sudo apt install eluvixos
```

Available edition packages (mutually exclusive via `Conflicts:`): `eluvixos`, `eluvixos-minimal`, `eluvixos-vault`, `eluvixos-beaver`, `eluvixos-k3s-storage`.
For the rolling channel, replace `eluvixos.sources` with `https://apt.eluvix.com/eluvixos-rolling.sources`.

> **Dual-Root ZFS A/B Appliance Note**: ISO appliances installed in Dual-Root ZFSBootMenu mode should continue upgrading via `eluvixos-update` rather than enabling `eluvixos.sources`.

## Cloudflare Configuration (`eluvix.com` zone)

1. **DNS**: Add `CNAME` record `apt` -> `eluvixos.github.io`, **Proxied (orange cloud)**.
2. **SSL/TLS**: Ensure mode is **Full** (or **Full (strict)** once GitHub Pages provisions the certificate).
3. **Redirect Rule** (`Rules -> Redirect Rules -> Create rule`):
   - **When incoming requests match**: Wildcard pattern `https://apt.eluvix.com/pool/*/*`
   - **Target URL (Dynamic)**: `https://github.com/Eluvixos/eluvixos/releases/download/${1}/${2}` with Status Code **302**.

## Local Testing

```bash
./scripts/test-apt-repo.sh
```
