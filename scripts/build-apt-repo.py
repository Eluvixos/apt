#!/usr/bin/env python3
"""
EluvixOS APT Repository Generator (Option A: Metadata on GitHub Pages, .deb pool via 302 to GitHub Releases).

Produces deterministic, GPG-signed APT suites (`trixie`, `stable`, `rolling`),
public keyrings, DEB822 `.sources` files, and an HTML portal in `_site/`.
Requires only Python 3 stdlib + standard CLI tools (`ar`, `tar`, `openssl`, `gpg`, `gpgv`).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import gzip
import hashlib
import html
import json
import lzma
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

DEB_FILENAME_RE = re.compile(
    r"^(?P<pkg>eluvixos(?:-(?:minimal|vault|beaver|k3s-storage))?|nodejs)_"
    r"(?P<ver>[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)_"
    r"(?P<arch>amd64|arm64)\.deb$"
)
STABLE_TAG_RE = re.compile(r"^v(?P<ver>[0-9]+\.[0-9]+\.[0-9]+)$")
SHA256_LINE_RE = re.compile(r"^\s*(?P<digest>[0-9a-fA-F]{64})\s+\*?(?P<fname>.+?)\s*$")


@dataclasses.dataclass(frozen=True)
class IndexedPackage:
    tag: str
    filename: str
    package: str
    version: str
    arch: str
    size: int
    md5: str
    sha1: str
    sha256: str
    stanza_lines: Tuple[str, ...]


def semver_sort_key(ver: str) -> Tuple[int, int, int, int, str]:
    """Sort key ordering stable versions above prereleases and higher semver first."""
    base, _, pre = ver.partition("-")
    parts = [int(p) for p in base.split(".")]
    while len(parts) < 3:
        parts.append(0)
    is_final = 1 if not pre else 0
    return (parts[0], parts[1], parts[2], is_final, pre)


def format_size(num_bytes: int) -> str:
    mib = num_bytes / (1024 * 1024)
    if mib >= 1.0:
        return f"{mib:.1f} MiB"
    kib = num_bytes / 1024
    return f"{kib:.1f} KiB"


def http_get_json(url: str, token: Optional[str]) -> object:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "eluvixos-apt-builder/1.0",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def download_file(url: str, dest: pathlib.Path, token: Optional[str]) -> None:
    headers = {"User-Agent": "eluvixos-apt-builder/1.0"}
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=300) as resp, dest.open("wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 1024)


def verify_sha256_and_sig(
    deb_path: pathlib.Path,
    sha256_path: pathlib.Path,
    sig_path: pathlib.Path,
    pubkeys: Sequence[pathlib.Path],
) -> Tuple[int, str, str, str]:
    """Fail-closed check of `.deb.sha256`, `.deb.sha256.sig`, and return size + hashes."""
    if not pubkeys:
        raise RuntimeError("No release-signing *.pub keys found; refusing unverified package ingestion")

    sig_verified = False
    last_err = ""
    for pub in pubkeys:
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig_path), str(sha256_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            sig_verified = True
            break
        last_err = (proc.stderr or proc.stdout).strip()

    if not sig_verified:
        raise RuntimeError(
            f"Signature verification failed for {sha256_path.name} ({sig_path.name}): {last_err}"
        )

    sha_text = sha256_path.read_text(encoding="utf-8").strip()
    expected_digest: Optional[str] = None
    for line in sha_text.splitlines():
        m = SHA256_LINE_RE.match(line)
        if not m:
            continue
        listed_name = os.path.basename(m.group("fname").strip())
        if listed_name != deb_path.name:
            raise RuntimeError(
                f"Checksum filename mismatch in {sha256_path.name}: expected '{deb_path.name}', found '{listed_name}'"
            )
        expected_digest = m.group("digest").lower()
        break

    if not expected_digest:
        raise RuntimeError(f"Could not parse SHA-256 entry in {sha256_path.name}")

    md5_h = hashlib.md5()
    sha1_h = hashlib.sha1()
    sha256_h = hashlib.sha256()
    size = 0
    with deb_path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            size += len(chunk)
            md5_h.update(chunk)
            sha1_h.update(chunk)
            sha256_h.update(chunk)

    actual_sha256 = sha256_h.hexdigest()
    if actual_sha256 != expected_digest:
        raise RuntimeError(
            f"SHA-256 mismatch for {deb_path.name}: expected {expected_digest}, got {actual_sha256}"
        )

    return size, md5_h.hexdigest(), sha1_h.hexdigest(), actual_sha256


def extract_deb_control_lines(deb_path: pathlib.Path, work_dir: pathlib.Path) -> List[str]:
    """Extract DEBIAN/control fields from a `.deb` archive using `ar` and `tar`."""
    extract_dir = work_dir / "extract"
    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    extract_dir.mkdir(parents=True)

    subprocess.run(["ar", "x", str(deb_path)], cwd=extract_dir, check=True, capture_output=True)
    control_tar = None
    for candidate in sorted(extract_dir.iterdir()):
        if candidate.name.startswith("control.tar"):
            control_tar = candidate
            break
    if control_tar is None:
        raise RuntimeError(f"{deb_path.name} does not contain control.tar.*")

    tar_list = subprocess.run(
        ["tar", "-tf", str(control_tar)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    control_member = next(
        (m for m in tar_list if m in ("./control", "control")),
        None,
    )
    if control_member is None:
        raise RuntimeError(f"{deb_path.name} control archive has no control file: {tar_list}")

    ctrl_bytes = subprocess.run(
        ["tar", "-xOf", str(control_tar), control_member],
        capture_output=True,
        check=True,
    ).stdout
    raw_lines = ctrl_bytes.decode("utf-8").replace("\r\n", "\n").strip("\n").splitlines()
    return [line for line in raw_lines if line != ""]


def parse_control_fields(lines: Sequence[str]) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    current_key: Optional[str] = None
    for line in lines:
        if line[0].isspace():
            if current_key is not None:
                fields[current_key] = fields[current_key] + "\n" + line
            continue
        key, sep, val = line.partition(":")
        if not sep:
            continue
        current_key = key.strip()
        fields[current_key] = val.strip()
    return fields


def build_package_record(
    tag: str,
    deb_path: pathlib.Path,
    sha256_path: pathlib.Path,
    sig_path: pathlib.Path,
    pubkeys: Sequence[pathlib.Path],
    work_dir: pathlib.Path,
) -> IndexedPackage:
    m = DEB_FILENAME_RE.match(deb_path.name)
    if not m:
        raise RuntimeError(f"Unexpected .deb filename '{deb_path.name}'")

    size, md5_hex, sha1_hex, sha256_hex = verify_sha256_and_sig(
        deb_path, sha256_path, sig_path, pubkeys
    )
    ctrl_lines = extract_deb_control_lines(deb_path, work_dir)
    fields = parse_control_fields(ctrl_lines)

    pkg = fields.get("Package", "").strip()
    ver = fields.get("Version", "").strip()
    arch = fields.get("Architecture", "").strip()
    if pkg != m.group("pkg") or ver != m.group("ver") or arch != m.group("arch"):
        raise RuntimeError(
            f"Control metadata mismatch in {deb_path.name}: got {pkg}_{ver}_{arch}"
        )

    drop_prefixes = ("Filename:", "Size:", "MD5sum:", "SHA1:", "SHA256:", "SHA512:")
    cleaned: List[str] = []
    skipping_cont = False
    for line in ctrl_lines:
        if line[0].isspace():
            if not skipping_cont:
                cleaned.append(line)
            continue
        skipping_cont = any(line.startswith(p) for p in drop_prefixes)
        if not skipping_cont:
            cleaned.append(line)

    cleaned.extend(
        [
            f"Filename: pool/{tag}/{deb_path.name}",
            f"Size: {size}",
            f"MD5sum: {md5_hex}",
            f"SHA1: {sha1_hex}",
            f"SHA256: {sha256_hex}",
        ]
    )

    return IndexedPackage(
        tag=tag,
        filename=deb_path.name,
        package=pkg,
        version=ver,
        arch=arch,
        size=size,
        md5=md5_hex,
        sha1=sha1_hex,
        sha256=sha256_hex,
        stanza_lines=tuple(cleaned),
    )


def collect_local_release(
    spec: str,
    pubkeys: Sequence[pathlib.Path],
    work_dir: pathlib.Path,
    latest_only: bool = False,
) -> List[IndexedPackage]:
    tag, sep, dir_str = spec.partition("=")
    if not sep or not tag or not dir_str:
        raise ValueError(f"Expected <tag>=<dir>, got '{spec}'")
    src_dir = pathlib.Path(dir_str)
    if not src_dir.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {src_dir}")

    matched: List[Tuple[str, pathlib.Path]] = []
    for entry in sorted(src_dir.iterdir()):
        m = DEB_FILENAME_RE.match(entry.name)
        if m and entry.is_file():
            matched.append((m.group("ver"), entry))

    if not matched:
        raise RuntimeError(f"No matching .deb files found in {src_dir}")

    if latest_only:
        highest_ver = max((ver for ver, _ in matched), key=semver_sort_key)
        matched = [(ver, p) for ver, p in matched if ver == highest_ver]

    records: List[IndexedPackage] = []
    for _, deb_path in matched:
        sha_path = pathlib.Path(f"{deb_path}.sha256")
        sig_path = pathlib.Path(f"{deb_path}.sha256.sig")
        if not sha_path.is_file() or not sig_path.is_file():
            raise FileNotFoundError(
                f"Missing checksum/signature sidecar for {deb_path.name}"
            )
        records.append(build_package_record(tag, deb_path, sha_path, sig_path, pubkeys, work_dir))
    return records


def collect_github_releases(
    repo: str,
    max_stable: int,
    pubkeys: Sequence[pathlib.Path],
    work_dir: pathlib.Path,
    token: Optional[str],
) -> Tuple[List[IndexedPackage], List[IndexedPackage]]:
    releases = http_get_json(f"https://api.github.com/repos/{repo}/releases?per_page=30", token)
    if not isinstance(releases, list):
        raise RuntimeError("Unexpected GitHub releases response")

    stable_releases: List[dict] = []
    for rel in releases:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        tag = str(rel.get("tag_name", ""))
        if not STABLE_TAG_RE.match(tag):
            continue
        assets = rel.get("assets") or []
        if any(DEB_FILENAME_RE.match(str(a.get("name", ""))) for a in assets):
            stable_releases.append(rel)
        if len(stable_releases) >= max_stable:
            break

    if not stable_releases:
        raise RuntimeError(f"No tagged stable releases with .deb assets found in {repo}")

    stable_records = [
        pkg
        for rel in stable_releases
        for pkg in ingest_github_release_assets(rel, pubkeys, work_dir, token, latest_only=False)
    ]

    rolling_rel = http_get_json(f"https://api.github.com/repos/{repo}/releases/tags/rolling-latest", token)
    if not isinstance(rolling_rel, dict):
        raise RuntimeError("Unexpected GitHub rolling-latest release response")
    rolling_records = ingest_github_release_assets(
        rolling_rel, pubkeys, work_dir, token, latest_only=True
    )

    if not stable_records or not rolling_records:
        raise RuntimeError("Refusing to publish empty stable or rolling APT suite")

    return stable_records, rolling_records


def ingest_github_release_assets(
    release_obj: dict,
    pubkeys: Sequence[pathlib.Path],
    work_dir: pathlib.Path,
    token: Optional[str],
    latest_only: bool,
) -> List[IndexedPackage]:
    tag = str(release_obj["tag_name"])
    assets_by_name: Dict[str, dict] = {
        str(a["name"]): a for a in (release_obj.get("assets") or []) if "name" in a
    }

    candidates: List[Tuple[str, dict]] = []
    for name, asset in sorted(assets_by_name.items()):
        m = DEB_FILENAME_RE.match(name)
        if m:
            candidates.append((m.group("ver"), asset))

    if not candidates:
        raise RuntimeError(f"Release {tag} contains no matching .deb assets")

    if latest_only:
        highest_ver = max((ver for ver, _ in candidates), key=semver_sort_key)
        candidates = [(ver, a) for ver, a in candidates if ver == highest_ver]

    dl_dir = work_dir / "dl"
    dl_dir.mkdir(parents=True, exist_ok=True)
    records: List[IndexedPackage] = []
    for _, asset in candidates:
        name = str(asset["name"])
        sha_name = f"{name}.sha256"
        sig_name = f"{name}.sha256.sig"
        if sha_name not in assets_by_name or sig_name not in assets_by_name:
            raise RuntimeError(f"Release {tag} is missing {sha_name} or {sig_name}")

        deb_dest = dl_dir / name
        sha_dest = dl_dir / sha_name
        sig_dest = dl_dir / sig_name
        try:
            download_file(str(assets_by_name[name]["browser_download_url"]), deb_dest, token)
            download_file(str(assets_by_name[sha_name]["browser_download_url"]), sha_dest, token)
            download_file(str(assets_by_name[sig_name]["browser_download_url"]), sig_dest, token)
            records.append(build_package_record(tag, deb_dest, sha_dest, sig_dest, pubkeys, work_dir))
        finally:
            deb_dest.unlink(missing_ok=True)
            sha_dest.unlink(missing_ok=True)
            sig_dest.unlink(missing_ok=True)

    return records


def hash_bytes(data: bytes) -> Tuple[str, str, str, int]:
    return (
        hashlib.md5(data).hexdigest(),
        hashlib.sha1(data).hexdigest(),
        hashlib.sha256(data).hexdigest(),
        len(data),
    )


def write_suite(
    dists_dir: pathlib.Path,
    codename: str,
    suite_name: str,
    description: str,
    packages: Sequence[IndexedPackage],
    gpg_home: pathlib.Path,
    keyring_path: pathlib.Path,
) -> None:
    suite_dir = dists_dir / codename
    suite_dir.mkdir(parents=True, exist_ok=True)

    by_arch: Dict[str, List[IndexedPackage]] = {}
    for pkg in packages:
        by_arch.setdefault(pkg.arch, []).append(pkg)

    arches = sorted(by_arch.keys())
    release_entries: List[Tuple[str, bytes]] = []

    for arch in arches:
        bin_dir = suite_dir / "main" / f"binary-{arch}"
        bin_dir.mkdir(parents=True, exist_ok=True)

        sorted_pkgs = sorted(
            by_arch[arch],
            key=lambda p: semver_sort_key(p.version),
            reverse=True,
        )
        sorted_pkgs = sorted(sorted_pkgs, key=lambda p: p.package)

        pkg_text = "\n\n".join("\n".join(p.stanza_lines) for p in sorted_pkgs) + "\n"
        pkg_bytes = pkg_text.encode("utf-8")

        gz_buf = pathlib.Path(bin_dir / "Packages.gz")
        with gzip.GzipFile(filename=gz_buf, mode="wb", compresslevel=9, mtime=0) as gz:
            gz.write(pkg_bytes)
        gz_bytes = gz_buf.read_bytes()

        xz_bytes = lzma.compress(pkg_bytes)

        (bin_dir / "Packages").write_bytes(pkg_bytes)
        (bin_dir / "Packages.xz").write_bytes(xz_bytes)

        rel_prefix = f"main/binary-{arch}"
        release_entries.append((f"{rel_prefix}/Packages", pkg_bytes))
        release_entries.append((f"{rel_prefix}/Packages.gz", gz_bytes))
        release_entries.append((f"{rel_prefix}/Packages.xz", xz_bytes))

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S UTC")
    header_lines = [
        "Origin: EluvixOS",
        "Label: EluvixOS",
        f"Suite: {suite_name}",
        f"Codename: {codename}",
        f"Date: {now_utc}",
        f"Architectures: {' '.join(arches)}",
        "Components: main",
        f"Description: {description}",
    ]

    md5_lines = ["MD5Sum:"]
    sha1_lines = ["SHA1:"]
    sha256_lines = ["SHA256:"]
    for rel_path, content in sorted(release_entries, key=lambda item: item[0]):
        md5_h, sha1_h, sha256_h, sz = hash_bytes(content)
        md5_lines.append(f" {md5_h} {sz:16d} {rel_path}")
        sha1_lines.append(f" {sha1_h} {sz:16d} {rel_path}")
        sha256_lines.append(f" {sha256_h} {sz:16d} {rel_path}")

    release_bytes = (
        "\n".join(header_lines + md5_lines + sha1_lines + sha256_lines) + "\n"
    ).encode("utf-8")
    release_path = suite_dir / "Release"
    release_path.write_bytes(release_bytes)

    inrelease_path = suite_dir / "InRelease"
    release_gpg_path = suite_dir / "Release.gpg"
    env = {**os.environ, "GNUPGHOME": str(gpg_home)}

    subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--digest-algo",
            "SHA512",
            "--clearsign",
            "--output",
            str(inrelease_path),
            str(release_path),
        ],
        env=env,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "gpg",
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--digest-algo",
            "SHA512",
            "--armor",
            "--detach-sign",
            "--output",
            str(release_gpg_path),
            str(release_path),
        ],
        env=env,
        check=True,
        capture_output=True,
    )

    subprocess.run(
        ["gpgv", "--keyring", str(keyring_path), str(inrelease_path)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["gpgv", "--keyring", str(keyring_path), str(release_gpg_path), str(release_path)],
        check=True,
        capture_output=True,
    )


def get_keyring_fingerprint(keyring_path: pathlib.Path) -> str:
    proc = subprocess.run(
        ["gpg", "--batch", "--show-keys", "--with-colons", str(keyring_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    for line in proc.stdout.splitlines():
        if line.startswith("fpr:"):
            parts = line.split(":")
            if len(parts) >= 10 and parts[9]:
                return parts[9]
    raise RuntimeError(f"Could not extract fingerprint from {keyring_path}")


def write_portal_files(
    out_dir: pathlib.Path,
    keyring_path: pathlib.Path,
    pubkey_asc_path: pathlib.Path,
    fingerprint: str,
    stable_pkgs: Sequence[IndexedPackage],
    rolling_pkgs: Sequence[IndexedPackage],
) -> None:
    (out_dir / "CNAME").write_text("apt.eluvix.com\n", encoding="utf-8")
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")
    shutil.copy2(keyring_path, out_dir / "eluvixos-archive-keyring.gpg")
    shutil.copy2(pubkey_asc_path, out_dir / "gpg.key")

    sources_tpl = (
        "Types: deb\n"
        "URIs: https://apt.eluvix.com\n"
        "Suites: {suite}\n"
        "Components: main\n"
        "Architectures: amd64\n"
        "Signed-By: /usr/share/keyrings/eluvixos-archive-keyring.gpg\n"
    )
    (out_dir / "eluvixos.sources").write_text(sources_tpl.format(suite="trixie"), encoding="utf-8")
    (out_dir / "eluvixos-rolling.sources").write_text(
        sources_tpl.format(suite="rolling"), encoding="utf-8"
    )

    rows_html: List[str] = []
    for suite_label, pkgs in (("trixie / stable", stable_pkgs), ("rolling", rolling_pkgs)):
        ordered = sorted(pkgs, key=lambda p: p.package)
        ordered = sorted(ordered, key=lambda p: semver_sort_key(p.version), reverse=True)
        for p in ordered:
            pool_href = f"/pool/{html.escape(p.tag)}/{html.escape(p.filename)}"
            rows_html.append(
                "<tr>"
                f"<td><code>{html.escape(suite_label)}</code></td>"
                f"<td><code>{html.escape(p.package)}</code></td>"
                f"<td><code>{html.escape(p.version)}</code></td>"
                f"<td>{html.escape(p.arch)}</td>"
                f"<td>{html.escape(format_size(p.size))}</td>"
                f"<td class=\"mono small\">{html.escape(p.sha256[:16])}…</td>"
                f"<td><a href=\"{pool_href}\">{html.escape(p.filename)}</a></td>"
                "</tr>"
            )

    built_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pretty_fpr = " ".join(fingerprint[i : i + 4] for i in range(0, len(fingerprint), 4))
    index_html = f"""<!doctype html>
<html lang="en">
<head>
  <script>
    window.dataLayer = window.dataLayer || [];
    window.dataLayer.push({{'gtm.start': new Date().getTime(), event: 'gtm.js'}});
  </script>
  <script async src="https://www.googletagmanager.com/gtm.js?id=GTM-MBSB3FNJ"></script>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>EluvixOS Official APT Repository</title>
  <style>
    :root {{
      --bg: #0b101b;
      --card: #121a2b;
      --border: #23304d;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --warn: #fbbf24;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; padding: 2rem 1rem 4rem;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg); color: var(--text); line-height: 1.55;
    }}
    .wrap {{ max-width: 1040px; margin: 0 auto; }}
    h1 {{ margin: 0 0 .4rem; font-size: 1.85rem; }}
    h2 {{ margin: 2rem 0 .75rem; font-size: 1.15rem; color: var(--accent); }}
    p, li {{ color: var(--muted); }}
    a {{ color: var(--accent); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .card {{
      background: var(--card); border: 1px solid var(--border);
      border-radius: 12px; padding: 1.25rem; margin-top: 1rem;
    }}
    .warn {{ border-color: rgba(251, 191, 36, .45); }}
    .warn strong {{ color: var(--warn); }}
    pre {{
      background: #060911; border: 1px solid var(--border); border-radius: 8px;
      padding: .9rem 1rem; overflow-x: auto; font-size: .84rem; color: #f8fafc;
    }}
    code, .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    .small {{ font-size: .82rem; color: var(--muted); }}
    table {{ width: 100%; border-collapse: collapse; margin-top: .75rem; font-size: .88rem; }}
    th, td {{ text-align: left; padding: .55rem .6rem; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-weight: 600; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>EluvixOS Official APT Repository</h1>
    <p>Signed Debian 13 (Trixie) &amp; Ubuntu 24.04 package repository for <code>eluvixos</code>, <code>eluvixos-minimal</code>, <code>eluvixos-vault</code>, <code>eluvixos-beaver</code>, and <code>eluvixos-k3s-storage</code>.</p>

    <div class="card">
      <strong>Signing Key Fingerprint:</strong> <code>{html.escape(pretty_fpr)}</code><br>
      <span class="small">
        Binary keyring: <a href="/eluvixos-archive-keyring.gpg">/eluvixos-archive-keyring.gpg</a> ·
        ASCII key: <a href="/gpg.key">/gpg.key</a> ·
        DEB822 files: <a href="/eluvixos.sources">/eluvixos.sources</a> (<code>trixie</code>), <a href="/eluvixos-rolling.sources">/eluvixos-rolling.sources</a> (<code>rolling</code>) ·
        Updated: {html.escape(built_at)}
      </span>
    </div>

    <h2>Quick Setup — Stable (<code>trixie</code>)</h2>
    <pre>sudo install -m 0755 -d /usr/share/keyrings
curl -fsSL https://apt.eluvix.com/eluvixos-archive-keyring.gpg | sudo tee /usr/share/keyrings/eluvixos-archive-keyring.gpg &gt;/dev/null
curl -fsSL https://apt.eluvix.com/eluvixos.sources | sudo tee /etc/apt/sources.list.d/eluvixos.sources &gt;/dev/null
sudo apt update &amp;&amp; sudo apt install eluvixos</pre>

    <h2>Rolling Channel (<code>rolling</code>)</h2>
    <pre>curl -fsSL https://apt.eluvix.com/eluvixos-rolling.sources | sudo tee /etc/apt/sources.list.d/eluvixos.sources &gt;/dev/null
sudo apt update &amp;&amp; sudo apt install eluvixos</pre>

    <div class="card warn">
      <strong>Dual-Root ZFS A/B Appliance Note:</strong> If you installed EluvixOS using the Appliance ISO Dual-Root ZFSBootMenu layout, continue upgrading with <code>eluvixos-update</code> instead of adding <code>eluvixos.sources</code> so <code>apt upgrade</code> does not modify active Slot A outside slot rotation.
    </div>

    <h2>Available Packages ({len(stable_pkgs)} stable indexed, {len(rolling_pkgs)} rolling indexed)</h2>
    <div class="card" style="overflow-x:auto;">
      <table>
        <thead>
          <tr><th>Suite</th><th>Package</th><th>Version</th><th>Arch</th><th>Size</th><th>SHA-256</th><th>Pool Path</th></tr>
        </thead>
        <tbody>
          {"".join(rows_html)}
        </tbody>
      </table>
    </div>
  </div>
</body>
</html>
"""
    (out_dir / "index.html").write_text(index_html, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build signed EluvixOS APT repository")
    parser.add_argument("--output-dir", default="_site")
    parser.add_argument("--keyring", default="keys/eluvixos-archive-keyring.gpg")
    parser.add_argument("--pubkey-asc", default="keys/eluvixos-archive-keyring.asc")
    parser.add_argument("--release-pubkeys-dir", default="keys/release-signing")
    parser.add_argument("--github-repo", help="Fetch releases from GitHub owner/repo")
    parser.add_argument("--extra-github-repo", help="Additional GitHub owner/repo for runtime packages (e.g. Eluvixos/apt)")
    parser.add_argument("--extra-tag-prefix", default="nodejs-v", help="Release tag prefix for --extra-github-repo")
    parser.add_argument("--max-stable", type=int, default=5)
    parser.add_argument("--local-stable", action="append", default=[], help="<tag>=<dir>")
    parser.add_argument("--local-rolling", help="<tag>=<dir>")
    parser.add_argument("--gpg-private-key-file", help="Path to armored private key (else reads ELUVIXOS_APT_GPG_PRIVATE_KEY)")
    args = parser.parse_args()

    keyring_path = pathlib.Path(args.keyring).resolve()
    pubkey_asc_path = pathlib.Path(args.pubkey_asc).resolve()
    pubkeys_dir = pathlib.Path(args.release_pubkeys_dir).resolve()
    out_dir = pathlib.Path(args.output_dir).resolve()

    if not keyring_path.is_file() or not pubkey_asc_path.is_file():
        raise FileNotFoundError("Public keyring (.gpg and .asc) must exist")

    pubkeys = sorted(pubkeys_dir.glob("*.pub"))
    if not pubkeys:
        raise RuntimeError(f"No *.pub release-signing keys found in {pubkeys_dir}")

    if args.gpg_private_key_file:
        priv_key_armored = pathlib.Path(args.gpg_private_key_file).read_text(encoding="utf-8")
    else:
        priv_key_armored = os.environ.get("ELUVIXOS_APT_GPG_PRIVATE_KEY", "")
    if not priv_key_armored.strip():
        raise RuntimeError("Missing ELUVIXOS_APT_GPG_PRIVATE_KEY or --gpg-private-key-file")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = pathlib.Path(tmp)
        work_dir = tmp_path / "work"
        work_dir.mkdir(parents=True)

        gpg_home = tmp_path / "gnupg"
        gpg_home.mkdir(mode=0o700)
        os.chmod(gpg_home, 0o700)
        env = {**os.environ, "GNUPGHOME": str(gpg_home)}
        subprocess.run(
            ["gpg", "--batch", "--import"],
            input=priv_key_armored.encode("utf-8"),
            env=env,
            check=True,
            capture_output=True,
        )

        if args.github_repo:
            token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
            stable_pkgs, rolling_pkgs = collect_github_releases(
                args.github_repo, args.max_stable, pubkeys, work_dir, token
            )
            if args.extra_github_repo:
                extra_rels = http_get_json(
                    f"https://api.github.com/repos/{args.extra_github_repo}/releases?per_page=20", token
                )
                if isinstance(extra_rels, list):
                    matched_extra = [
                        r for r in extra_rels
                        if not r.get("draft")
                        and not r.get("prerelease")
                        and str(r.get("tag_name", "")).startswith(args.extra_tag_prefix)
                        and any(DEB_FILENAME_RE.match(str(a.get("name", ""))) for a in (r.get("assets") or []))
                    ]
                    if matched_extra:
                        extra_pkgs = ingest_github_release_assets(
                            matched_extra[0], pubkeys, work_dir, token, latest_only=True
                        )
                        stable_pkgs = list(stable_pkgs) + extra_pkgs
                        rolling_pkgs = list(rolling_pkgs) + extra_pkgs
        else:
            if not args.local_stable or not args.local_rolling:
                raise RuntimeError("Provide either --github-repo or both --local-stable and --local-rolling")
            stable_pkgs = [
                pkg
                for spec in args.local_stable
                for pkg in collect_local_release(spec, pubkeys, work_dir, latest_only=False)
            ]
            rolling_pkgs = collect_local_release(
                args.local_rolling, pubkeys, work_dir, latest_only=True
            )

        if out_dir.exists():
            shutil.rmtree(out_dir)
        out_dir.mkdir(parents=True)
        dists_dir = out_dir / "dists"

        write_suite(
            dists_dir,
            codename="trixie",
            suite_name="stable",
            description="EluvixOS Official APT Repository (Debian 13 Trixie / Stable)",
            packages=stable_pkgs,
            gpg_home=gpg_home,
            keyring_path=keyring_path,
        )
        write_suite(
            dists_dir,
            codename="stable",
            suite_name="stable",
            description="EluvixOS Official APT Repository (Stable)",
            packages=stable_pkgs,
            gpg_home=gpg_home,
            keyring_path=keyring_path,
        )
        write_suite(
            dists_dir,
            codename="rolling",
            suite_name="rolling",
            description="EluvixOS Official APT Repository (Rolling Latest)",
            packages=rolling_pkgs,
            gpg_home=gpg_home,
            keyring_path=keyring_path,
        )

        fingerprint = get_keyring_fingerprint(keyring_path)
        write_portal_files(
            out_dir, keyring_path, pubkey_asc_path, fingerprint, stable_pkgs, rolling_pkgs
        )

    print(
        f"[✓] Built EluvixOS APT repo into {out_dir}: "
        f"{len(stable_pkgs)} stable package(s), {len(rolling_pkgs)} rolling package(s) [FPR {fingerprint}]"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
