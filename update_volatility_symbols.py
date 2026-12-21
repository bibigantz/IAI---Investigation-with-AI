"""
Downloads and SHA-256 verifies ALL official Volatility 3 ISF symbol table packs
(Windows, Linux, macOS) from downloads.volatilityfoundation.org into:
  tools/volatility_symbols/
    - windows.zip
    - linux.zip
    - mac.zip
    - SHA256SUMS

Volatility 3 reads these .zip packs directly via `-s tools/volatility_symbols --offline`
for 100% air-gapped memory forensics with zero internet calls.
"""
import hashlib
import os
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SYM_DIR = ROOT / "tools" / "volatility_symbols"
BASE_URL = "https://downloads.volatilityfoundation.org/volatility3/symbols"
PACKS = ["windows.zip", "linux.zip", "mac.zip"]
UA = "IAI-DFIR-VolatilitySymbols/1.0"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(2 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _download_file(url: str, dest: Path) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=300) as resp, open(dest, "wb") as out:
        total = int(resp.headers.get("Content-Length") or 0)
        done = 0
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            done += len(chunk)
        print(f"    [+] Downloaded {dest.name}: {done / (1024 * 1024):.2f} MB (expected {total / (1024 * 1024):.2f} MB)")


def download_all_symbols():
    SYM_DIR.mkdir(parents=True, exist_ok=True)
    sums_path = SYM_DIR / "SHA256SUMS"
    print("[*] Fetching official Volatility 3 SHA256SUMS...")
    _download_file(f"{BASE_URL}/SHA256SUMS", sums_path)

    expected = {}
    for line in sums_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            expected[parts[1].lstrip("*")] = parts[0].lower()

    for pack in PACKS:
        if pack not in expected:
            raise RuntimeError(f"SHA-256 checksum missing for {pack} in SHA256SUMS -- refusing unverified download")
        dest = SYM_DIR / pack
        if dest.is_file() and _sha256_file(dest) == expected[pack]:
            print(f"    [=] {pack} already present and SHA-256 verified ({dest.stat().st_size / (1024*1024):.2f} MB)")
            continue
        print(f"[*] Downloading {pack} ...")
        tmp_path = SYM_DIR / f"{pack}.tmp"
        try:
            _download_file(f"{BASE_URL}/{pack}", tmp_path)
            actual = _sha256_file(tmp_path)
            if actual != expected[pack]:
                raise RuntimeError(f"SHA-256 mismatch for {pack}: expected {expected[pack]}, got {actual}")
            os.replace(tmp_path, dest)
            print(f"    [+] Verified {pack} SHA-256: {actual}")
        except Exception:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass
            raise

    print(f"[+] All Volatility 3 symbol packs ready in {SYM_DIR}")


if __name__ == "__main__":
    download_all_symbols()
