"""
Builds the single-file downloadable IAI_Collector.exe binary for SOC analysts.

Output:
  downloads/IAI_Collector.exe   (served by the web app via GET /api/collector/download)
  dist/IAI_Collector.exe        (copy in dist/)

The resulting .exe bundles collectors/collector.py + collector_paths.json +
the forensic parser tools it shells out to (autorunsc, EZ Tools, RegRipper)
and requires nothing installed on the target Windows host. When run as Administrator,
it collects forensic/triage artifacts into IAI_Collection_<HOST>_<TIMESTAMP>/
and automatically packages them into IAI_Collection_<HOST>_<TIMESTAMP>.zip.
"""
import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DOWNLOADS_DIR = ROOT / "downloads"
DIST_DIR = ROOT / "dist"
WORK_DIR = ROOT / "build" / "collector_exe"

# Forensic parser binaries that collectors/collector.py shells out to
# (autorunsc deep extraction, EZ Tools CSV parsers, RegRipper). Bundled into
# the single-file exe so it needs nothing else present on the target host.
BUNDLED_TOOL_EXES = (
    "autorunsc.exe",
    "PECmd.exe",
    "AmcacheParser.exe",
    "AppCompatCacheParser.exe",
    "MFTECmd.exe",
    "EvtxECmd.exe",
    "rip.exe",
)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_collector_exe() -> Path:
    DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    WORK_DIR.mkdir(parents=True, exist_ok=True)

    sep = ";" if os.name == "nt" else ":"
    entry_script = ROOT / "field_kit" / "run_kit.py"
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onefile",
        "--console",
        "--clean",
        "--noconfirm",
        "--name", "IAI_Collector",
        "--distpath", str(DIST_DIR),
        "--workpath", str(WORK_DIR),
        "--specpath", str(WORK_DIR),
        "--paths", str(ROOT),
        "--add-data", f"{ROOT / 'collector_paths.json'}{sep}.",
    ]
    # Bundle the forensic parser tools collector.py shells out to, so the
    # single downloaded .exe works standalone with no tools/ folder alongside it.
    for tool_exe in BUNDLED_TOOL_EXES:
        candidate = ROOT / "tools" / tool_exe
        if candidate.is_file():
            cmd.extend(["--add-binary", f"{candidate}{sep}tools"])
            print(f"[+] Bundling forensic tool into IAI_Collector.exe: {tool_exe}")
        else:
            print(f"[!] WARNING: {tool_exe} not found in tools/ -- IAI_Collector.exe will be missing this capability")
    manifest_path = ROOT / "tools" / "tools_manifest.json"
    if manifest_path.is_file():
        cmd.extend(["--add-data", f"{manifest_path}{sep}tools"])
        print("[+] Bundling tools_manifest.json (tool integrity verification)")
    # Auto-bundle any signed Windows RAM acquisition tool present in tools/
    for ram_tool in ("winpmem_mini_x64_rc2.exe", "winpmem_mini_x64.exe", "winpmem.exe", "DumpIt.exe", "MagnetRAMCapture.exe", "RamCapture64.exe"):
        candidate = ROOT / "tools" / ram_tool
        if candidate.is_file():
            cmd.extend(["--add-binary", f"{candidate}{sep}tools"])
            print(f"[+] Bundling RAM acquisition tool into IAI_Collector.exe: {ram_tool}")
    cmd.append(str(entry_script))
    print("[*] Building standalone IAI_Collector.exe via PyInstaller...")
    res = subprocess.run(cmd, cwd=str(ROOT))
    if res.returncode != 0:
        raise RuntimeError(f"PyInstaller failed building IAI_Collector.exe (exit {res.returncode})")

    built_exe = DIST_DIR / "IAI_Collector.exe"
    if not built_exe.is_file():
        raise RuntimeError(f"Expected binary not found: {built_exe}")

    dest_exe = DOWNLOADS_DIR / "IAI_Collector.exe"
    shutil.copy2(built_exe, dest_exe)

    size_mb = dest_exe.stat().st_size / (1024 * 1024)
    digest = _sha256(dest_exe)
    print(f"[+] Built standalone Collector binary: {dest_exe}")
    print(f"[+] Size   : {size_mb:.2f} MB")
    print(f"[+] SHA256 : {digest}")
    return dest_exe


if __name__ == "__main__":
    build_collector_exe()
