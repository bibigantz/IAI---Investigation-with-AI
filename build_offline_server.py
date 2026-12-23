"""
Build a completely self-contained, air-gapped Windows server bundle for IAI.

Output:
  dist/IAI_Offline_Server/      (ready-to-run folder with IAI_Server.exe + start_server.bat)
  dist/IAI_Offline_Server.zip   (single portable archive for the offline server)

The target server needs ZERO Python installation, ZERO pip installs, and ZERO
internet access (only outbound access to the configured LLM API endpoint).
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST_ROOT = ROOT / "dist"
BUILD_WORK = ROOT / "build" / "offline_server"
OUT_DIR = DIST_ROOT / "IAI_Offline_Server"
OUT_ZIP = DIST_ROOT / "IAI_Offline_Server.zip"

START_BAT = r"""@echo off
setlocal
pushd "%~dp0"
echo ============================================================
echo   IAI (Investigate with AI) - Offline Air-Gapped Server
echo ============================================================
echo.
if "%IAI_HOST%"=="" set IAI_HOST=127.0.0.1
if "%IAI_PORT%"=="" set IAI_PORT=5000
echo Starting server on http://%IAI_HOST%:%IAI_PORT%/ ...
echo Press Ctrl+C to stop.
echo.
"%~dp0IAI_Server.exe" %*
popd
pause
"""

OFFLINE_README = """IAI (Investigate with AI) - Self-Contained Offline Server Build
=============================================================

1. Extract this folder anywhere on the target Windows server.
2. Double-click `start_server.bat` (or run `IAI_Server.exe`).
3. Open http://127.0.0.1:5000/ in a browser.
4. Sign in with the single default ADMIN account:
     Username: admin
     Password: changeme  (or set IAI_INITIAL_ADMIN_PASSWORD before first boot)
   You will be forced to set a strong password immediately on first sign-in.
5. Configure your LLM API endpoint & key in:
     System Management -> LLM Provider Configuration
6. New users can self-register at /register and will remain blocked until you
   explicitly approve them in:
     System Management -> User Access & Approvals

Optional Environment Variables:
  IAI_HOST=127.0.0.1            Bind address (use 0.0.0.0 only behind TLS/firewall)
  IAI_PORT=5000                 Port to listen on
  IAI_DATA_DIR=<path>           Custom writable directory for iai.db & staging folders
  IAI_MAX_UPLOAD_MB=1024        Maximum upload size in MB
  IAI_COOKIE_SECURE=1           Enable Secure cookie flag when served over HTTPS
  IAI_INITIAL_ADMIN_PASSWORD    Custom initial admin password on first run
"""


def _generate_tools_manifest(tools_dir: Path) -> None:
    if not tools_dir.is_dir():
        return
    manifest = {}
    for exe in sorted(tools_dir.glob("*.exe")):
        h = hashlib.sha256()
        with open(exe, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        manifest[exe.name.lower()] = h.hexdigest()
    (tools_dir / "tools_manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )


def build_offline_bundle(create_zip: bool = True) -> Path:
    print("[*] Generating SHA-256 manifest for bundled forensic tools...")
    _generate_tools_manifest(ROOT / "tools")

    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    DIST_ROOT.mkdir(parents=True, exist_ok=True)
    BUILD_WORK.mkdir(parents=True, exist_ok=True)

    sep = ";" if os.name == "nt" else ":"
    add_data = [
        f"{ROOT / 'templates'}{sep}templates",
        f"{ROOT / 'static'}{sep}static",
        f"{ROOT / 'docs'}{sep}docs",
        f"{ROOT / 'collector_paths.json'}{sep}.",
    ]

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--name", "IAI_Server",
        "--distpath", str(DIST_ROOT),
        "--workpath", str(BUILD_WORK),
        "--specpath", str(BUILD_WORK),
        "--collect-submodules", "agents",
        "--collect-submodules", "collectors",
        "--collect-submodules", "core",
        "--collect-submodules", "db",
        "--collect-submodules", "web",
        "--collect-submodules", "bridge",
        "--collect-all", "volatility3",
        "--collect-submodules", "Evtx",
        "--collect-submodules", "Registry",
        "--collect-submodules", "mcp.client",
        "--collect-submodules", "mcp.shared",
        "--collect-submodules", "mcp.types",
        "--hidden-import", "anyio._backends._asyncio",
        "--hidden-import", "httpx",
        "--hidden-import", "sqlalchemy.dialects.sqlite",
        "--hidden-import", "werkzeug.security",
        "--collect-submodules", "markdown.extensions",
        "--collect-all", "yara",
        "--hidden-import", "yaml",
        "--hidden-import", "openai",
        "--hidden-import", "pydantic",
        "--hidden-import", "stix2",
        "--hidden-import", "pefile",
        "--collect-submodules", "oletools",
        "--hidden-import", "ppdeep",
        "--hidden-import", "tlsh",
        "--collect-submodules", "defusedxml",
        "--hidden-import", "regex",
        "--exclude-module", "PySide6",
        "--exclude-module", "shiboken6",
        "--exclude-module", "playwright",
        "--exclude-module", "pytest",
        "--exclude-module", "tkinter",
    ]
    for item in add_data:
        cmd += ["--add-data", item]
    cmd.append(str(ROOT / "app.py"))

    print("[*] Running PyInstaller (--onedir self-contained offline build)...")
    result = subprocess.run(cmd, cwd=str(ROOT))
    if result.returncode != 0:
        raise RuntimeError(f"PyInstaller build failed with exit code {result.returncode}")

    pyi_out = DIST_ROOT / "IAI_Server"
    if not pyi_out.is_dir():
        raise RuntimeError(f"Expected PyInstaller output directory missing: {pyi_out}")
    shutil.move(str(pyi_out), str(OUT_DIR))

    # Copy forensic tools/ alongside IAI_Server.exe so collector & file-analysis
    # agents find them locally with zero external downloads.
    tools_src = ROOT / "tools"
    if tools_src.is_dir():
        print("[*] Copying forensic tools/ and YARA rules into offline bundle...")
        shutil.copytree(tools_src, OUT_DIR / "tools", dirs_exist_ok=True)

    # Copy pre-built standalone IAI_Collector.exe for direct download from the web UI.
    downloads_src = ROOT / "downloads"
    if downloads_src.is_dir():
        print("[*] Copying downloads/ (IAI_Collector.exe) into offline bundle...")
        shutil.copytree(downloads_src, OUT_DIR / "downloads", dirs_exist_ok=True)

    # Copy collector_paths.json next to exe as well for collector invocations.
    if (ROOT / "collector_paths.json").is_file():
        shutil.copy2(ROOT / "collector_paths.json", OUT_DIR / "collector_paths.json")

    (OUT_DIR / "start_server.bat").write_text(START_BAT, encoding="utf-8")
    (OUT_DIR / "README_OFFLINE.txt").write_text(OFFLINE_README, encoding="utf-8")

    print(f"[+] Offline server directory ready: {OUT_DIR}")

    if create_zip:
        print(f"[*] Packaging portable archive: {OUT_ZIP} ...")
        if OUT_ZIP.exists():
            OUT_ZIP.unlink()
        with zipfile.ZipFile(OUT_ZIP, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for file_path in OUT_DIR.rglob("*"):
                if file_path.is_file():
                    arcname = file_path.relative_to(DIST_ROOT).as_posix()
                    comp = zipfile.ZIP_STORED if file_path.suffix.lower() in (".zip", ".png", ".jpg", ".gz", ".xz") else zipfile.ZIP_DEFLATED
                    zf.write(file_path, arcname, compress_type=comp)
        size_mb = OUT_ZIP.stat().st_size / (1024 * 1024)
        print(f"[+] Portable offline build archive created: {OUT_ZIP} ({size_mb:.1f} MB)")

    return OUT_DIR


if __name__ == "__main__":
    no_zip = "--no-zip" in sys.argv
    build_offline_bundle(create_zip=not no_zip)
