"""
IAI Standalone Host Collector (IAI_Collector.exe) -- entry point.

Runs the exact same forensic collection engine as the main IAI platform
(collectors/collector.py), with zero external dependencies (no Python, Flask,
or OpenAI needed on the target host).

Workflow for SOC Analysts:
  1. Copy IAI_Collector.exe to the target remote machine.
  2. Right-click -> "Run as administrator" (or run from an elevated shell).
  3. It collects all forensic/triage artifacts into a clean output folder:
       IAI_Collection_<HOSTNAME>_<YYYYMMDD_HHMMSS>\
     and automatically compresses it into a single portable archive:
       IAI_Collection_<HOSTNAME>_<YYYYMMDD_HHMMSS>.zip
  4. Copy-paste the .zip file back to your workstation and upload it in the
     IAI web app under "Host Investigation" (חקירת עמדה).
"""
import argparse
import hashlib
import os
import re
import socket
import sys
import time
import zipfile
from datetime import datetime

if getattr(sys, "frozen", False):
    KIT_ROOT = os.path.dirname(os.path.abspath(sys.executable))
else:
    KIT_ROOT = os.path.dirname(os.path.abspath(__file__))
    _repo_root = os.path.dirname(KIT_ROOT)
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)
    if KIT_ROOT not in sys.path:
        sys.path.insert(0, KIT_ROOT)

from collectors.collector import run_collection, select_drive  # noqa: E402


def _is_admin() -> bool:
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def _sanitize_label(label: str) -> str:
    return "".join(c for c in label if c.isalnum() or c in ("-", "_")) or "host"


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


_PROGRESS_CHUNK_SIZE = 8 * 1024 * 1024
# Files at or above this size are streamed in chunks (instead of one blocking
# zf.write call) purely so the progress bar keeps moving while a multi-GB
# memory dump is being packaged -- otherwise the bar would sit frozen for the
# minutes that single file takes and look identical to a hang.
_CHUNKED_WRITE_THRESHOLD = 32 * 1024 * 1024


def _format_eta(seconds: float) -> str:
    seconds = max(0, int(seconds))
    return f"{seconds // 60:02d}:{seconds % 60:02d}"


def _render_progress_bar(bytes_done: int, total_bytes: int, start_time: float) -> None:
    pct = (bytes_done / total_bytes * 100) if total_bytes else 100.0
    elapsed = time.time() - start_time
    speed = bytes_done / elapsed if elapsed > 0 else 0
    eta = (total_bytes - bytes_done) / speed if speed > 0 else 0
    bar_width = 30
    filled = min(bar_width, int(bar_width * pct / 100))
    bar = "#" * filled + "-" * (bar_width - filled)
    sys.stdout.write(
        f"\r  [*] Compressing [{bar}] {pct:5.1f}%  "
        f"{bytes_done / (1024 ** 2):,.0f}/{total_bytes / (1024 ** 2):,.0f} MB  "
        f"{speed / (1024 ** 2):5.1f} MB/s  ETA {_format_eta(eta)}   "
    )
    sys.stdout.flush()


def package_collection_to_zip(staging_dir: str, zip_path: str) -> dict:
    """Compress the collected staging folder into a clean portable .zip archive
    with POSIX forward-slash paths and symlink skipping. Prints a live
    progress bar (by bytes written, not file count) since a multi-GB memory
    dump can dominate the whole run time and would otherwise look stalled."""
    staging_abs = os.path.abspath(staging_dir)
    folder_name = os.path.basename(staging_abs)
    file_count = 0

    # Walk once up front to learn the total size -- needed to render a
    # meaningful percentage/ETA instead of just "working...".
    entries = []
    total_bytes = 0
    for root, _dirs, files in os.walk(staging_abs, followlinks=False):
        for fname in files:
            full = os.path.join(root, fname)
            if os.path.islink(full):
                continue
            try:
                fsize = os.path.getsize(full)
            except OSError:
                continue
            entries.append((full, fsize))
            total_bytes += fsize

    bytes_done = 0
    start_time = time.time()
    last_render = 0.0

    def _tick(force=False):
        nonlocal last_render
        now = time.time()
        if force or now - last_render >= 0.2:
            last_render = now
            _render_progress_bar(bytes_done, total_bytes, start_time)

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as zf:
        _tick(force=True)
        for full, fsize in entries:
            rel = os.path.relpath(full, staging_abs).replace("\\", "/")
            arcname = f"{folder_name}/{rel}"
            ext = os.path.splitext(full)[1].lower()
            # Store large memory dumps uncompressed (ZIP_STORED) for 10x faster packaging
            ctype = zipfile.ZIP_STORED if (ext in (".raw", ".dmp", ".mem", ".vmem", ".lime") and fsize >= 256 * 1024 * 1024) else zipfile.ZIP_DEFLATED
            try:
                if fsize >= _CHUNKED_WRITE_THRESHOLD:
                    zinfo = zipfile.ZipInfo.from_file(full, arcname)
                    zinfo.compress_type = ctype
                    with open(full, "rb") as src, zf.open(zinfo, "w") as dst:
                        while True:
                            chunk = src.read(_PROGRESS_CHUNK_SIZE)
                            if not chunk:
                                break
                            dst.write(chunk)
                            bytes_done += len(chunk)
                            _tick()
                else:
                    zf.write(full, arcname, compress_type=ctype)
                    bytes_done += fsize
                    _tick()
                file_count += 1
            except OSError as e:
                _render_progress_bar(bytes_done, total_bytes, start_time)
                print(f"\n[!] Skipping unreadable file during ZIP packaging ({rel}): {e}")
                last_render = 0.0

    _render_progress_bar(total_bytes, total_bytes, start_time)
    print()

    size_bytes = os.path.getsize(zip_path) if os.path.isfile(zip_path) else 0
    sha256 = _sha256_file(zip_path) if os.path.isfile(zip_path) else ""
    return {
        "zip_path": zip_path,
        "file_count": file_count,
        "size_bytes": size_bytes,
        "sha256": sha256,
    }


def _select_collection_mode() -> tuple:
    """Interactive 3-option mode selector for SOC analysts double-clicking
    IAI_Collector.exe. Returns (mode_key, scope, collect_memory)."""
    print("\nSelect collection mode:")
    print("  [1] Machine Only     -- Windows forensics & files (no RAM dump)")
    print("  [2] Machine + Memory -- Full host forensics + live RAM dump")
    print("  [3] Memory Only      -- Live RAM & crash dumps only (Volatility 3)")
    while True:
        choice = input("\nEnter choice [1/2/3] (default 2): ").strip()
        if choice == "" or choice == "2":
            return ("full", "ALL", True)
        if choice == "1":
            return ("machine", "ALL", False)
        if choice == "3":
            return ("memory", "MEMORY", True)
        print("Invalid selection. Please enter 1, 2, or 3.")


def main():
    parser = argparse.ArgumentParser(description="IAI Standalone Host Collector")
    parser.add_argument(
        "--mode",
        choices=["machine", "full", "memory"],
        help="Collection preset: 'machine' (disk/files only), 'full' (machine + live RAM), 'memory' (RAM only)",
    )
    parser.add_argument("--drive", help="Target drive letter, e.g. C: or D: (omit to choose interactively)")
    parser.add_argument("--scope", choices=["ALL", "WINDOWS", "FILE", "MEMORY"], default=None,
                        help="Collection scope filter (overrides --mode scope)")
    parser.add_argument("--label", help="Label appended to output name (default: this machine's hostname)")
    parser.add_argument("--output", help="Explicit output staging directory path (overrides default folder)")
    parser.add_argument("--no-memory", action="store_true", help="Skip live RAM / crash dump acquisition")
    parser.add_argument("--no-zip", action="store_true", help="Skip automatic .zip archive creation")
    parser.add_argument("--no-pause", action="store_true", help="Do not wait for Enter before exiting")
    args = parser.parse_args()

    print("=" * 72)
    print("  IAI STANDALONE HOST COLLECTOR")
    print("  Offline forensic/triage & live RAM acquisition with .zip packaging")
    print("=" * 72)

    if os.name == "nt" and not _is_admin():
        print("\n[!] WARNING: Not running as Administrator!")
        print("    Live RAM dump, $MFT, VSS, Autoruns, Prefetch, and Amcache will be skipped or incomplete.")
        print("    The SYSTEM/SOFTWARE/SAM/SECURITY registry hives, your own NTUSER.DAT/UsrClass.dat, and")
        print("    Security.evtx are held open by Windows and can only be exported via the registry/event-log")
        print("    APIs (reg.exe save / wevtutil epl), which also require Administrator.")
        print("    Right-click IAI_Collector.exe -> 'Run as administrator' for a complete capture.\n")

    if args.mode:
        mode_map = {
            "machine": ("machine", "ALL", False),
            "full": ("full", "ALL", True),
            "memory": ("memory", "MEMORY", True),
        }
        mode_key, scope, collect_memory = mode_map[args.mode]
    elif args.scope:
        scope = args.scope
        collect_memory = (not args.no_memory) and scope in ("ALL", "MEMORY")
        mode_key = "memory" if scope == "MEMORY" else ("full" if collect_memory else "machine")
    elif args.drive:
        scope = "ALL"
        collect_memory = not args.no_memory
        mode_key = "full" if collect_memory else "machine"
    else:
        mode_key, scope, collect_memory = _select_collection_mode()

    if args.scope:
        scope = args.scope
    if args.no_memory:
        collect_memory = False

    if mode_key == "memory" and not args.drive:
        target_drive = os.environ.get("SystemDrive", "C:") + "\\"
    else:
        target_drive = args.drive.strip() if args.drive else select_drive()
    if not re.fullmatch(r"[A-Za-z]:\\?", target_drive):
        print(f"[-] ERROR: Invalid drive letter {target_drive!r} (expected e.g. 'C:' or 'D:\\').", file=sys.stderr)
        sys.exit(2)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    label = _sanitize_label(args.label) if args.label else _sanitize_label(socket.gethostname())
    folder_name = f"IAI_Collection_{label}_{mode_key}_{timestamp}"
    staging_dir = os.path.abspath(args.output) if args.output else os.path.join(KIT_ROOT, folder_name)

    mode_labels = {
        "machine": "Machine Only (Disk/Windows/Files -- no RAM dump)",
        "full": "Machine + Memory (Full Host + Live RAM Dump)",
        "memory": "Memory Only (Live RAM & Crash Dumps)",
    }
    print(f"\n[+] Mode          : {mode_labels.get(mode_key, mode_key)}")
    print(f"[+] Target drive  : {target_drive}")
    print(f"[+] Scope         : {scope}")
    print(f"[+] Memory dump   : {'ENABLED' if collect_memory else 'DISABLED'}")
    print(f"[+] Output folder : {staging_dir}\n")

    run_collection(target_drive=target_drive, staging_root=staging_dir, scope=scope, collect_memory=collect_memory)

    zip_info = None
    if not args.no_zip:
        zip_path = f"{staging_dir.rstrip(os.sep)}.zip"
        print(f"\n[*] Compressing collected artifacts into ZIP archive:\n    {zip_path}")
        zip_info = package_collection_to_zip(staging_dir, zip_path)

    print("\n" + "=" * 72)
    print("  COLLECTION COMPLETE")
    print("=" * 72)
    print(f"  Output folder : {staging_dir}")
    if zip_info:
        size_mb = zip_info["size_bytes"] / (1024 * 1024)
        print(f"  READY-TO-UPLOAD ZIP : {zip_info['zip_path']}")
        print(f"  Files archived      : {zip_info['file_count']}")
        print(f"  Archive size        : {size_mb:.2f} MB")
        print(f"  Archive SHA-256     : {zip_info['sha256']}")
    print("\n  NEXT STEPS FOR SOC ANALYST:")
    print("  1. Copy-paste the .zip file shown above to your analyst workstation.")
    print("  2. Open the IAI web dashboard -> Host Investigation (חקירת עמדה).")
    print("  3. Upload the .zip file -- the server will automatically create a")
    print("     New Investigation, safely extract the evidence, and begin analysis.")
    print("=" * 72)


if __name__ == "__main__":
    no_pause = "--no-pause" in sys.argv[1:]
    try:
        main()
    except KeyboardInterrupt:
        print("\n[-] Aborted by user.")
    except SystemExit:
        raise
    except Exception as e:
        print(f"\n[-] FATAL: {e}")
    finally:
        if not no_pause and sys.stdin and sys.stdin.isatty():
            try:
                input("\nPress Enter to close this window...")
            except EOFError:
                pass
