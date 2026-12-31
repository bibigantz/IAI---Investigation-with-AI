import os
import sys
import json
import shutil
import glob
import subprocess
import string
import ctypes
import csv
import io
import hashlib
import argparse
import re
import struct
from datetime import datetime

try:
    sys.stdout.reconfigure(errors='replace')
    sys.stderr.reconfigure(errors='replace')
except Exception:
    pass

if getattr(sys, "frozen", False):
    # Running as a PyInstaller-built .exe (the field collection kit): __file__
    # resolves inside the frozen bundle, not next to the real tools/ folder,
    # so anchor everything to the actual executable's directory instead.
    COLLECTOR_DIR = os.path.dirname(os.path.abspath(sys.executable))
    PROJECT_ROOT = COLLECTOR_DIR
else:
    COLLECTOR_DIR = os.path.dirname(os.path.abspath(__file__))
    PROJECT_ROOT = os.path.dirname(COLLECTOR_DIR)
TOOLS_DIR = os.path.join(PROJECT_ROOT, "tools")
STAGING_ROOT = os.path.join(PROJECT_ROOT, f"investigation_staging_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
# Drive currently being investigated, e.g. "D:\\" -- set once in run_collection().
# copy_file_verified() needs it (via _resolve_symlink_chain) to remap an NTFS
# symlink/junction's recorded absolute target onto this drive instead of
# letting Windows resolve it against the analyst's own live drive letters.
TARGET_DRIVE = None

EXTRA_CATEGORIES = ["ProgramDataList", "AlternateDataStreams", "VSS_Shadows", "SysinternalsAutoruns",
    "CommonMalwarePaths", "MFT", "Timeline"]
APPDATA_PUBLIC_MAX_FILE_BYTES = 25 * 1024 * 1024  # 25MB cap on a single top-level dropped file
DOWNLOADS_TEMP_MAX_FILE_BYTES = 100 * 1024 * 1024  # 100MB cap per file in Downloads / TempFolder
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_TOOLS_MANIFEST_CACHE = None


def _env_timeout(env_var: str, default: int) -> int:
    """Read a per-tool subprocess timeout (seconds) from the environment,
    falling back to `default` if unset/invalid. This module stays import-light
    on purpose -- it's also bundled standalone into the Field Collection Kit
    executable (see build_field_kit.py), so it never imports core/db directly;
    the main app (web/routes.py) injects the Management-configured value into
    this subprocess's own environment instead."""
    try:
        raw = os.environ.get(env_var)
        if raw is not None and raw.strip() != "":
            return max(1, int(raw))
    except ValueError:
        pass
    return default

FILE_CATEGORIES = ["Downloads", "TempFolder", "Shortcuts", "ProgramDataList",
    "AlternateDataStreams", "BrowserHistory", "StartupFolders", "ScheduledTasks",
    "JumpLists", "Thumbcache", "RecycleBin", "WindowsErrorReporting",
    "HostsFile", "SetupAPILogs", "RDPCache", "PowerShellHistory"]
HASH_ALGORITHM = "sha256"
PROGRESS_FILENAME = "collection_progress.json"
STOP_FLAG_FILENAME = "STOP_REQUESTED.flag"
execution_report = {
    "Collection": {},
    "Parsing": {},
    "HashVerification": {
        "algorithm": HASH_ALGORITHM,
        "total_files": 0,
        "verified": 0,
        "mismatched": 0,
        "hash_errors": 0,
        "failures": []
    },
    "General": {
        "Successes": [],
        "Warnings_Skipped": [],
        "Errors": []
    }
}
hash_manifest_entries = []


def log_success(msg):
    print(f"  [+] {msg}")
    execution_report["General"]["Successes"].append(msg)

def log_warning(msg):
    print(f"  [*] [WARNING] {msg}")
    execution_report["General"]["Warnings_Skipped"].append(msg)

def log_error(msg, e=None):
    error_text = f"{msg} | Exception: {str(e)}" if e else msg
    print(f"  [-] [ERROR] {error_text}")
    execution_report["General"]["Errors"].append(error_text)

def _make_walk_onerror(category):
    """Returns an os.walk(onerror=...) callback that logs (instead of
    silently dropping) any subdirectory os.walk could not scan, e.g.
    permission denied or path too long."""
    def _walk_onerror(err):
        path = getattr(err, "filename", None) or "<unknown path>"
        log_warning(f"[{category}] Skipped unreadable directory during walk: {path} | {err}")
    return _walk_onerror

def _progress_path(staging_root):
    return os.path.join(staging_root, PROGRESS_FILENAME)

def _stop_flag_path(staging_root):
    return os.path.join(staging_root, STOP_FLAG_FILENAME)

def load_progress(staging_root, drive_letter, scope):
    """Loads collection_progress.json if this staging dir already has one
    (a resume), otherwise returns a fresh progress dict. Recording
    drive_letter/scope here -- not just which categories are done -- is
    what lets Continue Collecting re-invoke this exact same collection run
    without the analyst having to re-enter anything."""
    path = _progress_path(staging_root)
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                progress = json.load(f)
            progress.setdefault("completed_categories", [])
            progress.setdefault("completed_steps", [])
            log_success(
                f"Resuming previous collection -- {len(progress['completed_categories'])} categor"
                f"{'y' if len(progress['completed_categories']) == 1 else 'ies'} already collected."
            )
            return progress
        except Exception as e:
            log_warning(f"Could not read existing {PROGRESS_FILENAME} ({e}) -- starting collection progress fresh.")
    return {
        "drive_letter": drive_letter,
        "scope": scope,
        "completed_categories": [],
        "completed_steps": [],
        "stopped": False,
        "started_at": datetime.now().isoformat(),
    }

def save_progress(staging_root, progress):
    progress["last_updated"] = datetime.now().isoformat()
    target_path = _progress_path(staging_root)
    tmp_path = target_path + ".tmp"
    try:
        os.makedirs(staging_root, exist_ok=True)
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(progress, f, indent=2)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        os.replace(tmp_path, target_path)
    except Exception as e:
        log_error("Failed to save collection_progress.json", e)
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass

def is_stop_requested(staging_root):
    return os.path.isfile(_stop_flag_path(staging_root))

def clear_stop_flag(staging_root):
    """Called at the start of every run (fresh or resumed) so a stop flag
    left over from a *previous* stop request doesn't immediately re-trigger
    -- the web app clears it too before resuming, this is just a safety net
    for direct CLI use."""
    try:
        os.remove(_stop_flag_path(staging_root))
    except FileNotFoundError:
        pass
    except Exception as e:
        log_warning(f"Could not clear stale stop flag: {e}")

def _run_step_once(progress, step_name, func, *args, **kwargs):
    """Runs one named atomic collection step (autoruns, MFT, VSS query, ...)
    unless it's already marked done in progress['completed_steps'] (a
    resume skips it and everything it already produced stays untouched on
    disk), then marks it done and saves progress. Checks the stop flag
    *before* starting the step -- these steps aren't internally
    interruptible, so stop granularity here is "between named steps," same
    as collect_standard_artifacts' "between categories." Returns False
    (without running) if a stop was already requested."""
    if is_stop_requested(STAGING_ROOT):
        return False
    if step_name in progress["completed_steps"]:
        print(f"[*] Skipping already-completed step: {step_name}")
        return True
    func(*args, **kwargs)
    progress["completed_steps"].append(step_name)
    save_progress(STAGING_ROOT, progress)
    return True

def resolve_config_path(config_arg=None):
    if config_arg and os.path.exists(config_arg):
        return config_arg
    candidates = [
        os.path.join(PROJECT_ROOT, "collector_paths.json"),
        os.path.join(getattr(sys, "_MEIPASS", PROJECT_ROOT), "collector_paths.json"),
        os.path.join(os.getcwd(), "collector_paths.json"),
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return candidates[0]

def load_artifact_targets(config_path):
    if not os.path.exists(config_path):
        log_error(f"Config file not found: {config_path}. No standard artifacts will be collected.")
        return {}
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        log_error(f"Malformed JSON in config file: {config_path}", e)
        return {}
    except Exception as e:
        log_error(f"Failed to read config file: {config_path}", e)
        return {}
    if not isinstance(data, dict):
        log_error(f"Config file {config_path} must contain a JSON object of category -> [patterns].")
        return {}
    clean = {}
    for category, patterns in data.items():
        if not isinstance(patterns, list) or not all(isinstance(p, str) for p in patterns):
            log_warning(f"Skipping invalid category '{category}' in config (expected a list of path strings).")
            continue
        clean[category] = patterns
    log_success(f"Loaded {len(clean)} artifact categories from {config_path}")
    return clean

def get_available_drives():
    drives = []
    for letter in string.ascii_uppercase:
        if os.path.exists(f"{letter}:\\"):
            drives.append(f"{letter}:\\")
    return drives

def select_drive():
    drives = get_available_drives()
    if not drives:
        print("[-] No drives detected. Exiting.")
        sys.exit(1)
    print("\n[+] Available Drives Detected:")
    for i, drive in enumerate(drives):
        print(f"  [{i}] {drive}")
    while True:
        try:
            choice = int(input("\nSelect the number of the external drive to investigate: "))
            if 0 <= choice < len(drives):
                return drives[choice]
            else:
                print("[-] Invalid selection. Try again.")
        except ValueError:
            print("[-] Please enter a valid number.")

def setup_staging_env(categories):
    print(f"\n[+] Initializing Staging Directory at: {STAGING_ROOT}")
    try:
        for category in categories:
            os.makedirs(os.path.join(STAGING_ROOT, category, "raw"), exist_ok=True)
            os.makedirs(os.path.join(STAGING_ROOT, category, "metadata"), exist_ok=True)
        log_success("Staging environment created successfully.")
    except Exception as e:
        log_error("Failed to create complete staging environment", e)

def _username_prefix(path_str):
    parts = path_str.split(os.sep)
    for idx, part in enumerate(parts):
        if part.lower() == "users" and idx + 1 < len(parts):
            return f"{parts[idx + 1]}_"
    return ""


def _path_disambiguator(path_str):
    norm = os.path.normcase(os.path.abspath(path_str))
    return hashlib.sha256(norm.encode("utf-8", errors="ignore")).hexdigest()[:8]


def _is_reparse_or_symlink(path):
    try:
        if os.path.islink(path):
            return True
    except OSError:
        pass
    if os.name == "nt":
        try:
            from ctypes import wintypes
            get_attrs = ctypes.windll.kernel32.GetFileAttributesW
            get_attrs.argtypes = [wintypes.LPCWSTR]
            get_attrs.restype = wintypes.DWORD
            attrs = get_attrs(str(path))
            if attrs != 0xFFFFFFFF and (attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
                return True
        except Exception:
            pass
    return False


_FSCTL_GET_REPARSE_POINT = 0x000900A8
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C
_MAX_REPARSE_HOPS = 8


def _read_reparse_substitute_name(path):
    """Reads an NTFS symlink/junction's SubstituteName straight from its raw
    on-disk reparse buffer via DeviceIoControl -- a plain attribute read, so
    it works identically against an attached/offline evidence image as it
    does live. Returns None for anything that isn't a mount point or
    symlink reparse point, or that can't be read."""
    if os.name != "nt":
        return None
    try:
        from ctypes import wintypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.CreateFileW(
            str(path), 0, 0x00000007, None, 3,  # OPEN_EXISTING, share all
            _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT, None,
        )
        if handle in (0, -1, 0xFFFFFFFF):
            return None
        try:
            buf = ctypes.create_string_buffer(16 * 1024)
            bytes_returned = wintypes.DWORD(0)
            ok = kernel32.DeviceIoControl(
                handle, _FSCTL_GET_REPARSE_POINT, None, 0,
                buf, len(buf), ctypes.byref(bytes_returned), None,
            )
            if not ok or bytes_returned.value < 8:
                return None
            raw = buf.raw[:bytes_returned.value]
            tag = struct.unpack_from("<I", raw, 0)[0]
            if tag == _IO_REPARSE_TAG_MOUNT_POINT:
                header_len = 16
            elif tag == _IO_REPARSE_TAG_SYMLINK:
                header_len = 20
            else:
                return None
            sub_off = struct.unpack_from("<H", raw, 8)[0]
            sub_len = struct.unpack_from("<H", raw, 10)[0]
            name_bytes = raw[header_len + sub_off: header_len + sub_off + sub_len]
            name = name_bytes.decode("utf-16-le", errors="ignore")
            if name.startswith("\\??\\"):
                name = name[4:]
            return name or None
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return None


def _remap_pointer_target(raw_target, link_path, target_drive):
    """Maps a resolved pointer's raw target (an absolute 'X:\\...' path
    recorded on the source machine, or a path relative to the link itself)
    onto the drive currently being investigated. An absolute target is
    re-rooted at target_drive rather than opened as-is -- opening it
    directly would make Windows silently resolve against the analyst's own
    live 'X:\\', not the evidence image, exactly the failure this mirrors
    extract_sysinternals_autoruns()/_lnk_target_path() in avoiding."""
    if not raw_target or raw_target.startswith("\\\\"):
        return None
    if len(raw_target) >= 3 and raw_target[1:3] == ":\\":
        candidate = os.path.join(target_drive, raw_target[3:])
    else:
        candidate = os.path.join(os.path.dirname(link_path), raw_target)
    resolved = os.path.abspath(candidate)
    resolved_drive = os.path.abspath(target_drive)
    try:
        if os.path.commonpath([resolved, resolved_drive]) != resolved_drive:
            return None
    except ValueError:
        return None
    return resolved


def _resolve_symlink_chain(path, target_drive):
    """Follows a chain of NTFS symlinks/junctions down to a real file,
    remapping every hop onto target_drive. Returns None if any hop is
    unresolvable, lands outside target_drive, or the chain runs past
    _MAX_REPARSE_HOPS (treated as unresolvable rather than looping)."""
    if not target_drive:
        return None
    current = path
    for _ in range(_MAX_REPARSE_HOPS):
        if not _is_reparse_or_symlink(current):
            return current if os.path.isfile(current) else None
        raw_target = _read_reparse_substitute_name(current)
        resolved = _remap_pointer_target(raw_target, current, target_drive)
        if not resolved or not os.path.exists(resolved):
            return None
        current = resolved
    return None


def _tool_search_dirs():
    """Directories to look for a forensic parser tool in, in priority order.
    When frozen into IAI_Collector.exe, tools/ next to the exe wins (lets an
    analyst drop in an updated binary without rebuilding); the --add-binary
    copy bundled into the PyInstaller onefile extraction dir is the fallback
    that makes the single downloaded .exe work with no other files present."""
    dirs = [TOOLS_DIR]
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            dirs.append(os.path.join(meipass, "tools"))
    return dirs


def _resolve_tool_path(filename):
    for d in _tool_search_dirs():
        candidate = os.path.join(d, filename)
        if os.path.isfile(candidate):
            return candidate
    return os.path.join(TOOLS_DIR, filename)


def _load_tools_manifest():
    global _TOOLS_MANIFEST_CACHE
    if _TOOLS_MANIFEST_CACHE is not None:
        return _TOOLS_MANIFEST_CACHE
    manifest_path = _resolve_tool_path("tools_manifest.json")
    if not os.path.isfile(manifest_path):
        _TOOLS_MANIFEST_CACHE = {}
        return _TOOLS_MANIFEST_CACHE
    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            mapping = raw.get("tools", raw) if isinstance(raw.get("tools"), dict) else raw
            _TOOLS_MANIFEST_CACHE = {k.lower(): str(v).lower() for k, v in mapping.items() if isinstance(k, str)}
            return _TOOLS_MANIFEST_CACHE
    except Exception as e:
        log_warning(f"Failed to read tools_manifest.json: {e}")
    _TOOLS_MANIFEST_CACHE = {}
    return _TOOLS_MANIFEST_CACHE


def _verify_tool_integrity(tool_path):
    """Verify a tool binary against tools/tools_manifest.json when present.
    Blocks execution on SHA-256 mismatch; warns if manifest exists without an entry."""
    manifest = _load_tools_manifest()
    if not manifest:
        return True
    exe_name = os.path.basename(tool_path).lower()
    expected = manifest.get(exe_name)
    if not expected:
        log_warning(f"Tool '{exe_name}' is not listed in tools_manifest.json -- blocking unverified binary.")
        return False
    try:
        actual = compute_file_hash(tool_path, "sha256").lower()
    except Exception as e:
        log_error(f"Could not hash tool '{tool_path}' for integrity check", e)
        return False
    if actual != expected:
        log_error(
            f"Tool integrity check FAILED for {exe_name}: expected sha256={expected[:16]}..., "
            f"got {actual[:16]}... -- refusing to execute."
        )
        return False
    return True


def compute_file_hash(path, algorithm=HASH_ALGORITHM, chunk_size=4 * 1024 * 1024):
    hasher = hashlib.new(algorithm)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()

def copy_file_verified(src, dest_file, algorithm=HASH_ALGORITHM):
    result = {"success": False, "verified": False, "src_hash": None, "dest_hash": None, "size_bytes": None, "error": None}
    if _is_reparse_or_symlink(src):
        # Follow the link/junction to its real target instead of skipping --
        # a file pointing at another file should yield the actual file.
        resolved = _resolve_symlink_chain(src, TARGET_DRIVE)
        if not resolved:
            result["error"] = "Skipped symlink or Windows reparse point (target not resolvable to a local file on this drive)"
            return result
        log_success(f"Following symlink/reparse point to its target: {src} -> {resolved}")
        src = resolved
    try:
        result["src_hash"] = compute_file_hash(src, algorithm)
    except Exception as e:
        result["error"] = f"Failed to hash source before copy: {e}"
        return result
    try:
        shutil.copy2(src, dest_file)
        result["success"] = True
    except PermissionError as e:
        result["error"] = f"Permission denied during copy (file likely locked/in-use): {e}"
        return result
    except Exception as e:
        result["error"] = f"Copy failed: {e}"
        return result
    try:
        result["dest_hash"] = compute_file_hash(dest_file, algorithm)
        result["size_bytes"] = os.path.getsize(dest_file)
    except Exception as e:
        result["error"] = f"Failed to hash destination after copy: {e}"
        try:
            os.remove(dest_file)
        except OSError:
            pass
        return result
    if result["src_hash"] == result["dest_hash"]:
        result["verified"] = True
    else:
        result["error"] = "Hash mismatch after copy -- destination file is corrupt/incomplete"
        try:
            os.remove(dest_file)
            result["error"] += " (corrupted copy removed)"
        except Exception as cleanup_e:
            result["error"] += f" (could NOT remove corrupted copy: {cleanup_e})"
    return result

def record_manifest_entry(category, src, dest_file, verify_result):
    entry = {
        "timestamp": datetime.now().isoformat(), "category": category,
        "source_path": src, "dest_path": dest_file, "algorithm": HASH_ALGORITHM,
        "source_hash": verify_result["src_hash"], "dest_hash": verify_result["dest_hash"],
        "size_bytes": verify_result["size_bytes"], "verified": verify_result["verified"],
        "error": verify_result["error"],
    }
    hash_manifest_entries.append(entry)
    hv = execution_report["HashVerification"]
    hv["total_files"] += 1
    if verify_result["verified"]:
        hv["verified"] += 1
        log_success(f"Collected & hash-verified -> {os.path.basename(dest_file)} ({HASH_ALGORITHM}={verify_result['dest_hash'][:12]}...)")
    else:
        if verify_result["src_hash"] is not None and verify_result["dest_hash"] is not None:
            hv["mismatched"] += 1
        else:
            hv["hash_errors"] += 1
        hv["failures"].append(entry)
        log_error(f"Hash verification FAILED for {src} -> {dest_file} | {verify_result['error']}")

def _exceeds_category_size_cap(src, category):
    if category in ("Downloads", "TempFolder"):
        try:
            size = os.path.getsize(src)
            if size > DOWNLOADS_TEMP_MAX_FILE_BYTES:
                log_warning(
                    f"[{category}] Skipping oversized file ({size // (1024 * 1024)}MB > "
                    f"{DOWNLOADS_TEMP_MAX_FILE_BYTES // (1024 * 1024)}MB cap): {src}"
                )
                return True
        except OSError:
            pass
    return False


def copy_preserving_context(src, dest_dir, category="Unknown"):
    if not os.path.isfile(src):
        return False
    if _exceeds_category_size_cap(src, category):
        return False
    prefix = _username_prefix(src)
    base = os.path.basename(src)
    dest_file = os.path.join(dest_dir, prefix + base)
    if os.path.exists(dest_file):
        dest_file = os.path.join(dest_dir, f"{prefix}{_path_disambiguator(src)}_{base}")
    result = copy_file_verified(src, dest_file)
    record_manifest_entry(category, src, dest_file, result)
    return result["verified"]

def copy_matched_path(src, dest_dir, category="Unknown"):
    if _is_reparse_or_symlink(src) and os.path.isdir(src):
        # A file-type symlink/junction still falls through below --
        # copy_preserving_context -> copy_file_verified follows it to the
        # real file. A directory junction isn't expanded (unbounded walk of
        # a possibly-looping redirected tree), so it's skipped here.
        log_warning(f"[{category}] Skipping directory junction/symlink (not expanded): {src}")
        return (0, 0)
    if os.path.isfile(src):
        ok = copy_preserving_context(src, dest_dir, category)
        return (1, 0) if ok else (0, 1)
    if os.path.isdir(src):
        copied = 0
        failed = 0
        prefix = _username_prefix(src)
        base_name = prefix + os.path.basename(src.rstrip("\\/"))
        sub_dest_root = os.path.join(dest_dir, base_name)
        for root, dirs, files in os.walk(src, onerror=_make_walk_onerror(category)):
            dirs[:] = [d for d in dirs if not _is_reparse_or_symlink(os.path.join(root, d))]
            rel = os.path.relpath(root, src)
            target_root = sub_dest_root if rel == "." else os.path.join(sub_dest_root, rel)
            try:
                os.makedirs(target_root, exist_ok=True)
            except Exception as e:
                log_error(f"Could not create directory {target_root}", e)
                failed += len(files)
                continue
            for fname in files:
                full_src = os.path.join(root, fname)
                if _exceeds_category_size_cap(full_src, category):
                    failed += 1
                    continue
                dest_file = os.path.join(target_root, fname)
                result = copy_file_verified(full_src, dest_file)
                record_manifest_entry(category, full_src, dest_file, result)
                if result["verified"]:
                    copied += 1
                else:
                    failed += 1
        if copied:
            log_success(f"Collected directory -> {base_name} ({copied} files verified)")
        return (copied, failed)
    return (0, 0)

def collect_standard_artifacts(target_drive, artifact_targets, progress=None):
    """If `progress` is given, categories already in
    progress['completed_categories'] are skipped entirely (a resumed run),
    and progress is saved to disk after each category completes so a stop
    request between categories loses at most the one category in flight,
    not everything collected so far. Returns True if it ran to completion,
    False if it stopped early because a stop was requested."""
    print(f"\n[+] Starting Standard File Collection from {target_drive}...")
    completed = set(progress["completed_categories"]) if progress else set()
    for category, paths in artifact_targets.items():
        if category in completed:
            print(f"[*] Skipping already-collected category: {category}")
            continue
        if progress and is_stop_requested(STAGING_ROOT):
            log_warning(f"Stop requested -- halting before category '{category}'. Progress saved.")
            return False
        raw_dest = os.path.join(STAGING_ROOT, category, "raw")
        os.makedirs(raw_dest, exist_ok=True)
        print(f"[*] Collecting Category: {category}")
        cat_stats = {"files_found": 0, "files_copied": 0, "files_failed": 0, "patterns": {}}
        for path_pattern in paths:
            search_pattern = os.path.join(target_drive, path_pattern)
            try:
                matched = glob.glob(search_pattern, recursive=True)
            except Exception as e:
                log_error(f"Error evaluating path pattern {path_pattern}", e)
                cat_stats["patterns"][path_pattern] = {"error": str(e)}
                continue
            if not matched:
                log_warning(f"[{category}] No matches found for pattern: {path_pattern}")
                cat_stats["patterns"][path_pattern] = {"matched": 0}
                continue
            copied = 0
            failed = 0
            for match in matched:
                c, f = copy_matched_path(match, raw_dest, category)
                copied += c
                failed += f
            cat_stats["files_found"] += copied + failed
            cat_stats["files_copied"] += copied
            cat_stats["files_failed"] += failed
            cat_stats["patterns"][path_pattern] = {
                "matched_entries": len(matched), "files_copied": copied, "files_failed": failed
            }
        execution_report["Collection"][category] = cat_stats
        if progress is not None:
            progress["completed_categories"].append(category)
            save_progress(STAGING_ROOT, progress)
    return True

def _decode_tool_output(raw_bytes):
    """Decodes raw bytes captured from an external tool's redirected stdout.
    Sysinternals tools may emit UTF-16LE with a BOM when redirected, so sniff
    the BOM before falling back to lenient UTF-8."""
    if raw_bytes.startswith(b"\xff\xfe"):
        return raw_bytes[2:].decode("utf-16-le", errors="replace")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raw_bytes = raw_bytes[3:]
    return raw_bytes.decode("utf-8", errors="ignore")

def extract_sysinternals_autoruns(target_drive):
    print("\n[*] Starting Sysinternals Autoruns Deep Extraction...")
    autorunsc_tool = _resolve_tool_path("autorunsc.exe")
    meta_dest = os.path.join(STAGING_ROOT, "SysinternalsAutoruns", "metadata")
    bin_dest = os.path.join(STAGING_ROOT, "SysinternalsAutoruns", "raw")
    os.makedirs(meta_dest, exist_ok=True)
    os.makedirs(bin_dest, exist_ok=True)
    if not os.path.exists(autorunsc_tool):
        log_warning("autorunsc.exe not found in tools folder. Skipping Sysinternals extraction.")
        execution_report["Parsing"]["SysinternalsAutoruns"] = {"status": "skipped", "detail": "autorunsc.exe missing"}
        return
    if not _verify_tool_integrity(autorunsc_tool):
        execution_report["Parsing"]["SysinternalsAutoruns"] = {"status": "failed", "detail": "tool integrity check failed"}
        return
    sys_root = os.path.join(target_drive, "Windows")
    if not os.path.exists(sys_root):
        log_error(f"Target Windows directory not found at {sys_root}. Cannot run offline Autoruns.")
        execution_report["Parsing"]["SysinternalsAutoruns"] = {"status": "failed", "detail": "Windows dir not found"}
        return
    profiles = [None]
    try:
        user_dirs = glob.glob(os.path.join(target_drive, "Users", "*"))
        for d in user_dirs:
            if os.path.isdir(d) and os.path.basename(d).lower() != "public":
                profiles.append(d)
    except Exception as e:
        log_error("Failed to enumerate user profiles for Autoruns", e)
    profile_results = {}
    for profile in profiles:
        prof_name = "SystemWide" if profile is None else os.path.basename(profile)
        csv_file = os.path.join(meta_dest, f"autoruns_{prof_name}.csv")
        cmd = [autorunsc_tool, "-accepteula", "-a", "*", "-c", "-h", "-z", sys_root]
        if profile:
            cmd.append(profile)
        else:
            # -z requires BOTH <systemroot> and <userprofile> positional args --
            # without a second arg here, autorunsc treats the command line as
            # malformed and errors out, which (with stderr previously
            # discarded below) silently looked like "produced no output" for
            # every SystemWide pass. The "Default" profile always ships a
            # template NTUSER.DAT on Windows, so it satisfies the syntax for
            # the system-wide entries (drivers/services/etc.) without scoping
            # results to any one real user account.
            default_profile = os.path.join(target_drive, "Users", "Default")
            if os.path.isdir(default_profile):
                cmd.append(default_profile)
        print(f"  [*] Scanning startup entries for: {prof_name}...")
        try:
            # Binary mode: the child writes straight to the fd, so a Python
            # text encoding here would have no effect on its output anyway.
            # stderr is captured (not discarded) so a malformed invocation or
            # other autorunsc CLI error is visible instead of masquerading as
            # an empty/missing result.
            with open(csv_file, "wb") as f:
                result = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, timeout=_env_timeout("IAI_AUTORUNS_TIMEOUT_SECONDS", 120))
            stderr_text = _decode_tool_output(result.stderr or b"").strip()
            if result.returncode != 0:
                detail = f"exit code {result.returncode}" + (f": {stderr_text[-500:]}" if stderr_text else "")
                log_error(f"autorunsc exited with code {result.returncode} for {prof_name}: {stderr_text[-500:]}")
                profile_results[prof_name] = {"status": "failed", "detail": detail}
                continue
            with open(csv_file, "rb") as f:
                content = _decode_tool_output(f.read()).strip()
            if not content:
                detail = "empty output" + (f" (stderr: {stderr_text[-300:]})" if stderr_text else "")
                log_warning(f"autorunsc produced no output for {prof_name}: {detail}")
                profile_results[prof_name] = {"status": "warning", "detail": detail}
                continue
            # Normalize the on-disk file to UTF-8 too: autorunsc may have
            # written UTF-16LE, and downstream consumers (e.g.
            # core/base_agent.py's _read_metadata_dir, which every
            # malware_paths Autoruns agent reads this file through) open
            # metadata files as plain UTF-8 -- without this rewrite they'd
            # silently get mangled text from a UTF-16 source.
            with open(csv_file, "w", encoding="utf-8") as f:
                f.write(content)
            reader = csv.DictReader(io.StringIO(content))
            binaries_extracted = 0
            resolved_drive = os.path.abspath(target_drive)
            for row in reader:
                try:
                    image_path = (row.get("Image Path", "") or "").strip().strip('"')
                    if not image_path or image_path.lower().startswith("file not found"):
                        continue
                    if image_path.startswith("\\\\"):
                        log_warning(f"[SysinternalsAutoruns] Skipping UNC image path: {image_path}")
                        continue
                    if len(image_path) >= 3 and image_path[1:3] == ":\\":
                        candidates = [os.path.join(target_drive, image_path[3:])]
                    elif image_path.lower().startswith("\\systemroot\\"):
                        candidates = [os.path.join(sys_root, image_path[12:])]
                    elif "\\" not in image_path and "/" not in image_path:
                        # Bare module name, no path at all -- AppInit DLLs,
                        # Credential Providers, Winsock LSPs, codecs, etc.
                        # routinely report just the filename because Windows
                        # resolves these via the standard DLL search order
                        # rather than a literal path. Check both of the
                        # locations that search actually uses.
                        candidates = [os.path.join(sys_root, "System32", image_path),
                                      os.path.join(sys_root, "SysWOW64", image_path)]
                    else:
                        candidates = [image_path]
                    for actual_path in candidates:
                        if actual_path.startswith("\\\\"):
                            log_warning(f"[SysinternalsAutoruns] Skipping UNC resolved path: {actual_path}")
                            continue
                        resolved_actual = os.path.abspath(actual_path)
                        try:
                            if os.path.commonpath([resolved_actual, resolved_drive]) != resolved_drive:
                                log_warning(f"[SysinternalsAutoruns] Skipping path outside target drive: {resolved_actual}")
                                continue
                        except ValueError:
                            log_warning(f"[SysinternalsAutoruns] Skipping cross-drive path: {resolved_actual}")
                            continue
                        if os.path.exists(resolved_actual) and os.path.isfile(resolved_actual):
                            dest_file = os.path.join(
                                bin_dest,
                                f"{prof_name}_{_path_disambiguator(resolved_actual)}_{os.path.basename(resolved_actual)}",
                            )
                            if not os.path.exists(dest_file):
                                verify_result = copy_file_verified(resolved_actual, dest_file)
                                record_manifest_entry("SysinternalsAutoruns", resolved_actual, dest_file, verify_result)
                                if verify_result["verified"]:
                                    binaries_extracted += 1
                except Exception as loop_e:
                    log_error(f"Failed to process autorun row in {prof_name}", loop_e)
            log_success(f"Sysinternals extraction finished for {prof_name}")
            profile_results[prof_name] = {"status": "success", "binaries_extracted": binaries_extracted}
        except subprocess.TimeoutExpired:
            log_error(f"Autorunsc timed out for {prof_name}")
            profile_results[prof_name] = {"status": "failed", "detail": "timeout"}
        except Exception as e:
            log_error(f"Failed executing autorunsc on profile {prof_name}", e)
            profile_results[prof_name] = {"status": "failed", "detail": str(e)}
    execution_report["Parsing"]["SysinternalsAutoruns"] = profile_results

# LinkFlags bits used to resolve a .lnk's target -- same [MS-SHLLINK] layout
# as the fuller parser in agents/file_analysis/lnk_container_analysis.py,
# trimmed to just the fields needed here. Duplicated rather than imported:
# that module pulls in core.base_agent/pydantic, which this collector must
# not depend on since it's also frozen standalone into IAI_Collector.exe.
_LNK_HAS_IDLIST, _LNK_HAS_LINKINFO, _LNK_HAS_NAME, _LNK_HAS_RELPATH = 0x1, 0x2, 0x4, 0x8


def _lnk_target_path(data):
    """Resolves a .lnk's target to the local path it points at (LinkInfo's
    LocalBasePath, joined with the CommonPathSuffix when present). Returns
    None for UNC/relative-only targets or anything that isn't a well-formed
    shell link -- those aren't safely resolvable to a single local path."""
    if len(data) < 0x4C or struct.unpack_from("<I", data, 0)[0] != 0x4C:
        return None
    flags = struct.unpack_from("<I", data, 0x14)[0]
    if not (flags & _LNK_HAS_LINKINFO):
        return None
    pos = 0x4C
    if flags & _LNK_HAS_IDLIST:
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    li_size = struct.unpack_from("<I", data, pos)[0]
    li = data[pos:pos + li_size]
    if len(li) < 0x1C:
        return None
    li_flags = struct.unpack_from("<I", li, 8)[0]
    local_off = struct.unpack_from("<I", li, 0x10)[0]
    suffix_off = struct.unpack_from("<I", li, 0x18)[0]
    if not (li_flags & 1 and local_off):
        return None  # network_share (bit 2) or no local path -- not locally resolvable
    local_base_path = li[local_off:].split(b"\x00", 1)[0].decode("latin-1", errors="ignore")
    if suffix_off:
        suffix = li[suffix_off:].split(b"\x00", 1)[0].decode("latin-1", errors="ignore")
        if suffix:
            return local_base_path.rstrip("\\") + "\\" + suffix
    return local_base_path or None


def _collect_resolved_pointer(category, link_path, dest_dir, target, target_drive, counters):
    """Shared tail end of "a collected file points at another file, go
    collect that file too": remaps `target` onto target_drive, checked
    against the drive boundary, and copies+hashes+manifests it into
    dest_dir if it still exists. `counters` is a {"copied","failed","skipped"}
    dict mutated in place so callers can tally across many links."""
    resolved_actual = _remap_pointer_target(target, link_path, target_drive)
    if not resolved_actual:
        return
    resolved_drive = os.path.abspath(target_drive)
    try:
        if os.path.commonpath([resolved_actual, resolved_drive]) != resolved_drive:
            log_warning(f"[{category}] Skipping pointer target outside target drive: {resolved_actual}")
            counters["skipped"] += 1
            return
    except ValueError:
        log_warning(f"[{category}] Skipping cross-drive pointer target: {resolved_actual}")
        counters["skipped"] += 1
        return
    if not os.path.isfile(resolved_actual):
        return
    os.makedirs(dest_dir, exist_ok=True)
    dest_file = os.path.join(dest_dir, f"{_path_disambiguator(resolved_actual)}_{os.path.basename(resolved_actual)}")
    if os.path.exists(dest_file):
        return
    verify_result = copy_file_verified(resolved_actual, dest_file)
    record_manifest_entry(category, resolved_actual, dest_file, verify_result)
    if verify_result["verified"]:
        counters["copied"] += 1
    else:
        counters["failed"] += 1


def extract_lnk_targets(target_drive):
    """Follows every collected .lnk shortcut -- in any category, not just
    Shortcuts (StartupFolders/Desktop entries are shortcuts too) -- to the
    file it points at and collects that file too, the same "follow the
    pointer" treatment extract_sysinternals_autoruns() gives autorun
    entries: a Recent/Desktop/Startup shortcut to a dropped payload
    otherwise yields only the 2KB .lnk, never the payload itself."""
    print("\n[*] Resolving Shortcut (.lnk) targets across all collected categories...")
    counters = {"copied": 0, "failed": 0, "skipped": 0}
    found_any = False
    for category_raw_dir in glob.glob(os.path.join(STAGING_ROOT, "*", "raw")):
        category = os.path.basename(os.path.dirname(category_raw_dir))
        for root, dirs, files in os.walk(category_raw_dir):
            dirs[:] = [d for d in dirs if d != "resolved_targets"]
            for fname in files:
                if not fname.lower().endswith(".lnk"):
                    continue
                full_src = os.path.join(root, fname)
                found_any = True
                try:
                    with open(full_src, "rb") as f:
                        data = f.read()
                    target = _lnk_target_path(data)
                    if not target:
                        continue
                    dest_dir = os.path.join(category_raw_dir, "resolved_targets")
                    _collect_resolved_pointer(category, full_src, dest_dir, target, target_drive, counters)
                except Exception as e:
                    log_error(f"Failed to resolve shortcut target for {full_src}", e)
                    counters["failed"] += 1
    if not found_any:
        execution_report["Parsing"]["ShortcutTargets"] = {"status": "skipped", "detail": "no .lnk files collected"}
        return
    log_success(f"Shortcut target resolution finished: {counters['copied']} target file(s) collected, "
                f"{counters['failed']} failed, {counters['skipped']} skipped.")
    execution_report["Parsing"]["ShortcutTargets"] = {"status": "success", **counters}

_TASK_COMMAND_RE = re.compile(r"<Command>(.*?)</Command>", re.IGNORECASE | re.DOTALL)


def extract_scheduled_task_targets(target_drive):
    """Parses each collected Scheduled Task definition's <Command> (the
    executable Task Scheduler runs) and collects that executable too --
    the same "follow the pointer" treatment as .lnk/autoruns, for Task
    Scheduler's own persistence mechanism (Task XML is itself just another
    file pointing at another file)."""
    print("\n[*] Resolving Scheduled Task command targets...")
    raw_dir = os.path.join(STAGING_ROOT, "ScheduledTasks", "raw")
    if not os.path.isdir(raw_dir):
        execution_report["Parsing"]["ScheduledTaskTargets"] = {"status": "skipped", "detail": "no Scheduled Tasks collected"}
        return
    sys_root = os.path.join(target_drive, "Windows")
    dest_dir = os.path.join(raw_dir, "resolved_targets")
    counters = {"copied": 0, "failed": 0, "skipped": 0}
    found_any = False
    for root, dirs, files in os.walk(raw_dir):
        dirs[:] = [d for d in dirs if d != "resolved_targets"]
        for fname in files:
            full_src = os.path.join(root, fname)
            try:
                with open(full_src, "rb") as f:
                    text = _decode_tool_output(f.read())
            except Exception as e:
                log_error(f"Failed to read scheduled task {full_src}", e)
                continue
            commands = _TASK_COMMAND_RE.findall(text)
            if not commands:
                continue
            found_any = True
            for raw_cmd in commands:
                cmd = raw_cmd.strip().strip('"')
                if not cmd:
                    continue
                expanded = re.sub(r"%SystemRoot%|%windir%", sys_root, cmd, flags=re.IGNORECASE)
                if expanded.lower().startswith("\\systemroot\\"):
                    expanded = os.path.join(sys_root, expanded[12:])
                if len(expanded) < 3 or expanded[1:3] != ":\\":
                    continue  # bare command name / PATH lookup / unexpanded env var -- not safely resolvable
                try:
                    _collect_resolved_pointer("ScheduledTasks", full_src, dest_dir, expanded, target_drive, counters)
                except Exception as e:
                    log_error(f"Failed to resolve scheduled task target for {full_src}", e)
                    counters["failed"] += 1
    if not found_any:
        execution_report["Parsing"]["ScheduledTaskTargets"] = {"status": "skipped", "detail": "no <Command> entries found"}
        return
    log_success(f"Scheduled Task target resolution finished: {counters['copied']} target file(s) collected, "
                f"{counters['failed']} failed, {counters['skipped']} skipped.")
    execution_report["Parsing"]["ScheduledTaskTargets"] = {"status": "success", **counters}

def extract_program_data_list(target_drive):
    print("\n[*] Enumerating ProgramData Directory Structure...")
    prog_data_path = os.path.join(target_drive, "ProgramData")
    meta_dir = os.path.join(STAGING_ROOT, "ProgramDataList", "metadata")
    os.makedirs(meta_dir, exist_ok=True)
    output_file = os.path.join(meta_dir, "installed_programs_list.txt")
    if not os.path.exists(prog_data_path):
        log_warning(f"ProgramData directory not found at {prog_data_path}.")
        return
    try:
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(f"--- Top Level Folders in ProgramData ({datetime.now()}) ---\n")
            for entry in os.scandir(prog_data_path):
                if entry.is_dir():
                    f.write(f"[DIR]  {entry.name}\n")
                elif entry.is_file():
                    f.write(f"[FILE] {entry.name} - Size: {entry.stat().st_size} bytes\n")
        log_success("Generated ProgramData listings manifest.")
    except Exception as e:
        log_error("Failed to generate ProgramData list", e)

def extract_high_risk_appdata_and_public(target_drive):
    """
    Shallow (non-recursive) sweep of each user's AppData\\Local, AppData\\Roaming,
    and the shared Public folder -- the classic top-level dropper locations
    (e.g. %APPDATA%\\update.exe, %LOCALAPPDATA%\\svchost.exe posing as a system
    binary). Only top-level FILES are hash-verified and copied; subdirectories
    are recorded in a manifest but never recursed into, since a full recursive
    copy of AppData\\Local would drag in entire browser profiles/caches --
    unbounded in size and mostly forensic noise for this specific check.
    """
    print("\n[*] Sweeping top-level AppData & Public directories for dropped payloads...")
    category = "CommonMalwarePaths"
    raw_dest = os.path.join(STAGING_ROOT, category, "raw")
    meta_dest = os.path.join(STAGING_ROOT, category, "metadata")
    os.makedirs(raw_dest, exist_ok=True)
    os.makedirs(meta_dest, exist_ok=True)

    manifest = []
    cat_stats = {"files_found": 0, "files_copied": 0, "files_failed": 0, "dirs_noted": 0}

    sweep_targets = [("Public", os.path.join(target_drive, "Users", "Public"))]
    try:
        for user_dir in glob.glob(os.path.join(target_drive, "Users", "*")):
            if not os.path.isdir(user_dir) or os.path.basename(user_dir).lower() == "public":
                continue
            sweep_targets.append(("AppData_Local", os.path.join(user_dir, "AppData", "Local")))
            sweep_targets.append(("AppData_Roaming", os.path.join(user_dir, "AppData", "Roaming")))
    except Exception as e:
        log_error("Failed to enumerate user profiles for AppData/Public sweep", e)

    for label, directory in sweep_targets:
        if not os.path.isdir(directory):
            continue
        try:
            entries = list(os.scandir(directory))
        except Exception as e:
            log_warning(f"Could not enumerate {directory}: {e}")
            continue
        for entry in entries:
            try:
                if entry.is_dir():
                    manifest.append({"location": label, "type": "dir", "name": entry.name, "path": entry.path})
                    cat_stats["dirs_noted"] += 1
                    continue
                if not entry.is_file():
                    continue
                cat_stats["files_found"] += 1
                size = entry.stat().st_size
                manifest_entry = {
                    "location": label, "type": "file", "name": entry.name,
                    "path": entry.path, "size_bytes": size,
                }
                if size > APPDATA_PUBLIC_MAX_FILE_BYTES:
                    manifest_entry["copied"] = False
                    manifest_entry["skip_reason"] = f"exceeds {APPDATA_PUBLIC_MAX_FILE_BYTES}-byte top-level cap"
                    cat_stats["files_failed"] += 1
                else:
                    prefix = _username_prefix(entry.path)
                    dest_file = os.path.join(raw_dest, f"{label}_{prefix}{_path_disambiguator(entry.path)}_{entry.name}")
                    result = copy_file_verified(entry.path, dest_file)
                    record_manifest_entry(category, entry.path, dest_file, result)
                    manifest_entry["copied"] = result["verified"]
                    if result["verified"]:
                        cat_stats["files_copied"] += 1
                    else:
                        cat_stats["files_failed"] += 1
                        manifest_entry["skip_reason"] = result["error"]
                manifest.append(manifest_entry)
            except Exception as e:
                log_error(f"Failed processing entry {getattr(entry, 'path', '?')}", e)

    try:
        with open(os.path.join(meta_dest, "appdata_public_manifest.json"), "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, default=str)
        log_success(
            f"AppData/Public sweep complete: {cat_stats['files_copied']} top-level file(s) staged, "
            f"{cat_stats['dirs_noted']} subdirectory entries noted (not recursed)."
        )
    except Exception as e:
        log_error("Failed to save AppData/Public manifest", e)

    execution_report["Collection"][category] = cat_stats

def extract_mft(target_drive):
    """
    Copy the volume's $MFT (NTFS's own file-record table) so MFTECmd can
    later diff $STANDARD_INFORMATION vs $FILE_NAME timestamps per file --
    the classic timestomping tell. $MFT is an NTFS pseudo-file exposed at
    the volume root; reading it requires FILE_FLAG_BACKUP_SEMANTICS access,
    which in turn requires SeBackupPrivilege (i.e. an administrator). This
    is expected to fail gracefully on a standard user account -- exactly
    like every other privileged artifact in this collector, it's logged as
    a warning and the run continues.
    """
    print("\n[*] Attempting to collect the Master File Table ($MFT)...")
    category = "MFT"
    raw_dest = os.path.join(STAGING_ROOT, category, "raw")
    os.makedirs(raw_dest, exist_ok=True)
    mft_src = os.path.join(target_drive, "$MFT")
    dest_file = os.path.join(raw_dest, "$MFT")

    if not os.path.exists(mft_src):
        log_warning(f"$MFT not accessible at {mft_src} (requires SeBackupPrivilege / administrator).")
        execution_report["Collection"][category] = {"files_found": 0, "files_copied": 0, "files_failed": 1}
        return

    result = copy_file_verified(mft_src, dest_file)
    record_manifest_entry(category, mft_src, dest_file, result)
    execution_report["Collection"][category] = {
        "files_found": 1,
        "files_copied": 1 if result["verified"] else 0,
        "files_failed": 0 if result["verified"] else 1,
    }
    if result["verified"]:
        log_success("Collected and hash-verified $MFT.")
    else:
        log_error(f"Failed to collect $MFT: {result['error']}")

def _is_admin():
    if os.name != "nt":
        return False
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def _is_live_system_drive(target_drive):
    """True only if target_drive is the volume this collector is actually
    booted from right now. reg.exe/wevtutil always act on the CURRENTLY
    RUNNING registry/event-log service -- there is no way to point them at
    an arbitrary attached/offline drive. Collecting a dead disk mounted as,
    say, D:\\ must never go through these live-export helpers, or it would
    silently capture the investigator's own machine's hives/logs instead of
    the target's."""
    sysdrive = os.environ.get("SystemDrive", "C:")
    return os.path.normcase(target_drive.rstrip("\\")) == os.path.normcase(sysdrive.rstrip("\\"))


def _evtx_filename_to_channel(filename):
    """Reverses the filesystem-safe encoding Windows uses for its own
    exported/registered .evtx filenames: "%4" stands in for the "/" that
    can't appear in a path segment (e.g. "Microsoft-Windows-Sysmon%4Operational.evtx"
    -> channel "Microsoft-Windows-Sysmon/Operational"); legacy channels like
    System/Security/Application have no provider prefix and pass through unchanged."""
    name = filename[:-5] if filename.lower().endswith(".evtx") else filename
    return name.replace("%4", "/")


def _record_live_export(category, source_label, dest_file):
    size = os.path.getsize(dest_file)
    digest = compute_file_hash(dest_file)
    record_manifest_entry(category, source_label, dest_file, {
        "src_hash": digest, "dest_hash": digest, "size_bytes": size,
        "verified": True, "error": None,
    })
    return size


def _export_live_registry_hives():
    """System32\\config\\{SYSTEM,SOFTWARE,SAM,SECURITY} and the currently
    logged-on user's own NTUSER.DAT are held open by the OS with an
    exclusive/deny-sharing lock for as long as the system is running -- a
    plain file copy of these essentially never succeeds, admin or not. The
    standard, lock-safe way to get a consistent snapshot of a LIVE system's
    own registry is through the registry API itself (what 'reg.exe save'
    calls), which every real forensic triage guide uses for exactly this
    reason. Only ever called when the target drive is the live boot volume
    -- see _is_live_system_drive()."""
    category = "Registry"
    raw_dest = os.path.join(STAGING_ROOT, category, "raw")
    os.makedirs(raw_dest, exist_ok=True)
    reg_exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "reg.exe")
    if not os.path.isfile(reg_exe):
        log_warning("reg.exe not found -- cannot export live registry hives.")
        return

    targets = [("SYSTEM", "HKLM\\SYSTEM"), ("SOFTWARE", "HKLM\\SOFTWARE"),
               ("SAM", "HKLM\\SAM"), ("SECURITY", "HKLM\\SECURITY")]
    current_user = os.environ.get("USERNAME")
    if current_user:
        # HKCU in this (the collector's own) process maps to the account
        # actually running it, which is exactly the account whose loaded
        # NTUSER.DAT/UsrClass.dat a raw copy can never reach while logged in.
        targets.append((f"{current_user}_NTUSER.DAT", "HKCU"))
        targets.append((f"{current_user}_UsrClass.dat", "HKCU\\Software\\Classes"))

    for out_name, hkey_path in targets:
        dest_file = os.path.join(raw_dest, out_name)
        if os.path.exists(dest_file):
            continue  # a plain file copy already got this one (e.g. another user's unloaded hive)
        tmp_dest = dest_file + ".tmp"
        try:
            try:
                os.remove(tmp_dest)
            except OSError:
                pass
            result = subprocess.run([reg_exe, "save", hkey_path, tmp_dest, "/y"],
                                     capture_output=True, text=True, timeout=_env_timeout("IAI_REG_SAVE_TIMEOUT_SECONDS", 60))
            if result.returncode == 0 and os.path.isfile(tmp_dest) and os.path.getsize(tmp_dest) > 0:
                os.replace(tmp_dest, dest_file)
                size = _record_live_export(category, f"{hkey_path} (live registry export)", dest_file)
                log_success(f"Exported live registry hive -> {out_name} via 'reg.exe save {hkey_path}' ({size} bytes)")
            else:
                detail = (result.stderr or result.stdout or f"exit code {result.returncode}").strip()
                log_warning(f"'reg.exe save {hkey_path}' failed (likely needs Administrator): {detail}")
        except subprocess.TimeoutExpired:
            log_error(f"'reg.exe save {hkey_path}' timed out")
        except OSError as e:
            # Spawning reg.exe itself can be denied (not just the save call
            # failing cleanly) -- this command line is also the classic
            # credential-dumping pattern for SAM/SECURITY/SYSTEM, so AV/EDR
            # behavioral blocking is as likely a cause here as missing privilege.
            log_warning(
                f"'reg.exe save {hkey_path}' could not even start (likely needs Administrator, "
                f"or blocked by endpoint security software): {e}"
            )
        except Exception as e:
            log_error(f"Failed to export live registry hive via 'reg.exe save {hkey_path}'", e)
        finally:
            if os.path.exists(tmp_dest):
                try:
                    os.remove(tmp_dest)
                except OSError:
                    pass


def _export_live_event_logs(log_filenames):
    """.evtx files under System32\\winevt\\Logs are actively written to by
    the Event Log service, which normally denies a plain file copy. wevtutil
    epl ("export log") goes through the Event Log API instead, so it works
    on a live log regardless of locking (Security.evtx still needs
    elevation, same as reading it any other way). Only ever called when the
    target drive is the live boot volume -- see _is_live_system_drive()."""
    category = "Logs"
    raw_dest = os.path.join(STAGING_ROOT, category, "raw")
    os.makedirs(raw_dest, exist_ok=True)
    wevtutil_exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "wevtutil.exe")
    if not os.path.isfile(wevtutil_exe):
        log_warning("wevtutil.exe not found -- cannot export live event logs.")
        return

    for out_name in log_filenames:
        dest_file = os.path.join(raw_dest, out_name)
        if os.path.exists(dest_file):
            continue  # a plain file copy already got this one
        channel = _evtx_filename_to_channel(out_name)
        tmp_dest = dest_file + ".tmp"
        try:
            try:
                os.remove(tmp_dest)
            except OSError:
                pass
            result = subprocess.run([wevtutil_exe, "epl", channel, tmp_dest],
                                     capture_output=True, text=True, timeout=_env_timeout("IAI_WEVTUTIL_TIMEOUT_SECONDS", 120))
            if result.returncode == 0 and os.path.isfile(tmp_dest) and os.path.getsize(tmp_dest) > 0:
                os.replace(tmp_dest, dest_file)
                size = _record_live_export(category, f"{channel} (live wevtutil export)", dest_file)
                log_success(f"Exported live event log -> {out_name} via 'wevtutil epl {channel}' ({size} bytes)")
            else:
                detail = (result.stderr or result.stdout or f"exit code {result.returncode}").strip()
                if "does not exist" in detail.lower() or "RPC_S_SERVER_UNAVAILABLE" in detail:
                    log_warning(f"Event log channel '{channel}' not present on this host -- skipping.")
                else:
                    log_warning(f"'wevtutil epl {channel}' failed (likely needs Administrator): {detail}")
        except subprocess.TimeoutExpired:
            log_error(f"'wevtutil epl {channel}' timed out")
        except OSError as e:
            log_warning(f"'wevtutil epl {channel}' could not even start (likely needs Administrator): {e}")
        except Exception as e:
            log_error(f"Failed to export live event log via 'wevtutil epl {channel}'", e)
        finally:
            if os.path.exists(tmp_dest):
                try:
                    os.remove(tmp_dest)
                except OSError:
                    pass


def extract_live_locked_registry_and_logs(target_drive, artifact_targets):
    """Fills in the files collect_standard_artifacts() structurally cannot
    get on a live system: the OS-locked registry hives and actively-written
    event logs. Raw file copy stays the (correct) primary method for every
    category -- it's the only thing that works at all when target_drive is
    an attached/offline disk rather than the running system, and it already
    succeeds for files that merely needed Administrator to be *listed*
    (Prefetch, Amcache) rather than ones that are exclusively locked."""
    if not _is_live_system_drive(target_drive):
        log_warning(
            f"{target_drive} is not the live boot volume -- skipping reg.exe/wevtutil live export "
            "(those tools only ever read the currently running system's own registry/event logs)."
        )
        return
    if not _is_admin():
        log_warning(
            "Not running as Administrator -- live registry hive (SYSTEM/SOFTWARE/SAM/SECURITY/NTUSER.DAT) "
            "and Security.evtx export will likely fail. Re-run IAI_Collector.exe with 'Run as administrator'."
        )
    print("\n[*] Exporting OS-locked registry hives & event logs via reg.exe / wevtutil (live system only)...")
    _export_live_registry_hives()
    log_filenames = [os.path.basename(p) for p in artifact_targets.get("Logs", [])]
    if log_filenames:
        _export_live_event_logs(log_filenames)


def check_volume_shadow_copies(target_drive):
    print("\n[*] Auditing Volume Shadow Copies (VSS)...")
    drive_letter = target_drive.strip("\\")
    # Defense-in-depth: never trust the caller -- only a bare drive letter
    # (e.g. "D:") may be passed to vssadmin.
    if not re.fullmatch(r"[A-Za-z]:", drive_letter):
        log_error(f"Invalid drive letter {drive_letter!r} for VSS query; skipping VSS check.")
        execution_report["Parsing"]["VSS_Shadows"] = {"status": "failed", "detail": "invalid drive letter"}
        return
    meta_dir = os.path.join(STAGING_ROOT, "VSS_Shadows", "metadata")
    os.makedirs(meta_dir, exist_ok=True)
    output_file = os.path.join(meta_dir, "vss_shadow_list.txt")
    vssadmin_exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "vssadmin.exe")
    try:
        result = subprocess.run([vssadmin_exe, "list", "shadows", f"/for={drive_letter}"],
                                 capture_output=True, text=True, timeout=30)
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(result.stdout or "")
            if result.stderr:
                f.write("\n--- Errors Reported ---\n" + result.stderr)
        if result.returncode != 0:
            log_warning(f"vssadmin exited with code {result.returncode} for {drive_letter} -- see {output_file}")
            execution_report["Parsing"]["VSS_Shadows"] = {
                "status": "warning", "detail": f"vssadmin exit code {result.returncode}", "output": output_file
            }
        else:
            log_success("Staged VSS query information.")
            execution_report["Parsing"]["VSS_Shadows"] = {"status": "success", "output": output_file}
    except Exception as e:
        log_error("Failed to query VSS copies", e)
        execution_report["Parsing"]["VSS_Shadows"] = {"status": "failed", "detail": str(e)}

def scan_for_alternate_data_streams(target_drive):
    print("\n[*] Scanning for Alternate Data Streams (ADS) in Temp and Downloads...")
    meta_dir = os.path.join(STAGING_ROOT, "AlternateDataStreams", "metadata")
    os.makedirs(meta_dir, exist_ok=True)
    output_file = os.path.join(meta_dir, "ads_scan_results.txt")
    target_dirs = [
        os.path.join(target_drive, "Users", "*", "Downloads"),
        os.path.join(target_drive, "Windows", "Temp")
    ]
    from ctypes import wintypes
    kernel32 = ctypes.windll.kernel32
    # Declare HANDLE-returning/accepting signatures explicitly: ctypes'
    # default c_int restype would truncate a 64-bit HANDLE to 32 bits.
    kernel32.FindFirstStreamW.restype = wintypes.HANDLE
    kernel32.FindFirstStreamW.argtypes = [wintypes.LPCWSTR, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    kernel32.FindNextStreamW.restype = wintypes.BOOL
    kernel32.FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    kernel32.FindClose.restype = wintypes.BOOL
    kernel32.FindClose.argtypes = [wintypes.HANDLE]
    # With restype=HANDLE (c_void_p) the result is an unsigned int or None,
    # so INVALID_HANDLE_VALUE must be compared in its pointer-sized form.
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    walk_onerror = _make_walk_onerror("AlternateDataStreams")

    class WIN32_FIND_STREAM_DATA(ctypes.Structure):
        _fields_ = [("StreamSize", ctypes.c_longlong), ("cStreamName", ctypes.c_wchar * 296)]

    try:
        with open(output_file, "w", encoding="utf-8") as out_f:
            out_f.write("--- ALTERNATE DATA STREAM SCAN REPORT ---\n\n")
            for path_pattern in target_dirs:
                for directory in glob.glob(path_pattern):
                    if _is_reparse_or_symlink(directory):
                        continue
                    for root, dirs, files in os.walk(directory, onerror=walk_onerror):
                        dirs[:] = [d for d in dirs if not _is_reparse_or_symlink(os.path.join(root, d))]
                        for file in files:
                            full_path = os.path.join(root, file)
                            if _is_reparse_or_symlink(full_path):
                                continue
                            find_data = WIN32_FIND_STREAM_DATA()
                            handle = kernel32.FindFirstStreamW(full_path, 0, ctypes.byref(find_data), 0)
                            if handle and handle != INVALID_HANDLE_VALUE:
                                try:
                                    while True:
                                        stream_name = find_data.cStreamName
                                        if stream_name and stream_name != "::$DATA":
                                            out_f.write(
                                                f"File: {full_path}\n  -> Stream Detected: {stream_name} "
                                                f"(Size: {find_data.StreamSize} bytes)\n\n"
                                            )
                                        if not kernel32.FindNextStreamW(handle, ctypes.byref(find_data)):
                                            break
                                finally:
                                    kernel32.FindClose(handle)
        log_success("ADS scan finished successfully.")
    except Exception as e:
        log_error("Failed during ADS scan", e)

def run_tool_parser(tool_name, tool_exe, raw_target, meta_dir, arg_tokens):
    tool_path = _resolve_tool_path(tool_exe)
    if not os.path.exists(tool_path):
        detail = f"{tool_exe} not found in tools directory"
        log_warning(f"Skipping {tool_name}: {detail}")
        execution_report["Parsing"][tool_name] = {"status": "skipped", "detail": detail}
        return
    if not _verify_tool_integrity(tool_path):
        execution_report["Parsing"][tool_name] = {"status": "failed", "detail": "tool integrity check failed"}
        return
    raw_exists = os.path.exists(raw_target)
    raw_has_content = raw_exists and (os.path.isfile(raw_target) or bool(os.listdir(raw_target)))
    if not raw_has_content:
        detail = "No raw data found to parse (source missing or empty)"
        log_warning(f"Skipping {tool_name}: {detail}")
        execution_report["Parsing"][tool_name] = {"status": "skipped", "detail": detail}
        return
    os.makedirs(meta_dir, exist_ok=True)
    cmd = [tool_path] + [tok.format(raw=raw_target, meta=meta_dir) for tok in arg_tokens]
    log_file = os.path.join(meta_dir, f"_{tool_name}_parser_log.txt")

    def _snapshot_mtimes():
        snap = {}
        for f in os.listdir(meta_dir):
            fp = os.path.join(meta_dir, f)
            try:
                if os.path.isfile(fp):
                    snap[f] = os.stat(fp).st_mtime_ns
            except OSError:
                pass
        return snap

    try:
        # Snapshot pre-existing files so stale output from a previous run in
        # the same meta_dir isn't mistaken for output produced by this run.
        pre_run = _snapshot_mtimes()
        print(f"  [*] Parsing {tool_name} ({tool_exe})...")
        with open(log_file, "w", encoding="utf-8", errors="ignore") as lf:
            result = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT, timeout=_env_timeout("IAI_EZ_TOOL_PARSE_TIMEOUT_SECONDS", 300))
        post_run = _snapshot_mtimes()
        produced_output = any(
            (f not in pre_run or pre_run[f] != mtime) and os.path.getsize(os.path.join(meta_dir, f)) > 0
            for f, mtime in post_run.items() if f != os.path.basename(log_file)
        )
        if result.returncode == 0 and produced_output:
            log_success(f"Successfully parsed {tool_name}")
            execution_report["Parsing"][tool_name] = {"status": "success", "log": log_file}
        elif result.returncode == 0 and not produced_output:
            log_warning(f"{tool_name} ran (exit 0) but produced no output -- see {log_file}")
            execution_report["Parsing"][tool_name] = {"status": "warning", "detail": "No output produced", "log": log_file}
        else:
            log_error(f"{tool_name} exited with code {result.returncode} -- see {log_file}")
            execution_report["Parsing"][tool_name] = {"status": "failed", "detail": f"Exit code {result.returncode}", "log": log_file}
    except subprocess.TimeoutExpired:
        log_error(f"Timeout occurred while parsing {tool_name}")
        execution_report["Parsing"][tool_name] = {"status": "failed", "detail": "Timeout"}
    except Exception as e:
        log_error(f"Failed to parse {tool_name}", e)
        execution_report["Parsing"][tool_name] = {"status": "failed", "detail": str(e)}

def run_parsing_automation(scope="ALL"):
    print("\n[+] Initiating Tool Parsers on Extracted Evidence...")
    is_file_scope = scope.upper() == "FILE"
    is_memory_scope = scope.upper() == "MEMORY"

    if is_memory_scope:
        log_success("Memory Analysis scope: skipping parsing automation.")
        return

    run_tool_parser("Prefetch", "PECmd.exe",
        os.path.join(STAGING_ROOT, "Prefetch", "raw"),
        os.path.join(STAGING_ROOT, "Prefetch", "metadata"),
        ["-d", "{raw}", "--csv", "{meta}", "-q"])
    if not is_file_scope:
        run_tool_parser("Amcache", "AmcacheParser.exe",
            os.path.join(STAGING_ROOT, "Amcache", "raw", "Amcache.hve"),
            os.path.join(STAGING_ROOT, "Amcache", "metadata"),
            ["-f", "{raw}", "--csv", "{meta}", "-q"])
        run_tool_parser("Shimcache", "AppCompatCacheParser.exe",
            os.path.join(STAGING_ROOT, "Registry", "raw", "SYSTEM"),
            os.path.join(STAGING_ROOT, "Registry", "metadata"),
            ["-f", "{raw}", "--csv", "{meta}", "-q"])
        run_tool_parser("MFT", "MFTECmd.exe",
            os.path.join(STAGING_ROOT, "MFT", "raw", "$MFT"),
            os.path.join(STAGING_ROOT, "MFT", "metadata"),
            ["-f", "{raw}", "--csv", "{meta}", "--csvf", "mft_output.csv"])
        run_tool_parser("Windows Event Logs", "EvtxECmd.exe",
            os.path.join(STAGING_ROOT, "Logs", "raw"),
            os.path.join(STAGING_ROOT, "Logs", "metadata"),
            ["-d", "{raw}", "--csv", "{meta}", "-q"])
        rip_tool = _resolve_tool_path("rip.exe")
        registry_raw = os.path.join(STAGING_ROOT, "Registry", "raw")
        reg_meta = os.path.join(STAGING_ROOT, "Registry", "metadata")
        if not os.path.exists(rip_tool):
            log_warning("Skipping RegRipper: rip.exe not found.")
            execution_report["Parsing"]["RegRipper"] = {"status": "skipped", "detail": "rip.exe not found"}
        elif not _verify_tool_integrity(rip_tool):
            execution_report["Parsing"]["RegRipper"] = {"status": "failed", "detail": "tool integrity check failed"}
        elif not os.path.exists(registry_raw) or not os.listdir(registry_raw):
            log_warning("Skipping RegRipper: no registry hives collected.")
            execution_report["Parsing"]["RegRipper"] = {"status": "skipped", "detail": "no hives collected"}
        else:
            os.makedirs(reg_meta, exist_ok=True)
            rip_results = {}
            for file in os.listdir(registry_raw):
                if "NTUSER" in file.upper():
                    print(f"  [*] Extracting WordWheelQuery from {file} (RegRipper)...")
                    out_txt = os.path.join(reg_meta, f"{file}_parsed_history.txt")
                    try:
                        with open(out_txt, "w", encoding="utf-8", errors="ignore") as out:
                            result = subprocess.run(
                                [rip_tool, "-r", os.path.join(registry_raw, file), "-p", "wordwheelquery"],
                                stdout=out, stderr=subprocess.STDOUT, timeout=_env_timeout("IAI_REGRIPPER_TIMEOUT_SECONDS", 60))
                        ok = result.returncode == 0 and os.path.getsize(out_txt) > 0
                        rip_results[file] = {"status": "success" if ok else "warning", "detail": "empty output" if not ok else "OK"}
                    except subprocess.TimeoutExpired:
                        rip_results[file] = {"status": "failed", "detail": "timeout"}
                        log_error(f"RegRipper timed out on {file}")
                    except Exception as e:
                        rip_results[file] = {"status": "failed", "detail": str(e)}
                        log_error(f"Failed running RegRipper on {file}", e)
            if rip_results:
                log_success("Finished running RegRipper plugins.")
            execution_report["Parsing"]["RegRipper"] = rip_results

def print_execution_report():
    print("\n" + "=" * 70)
    print("                     FORENSIC EXECUTION REPORT                      ")
    print("=" * 70)
    print("\n--- RAW COLLECTION (per category) ---")
    if execution_report["Collection"]:
        for category, stats in execution_report["Collection"].items():
            print(f"  [{category}] found={stats['files_found']} copied={stats['files_copied']} failed={stats['files_failed']}")
            for pattern, pstat in stats.get("patterns", {}).items():
                if pstat.get("matched_entries", pstat.get("matched", 0)) == 0:
                    print(f"      ! no matches: {pattern}")
                elif pstat.get("files_failed", 0) > 0:
                    print(f"      ! partial failures ({pstat['files_failed']}): {pattern}")
    else:
        print("  (no categories were collected)")
    print("\n--- METADATA PARSING (per tool) ---")
    if execution_report["Parsing"]:
        for tool, result in execution_report["Parsing"].items():
            if isinstance(result, dict) and "status" in result:
                print(f"  [{tool}] status={result['status']}  detail={result.get('detail', '')}")
            else:
                print(f"  [{tool}]")
                for sub, sub_result in result.items():
                    print(f"      - {sub}: {sub_result.get('status')} {sub_result.get('detail', '')}")
    else:
        print("  (no parsing tools were run)")
    hv = execution_report["HashVerification"]
    print("\n--- HASH VERIFICATION (before/after every copy) ---")
    print(f"  algorithm={hv['algorithm']}  total_files={hv['total_files']}  verified={hv['verified']}  mismatched={hv['mismatched']}  hash_errors={hv['hash_errors']}")
    if hv["failures"]:
        print(f"  ! {len(hv['failures'])} file(s) FAILED verification:")
        for fail in hv["failures"]:
            print(f"      - [{fail['category']}] {fail['source_path']} -> {fail['error']}")
    else:
        print("  All copied files verified successfully.")
    gen = execution_report["General"]
    print(f"\n[+] GENERAL SUCCESSES: {len(gen['Successes'])}")
    print(f"[*] GENERAL WARNINGS: {len(gen['Warnings_Skipped'])}")
    for msg in gen["Warnings_Skipped"]:
        print(f"    - {msg}")
    print(f"[-] GENERAL ERRORS: {len(gen['Errors'])}")
    for msg in gen["Errors"]:
        print(f"    - {msg}")
    print("=" * 70)
    print(f"Report complete. Data staged at: {STAGING_ROOT}")

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def _sanitize_csv_cell(value):
    if isinstance(value, str) and (
        value.startswith(_CSV_FORMULA_PREFIXES)
        or value.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + value
    return value


def save_hash_manifest():
    if not hash_manifest_entries:
        return
    manifest_path = os.path.join(STAGING_ROOT, "hash_manifest.csv")
    try:
        os.makedirs(STAGING_ROOT, exist_ok=True)
        fieldnames = ["timestamp", "category", "source_path", "dest_path", "algorithm",
                      "source_hash", "dest_hash", "size_bytes", "verified", "error"]
        with open(manifest_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for entry in hash_manifest_entries:
                writer.writerow({k: _sanitize_csv_cell(v) for k, v in entry.items()})
        print(f"[+] Hash manifest ({len(hash_manifest_entries)} files) saved to: {manifest_path}")
    except Exception as e:
        print(f"[-] Failed to save hash manifest: {e}")

def save_json_report():
    try:
        os.makedirs(STAGING_ROOT, exist_ok=True)
        report_path = os.path.join(STAGING_ROOT, "execution_report.json")
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(execution_report, f, indent=2, default=str)
        print(f"\n[+] Full JSON report saved to: {report_path}")
    except Exception as e:
        print(f"[-] Failed to save JSON report: {e}")

def _load_prior_state_for_resume(staging_root):
    """A resumed run must not silently lose the hash-verification record and
    collection stats for categories collected *before* the stop -- both
    execution_report.json and hash_manifest.csv are overwritten (not
    appended) on every save, so without this, resuming would collect the
    remaining categories fine but the final report/manifest would only ever
    show this run's partial slice, even though every previously-collected
    file is still safely on disk."""
    report_path = os.path.join(staging_root, "execution_report.json")
    if os.path.isfile(report_path):
        try:
            with open(report_path, "r", encoding="utf-8") as f:
                prior = json.load(f)
            execution_report["Collection"] = prior.get("Collection", {})
            execution_report["Parsing"] = prior.get("Parsing", {})
            prior_hv = prior.get("HashVerification", {})
            execution_report["HashVerification"]["total_files"] = prior_hv.get("total_files", 0)
            execution_report["HashVerification"]["verified"] = prior_hv.get("verified", 0)
            execution_report["HashVerification"]["mismatched"] = prior_hv.get("mismatched", 0)
            execution_report["HashVerification"]["hash_errors"] = prior_hv.get("hash_errors", 0)
            execution_report["HashVerification"]["failures"] = prior_hv.get("failures", [])
            execution_report["General"] = prior.get(
                "General", {"Successes": [], "Warnings_Skipped": [], "Errors": []}
            )
        except Exception as e:
            log_warning(f"Could not load prior execution_report.json for resume ({e}) -- stats restart from this run only.")

    manifest_path = os.path.join(staging_root, "hash_manifest.csv")
    if os.path.isfile(manifest_path):
        try:
            with open(manifest_path, "r", newline="", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    row["size_bytes"] = int(row["size_bytes"]) if row.get("size_bytes") else None
                    row["verified"] = row.get("verified") in ("True", "true", "1")
                    hash_manifest_entries.append(row)
        except Exception as e:
            log_warning(f"Could not load prior hash_manifest.csv for resume ({e}).")


def run_folder_collection(folder_path: str, staging_root: str) -> dict:
    """
    Ingest a single arbitrary folder for File / Malware analysis, instead of
    sweeping an entire drive. `folder_path` can be nested arbitrarily deep
    on any drive (e.g. "D:\\Cases\\test\\suspect_files") -- unlike
    run_collection(), it is not assumed to be a drive root, so none of the
    Windows-specific artifact categories (registry hives, $MFT, VSS, etc.)
    apply here; every file underneath it is simply hashed, copied, and
    queued into ProgramDataList for the File Analysis pipeline to pick up.

    Args:
        folder_path: Absolute path to the folder to ingest.
        staging_root: Absolute path to the staging directory.

    Returns:
        The execution_report dict with collection results.
    """
    global STAGING_ROOT
    STAGING_ROOT = staging_root
    os.makedirs(STAGING_ROOT, exist_ok=True)

    execution_report["Collection"] = {}
    execution_report["Parsing"] = {}
    execution_report["HashVerification"] = {
        "algorithm": HASH_ALGORITHM, "total_files": 0, "verified": 0,
        "mismatched": 0, "hash_errors": 0, "failures": []
    }
    execution_report["General"] = {"Successes": [], "Warnings_Skipped": [], "Errors": []}
    hash_manifest_entries.clear()

    category = "ProgramDataList"
    setup_staging_env([category])

    if not os.path.isdir(folder_path):
        log_error(f"Target folder not found or inaccessible: {folder_path}")
        execution_report["Collection"][category] = {"files_found": 0, "files_copied": 0, "files_failed": 0}
    else:
        print(f"\n[+] Ingesting folder: {folder_path}...")
        raw_dest = os.path.join(STAGING_ROOT, category, "raw")
        copied, failed = copy_matched_path(folder_path, raw_dest, category)
        execution_report["Collection"][category] = {
            "files_found": copied + failed, "files_copied": copied, "files_failed": failed
        }
        log_success(f"Folder ingestion complete: {copied} file(s) verified, {failed} failed.")

    print_execution_report()
    save_json_report()
    save_hash_manifest()

    execution_report["stopped_by_user"] = False
    return dict(execution_report)


def _get_system_ram_bytes() -> int:
    """Return total physical RAM in bytes on Windows (0 if unavailable)."""
    if os.name != "nt":
        return 0
    try:
        import ctypes

        class _MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        st = _MEMORYSTATUSEX()
        st.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
            return int(st.ullTotalPhys)
    except Exception:
        pass
    return 0


def _locate_memory_dumper():
    """Locate a Microsoft-signed Windows RAM acquisition tool in priority order:
    WinPmem -> Comae DumpIt -> Magnet RAM Capture -> Belkasoft RAM Capturer.
    Searches next to the executable (USB/field kit), sys._MEIPASS, tools/, and PATH."""
    search_dirs = []
    if getattr(sys, "frozen", False):
        search_dirs.append(os.path.dirname(os.path.abspath(sys.executable)))
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            search_dirs.append(meipass)
            search_dirs.append(os.path.join(meipass, "tools"))
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    search_dirs.extend([
        os.path.join(repo_root, "tools"),
        os.getcwd(),
    ])
    candidates = [
        ("winpmem", ["winpmem_mini_x64_rc2.exe", "winpmem_mini_x64.exe", "winpmem_x64.exe", "winpmem.exe"]),
        ("dumpit", ["DumpIt.exe", "dumpit.exe"]),
        ("magnet", ["MagnetRAMCapture.exe", "MRCv120.exe", "MRC.exe"]),
        ("belkasoft", ["RamCapture64.exe", "RamCapture.exe"]),
    ]
    for kind, names in candidates:
        for d in search_dirs:
            if not d or not os.path.isdir(d):
                continue
            for n in names:
                p = os.path.join(d, n)
                if os.path.isfile(p):
                    return kind, p
        for n in names:
            found = shutil.which(n)
            if found:
                return kind, found
    return None, None


def collect_memory_dump(target_drive: str):
    """Order-of-Volatility FIRST step: acquire live physical RAM into
    MemoryDumps/raw/<HOST>_<TIMESTAMP>.raw using an available signed Windows
    acquisition binary (WinPmem / DumpIt / Magnet RAM Capture / Belkasoft),
    and also collect any existing Windows crash dumps (MEMORY.DMP / Minidump)."""
    print("\n[*] [Order of Volatility -- Step 1] Memory Acquisition...")
    raw_dir = os.path.join(STAGING_ROOT, "MemoryDumps", "raw")
    meta_dir = os.path.join(STAGING_ROOT, "MemoryDumps", "metadata")
    os.makedirs(raw_dir, exist_ok=True)
    os.makedirs(meta_dir, exist_ok=True)

    meta_record = {
        "timestamp_utc": datetime.now().isoformat(),
        "live_ram_captured": False,
        "tool": None,
        "output_file": None,
        "size_bytes": 0,
        "crash_dumps_copied": [],
        "notes": [],
    }

    # 1. Live physical RAM acquisition (Windows + Administrator required)
    if os.name == "nt":
        is_adm = False
        try:
            import ctypes
            is_adm = ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            pass

        kind, tool_path = _locate_memory_dumper()
        if not kind:
            msg = (
                "No signed RAM acquisition binary found (winpmem_mini_x64_rc2.exe / DumpIt.exe / "
                "MagnetRAMCapture.exe / RamCapture64.exe). Place winpmem_mini_x64_rc2.exe next to "
                "IAI_Collector.exe or in tools/ to capture live physical RAM."
            )
            log_warning(msg)
            meta_record["notes"].append(msg)
        elif not is_adm:
            msg = f"Found {os.path.basename(tool_path)}, but Administrator privileges are required to acquire live RAM."
            log_warning(msg)
            meta_record["notes"].append(msg)
        else:
            total_ram = _get_system_ram_bytes()
            free_bytes = shutil.disk_usage(STAGING_ROOT).free
            required_bytes = total_ram + (1024 * 1024 * 1024)  # RAM + 1 GB headroom
            if total_ram > 0 and free_bytes < required_bytes:
                ram_gb = total_ram / (1024 ** 3)
                free_gb = free_bytes / (1024 ** 3)
                msg = (
                    f"Insufficient free disk space on output drive ({free_gb:.1f} GB free, need ~{ram_gb + 1.0:.1f} GB "
                    f"for {ram_gb:.1f} GB RAM). Run IAI_Collector.exe from an external USB/drive with enough free space."
                )
                log_warning(msg)
                meta_record["notes"].append(msg)
            else:
                host = re.sub(r"[^A-Za-z0-9_-]", "_", os.environ.get("COMPUTERNAME", "host"))
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                out_raw = os.path.join(raw_dir, f"{host}_{ts}.raw")
                if kind == "winpmem":
                    cmd = [tool_path, out_raw]
                elif kind == "dumpit":
                    cmd = [tool_path, "/Q", "/O", out_raw]
                elif kind == "magnet":
                    cmd = [tool_path, "/accepteula", "/go", out_raw]
                else:
                    cmd = [tool_path, out_raw]

                print(f"[*] Acquiring live physical RAM using {os.path.basename(tool_path)} -> {out_raw}")
                print("    (This may take several minutes depending on RAM size and USB/disk speed...)")
                try:
                    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=_env_timeout("IAI_RAM_ACQUISITION_TIMEOUT_SECONDS", 3600))
                    if res.returncode == 0 and os.path.isfile(out_raw) and os.path.getsize(out_raw) > 0:
                        sz = os.path.getsize(out_raw)
                        meta_record["live_ram_captured"] = True
                        meta_record["tool"] = os.path.basename(tool_path)
                        meta_record["output_file"] = os.path.basename(out_raw)
                        meta_record["size_bytes"] = sz
                        log_success(f"Captured live physical RAM: {os.path.basename(out_raw)} ({sz / (1024**3):.2f} GB)")
                        try:
                            digest = compute_sha256(out_raw)
                            hash_manifest_entries.append({
                                "category": "MemoryDumps",
                                "source_path": r"\\.\PhysicalMemory",
                                "dest_path": os.path.relpath(out_raw, STAGING_ROOT),
                                "size_bytes": sz,
                                "sha256": digest,
                                "status": "acquired",
                                "error": "",
                            })
                        except Exception:
                            pass
                    else:
                        tail = (res.stdout or "").strip()[-300:]
                        msg = f"{os.path.basename(tool_path)} failed (rc={res.returncode}): {tail}"
                        log_warning(msg)
                        meta_record["notes"].append(msg)
                except Exception as e:
                    msg = f"Live RAM acquisition error: {e}"
                    log_error(msg, e)
                    meta_record["notes"].append(msg)

    # 2. Also collect existing Windows kernel crash dumps (MEMORY.DMP & Minidump)
    try:
        win_dir = os.path.join(target_drive, "Windows")
        crash_candidates = [os.path.join(win_dir, "MEMORY.DMP")]
        minidump_dir = os.path.join(win_dir, "Minidump")
        if os.path.isdir(minidump_dir) and not _is_reparse_or_symlink(minidump_dir):
            for fname in os.listdir(minidump_dir):
                if fname.lower().endswith(".dmp"):
                    crash_candidates.append(os.path.join(minidump_dir, fname))
        for src in crash_candidates:
            if not os.path.isfile(src) or _is_reparse_or_symlink(src):
                continue
            sz = os.path.getsize(src)
            if shutil.disk_usage(STAGING_ROOT).free < sz + (512 * 1024 * 1024):
                log_warning(f"Skipping crash dump {src} (insufficient free disk space).")
                continue
            dst = os.path.join(raw_dir, os.path.basename(src))
            shutil.copy2(src, dst)
            meta_record["crash_dumps_copied"].append(os.path.basename(dst))
            log_success(f"Collected Windows crash dump: {os.path.basename(dst)} ({sz / (1024**2):.1f} MB)")
    except Exception as e:
        log_warning(f"Crash dump sweep warning: {e}")

    try:
        with open(os.path.join(meta_dir, "memory_acquisition.json"), "w", encoding="utf-8") as mf:
            json.dump(meta_record, mf, indent=2)
    except Exception:
        pass


def run_collection(target_drive: str, staging_root: str, config_path: str = None, scope: str = "ALL", collect_memory: bool = True) -> dict:
    """
    Run the full evidence collection pipeline programmatically.

    Args:
        target_drive: Drive letter with trailing backslash, e.g. "D:\\"
        staging_root: Absolute path to the staging directory
        config_path: Optional path to collector_paths.json
        scope: Collection scope - "ALL", "WINDOWS", "FILE", or "MEMORY"

    Returns:
        The execution_report dict with collection results
    """
    target_drive = (target_drive or "").strip()
    if not re.fullmatch(r"[A-Za-z]:\\?", target_drive):
        raise ValueError(f"Invalid target drive: {target_drive!r} (expected e.g. 'C:' or 'D:\\')")
    if not target_drive.endswith("\\"):
        target_drive += "\\"

    global STAGING_ROOT, TARGET_DRIVE
    STAGING_ROOT = staging_root
    TARGET_DRIVE = target_drive
    os.makedirs(STAGING_ROOT, exist_ok=True)

    # A resumed run (collection_progress.json already exists here from a
    # previous stop) must not wipe the hash-verification record and stats
    # for whatever was already collected -- see _load_prior_state_for_resume.
    # A genuinely fresh run starts every counter blank, as before.
    is_resume = os.path.isfile(_progress_path(STAGING_ROOT))
    execution_report["Collection"] = {}
    execution_report["Parsing"] = {}
    execution_report["HashVerification"] = {
        "algorithm": HASH_ALGORITHM, "total_files": 0, "verified": 0,
        "mismatched": 0, "hash_errors": 0, "failures": []
    }
    execution_report["General"] = {"Successes": [], "Warnings_Skipped": [], "Errors": []}
    hash_manifest_entries.clear()
    if is_resume:
        _load_prior_state_for_resume(STAGING_ROOT)  # re-seeds the dicts/list just cleared above

    progress = load_progress(STAGING_ROOT, target_drive, scope)
    # A stop flag only makes sense for *this specific run in progress* -- if
    # one is somehow already sitting here when we start (a stale leftover),
    # clear it so this fresh invocation doesn't halt before doing anything.
    clear_stop_flag(STAGING_ROOT)

    is_file_scope = scope.upper() in ("FILE",)
    is_memory_scope = scope.upper() in ("MEMORY",)
    is_memory_or_file = is_file_scope or is_memory_scope

    resolved_config = resolve_config_path(config_path)
    all_artifact_targets = load_artifact_targets(resolved_config)

    # Filter artifact categories by scope
    if is_file_scope:
        artifact_targets = {k: v for k, v in all_artifact_targets.items() if k in FILE_CATEGORIES}
    else:
        artifact_targets = all_artifact_targets

    if is_memory_scope:
        all_categories = ["MemoryDumps"]
    else:
        all_categories = list(artifact_targets.keys())
        if not is_file_scope:
            all_categories += EXTRA_CATEGORIES
    setup_staging_env(all_categories)

    # Each step below only runs if nothing has requested a stop yet, and
    # each one that actually runs checks for a stop request immediately
    # before starting -- see _run_step_once()/collect_standard_artifacts()'s
    # own docstrings for exactly what granularity that gives. `stopped`
    # short-circuits every remaining step the moment any one of them halts.
    stopped = False
    try:
        # Order of Volatility: acquire live RAM FIRST before touching disk artifacts
        if collect_memory and scope.upper() in ("ALL", "MEMORY"):
            stopped = not _run_step_once(progress, "memory_dump", collect_memory_dump, target_drive)

        if is_memory_scope:
            if not stopped:
                log_success("Memory Analysis scope complete. Memory dumps staged under MemoryDumps/raw.")
        else:
            if not stopped and artifact_targets:
                if not collect_standard_artifacts(target_drive, artifact_targets, progress=progress):
                    stopped = True
            elif not stopped:
                log_warning("No artifact targets loaded -- skipping standard artifact collection entirely.")

            if not stopped and artifact_targets:
                stopped = not _run_step_once(progress, "lnk_targets", extract_lnk_targets, target_drive)
            if not stopped and artifact_targets:
                stopped = not _run_step_once(progress, "scheduled_task_targets", extract_scheduled_task_targets, target_drive)

            if not stopped and not is_memory_or_file:
                stopped = not _run_step_once(
                    progress, "live_registry_and_logs_export",
                    extract_live_locked_registry_and_logs, target_drive, artifact_targets
                )

            if not stopped and not is_memory_or_file:
                stopped = not _run_step_once(progress, "autoruns", extract_sysinternals_autoruns, target_drive)

            if not stopped:
                stopped = not _run_step_once(progress, "program_data_list", extract_program_data_list, target_drive)
            if not stopped:
                stopped = not _run_step_once(
                    progress, "appdata_public_sweep", extract_high_risk_appdata_and_public, target_drive
                )

            if not stopped and not is_memory_or_file:
                stopped = not _run_step_once(progress, "vss_shadows", check_volume_shadow_copies, target_drive)
                if not stopped:
                    stopped = not _run_step_once(progress, "mft", extract_mft, target_drive)

            if not stopped:
                stopped = not _run_step_once(progress, "ads_scan", scan_for_alternate_data_streams, target_drive)

            if not stopped:
                stopped = not _run_step_once(progress, "parsing_automation", run_parsing_automation, scope=scope)

        progress["stopped"] = stopped
        save_progress(STAGING_ROOT, progress)
        if stopped:
            log_warning(
                "Collection halted by analyst stop request -- progress saved. "
                "Re-run with the same --staging directory (or click Continue Collecting) to pick up where this left off."
            )
    except KeyboardInterrupt:
        log_error("Execution manually aborted by user (KeyboardInterrupt).")
    except Exception as fatal_e:
        log_error("A FATAL unhandled exception occurred in the main loop", fatal_e)
    finally:
        print_execution_report()
        save_json_report()
        save_hash_manifest()

    execution_report["stopped_by_user"] = stopped
    return dict(execution_report)


def main(argv=None):
    global STAGING_ROOT
    # Force line-buffered UTF-8 stdout/stderr so live logs stream line-by-line
    # immediately when invoked from IAI_Server.exe --run-collector over a pipe.
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
            except Exception:
                pass
    parser = argparse.ArgumentParser(description="IAI Forensic Collection Engine")
    parser.add_argument("--drive", help="Target drive letter (e.g. D:). Omit for interactive selection.")
    parser.add_argument("--folder", help="Ingest a single arbitrary folder (any depth, any drive) instead of a whole drive. Takes precedence over --drive.")
    parser.add_argument("--staging", help="Staging directory path. Auto-generated if omitted.")
    parser.add_argument("--config", help="Path to collector_paths.json config file.")
    parser.add_argument("--scope", choices=["ALL", "WINDOWS", "FILE", "MEMORY"], default="ALL",
                        help="Collection scope filter (default: ALL)")
    parser.add_argument("--no-memory", action="store_true",
                        help="Skip live RAM / crash dump acquisition")
    args = parser.parse_args(argv)

    print("=====================================================")
    print("      FORENSIC COLLECTION ENGINE v5.0                ")
    print("=====================================================")

    if args.staging:
        STAGING_ROOT = args.staging

    if args.folder:
        run_folder_collection(folder_path=args.folder, staging_root=STAGING_ROOT)
    else:
        target_disk = args.drive if args.drive else select_drive()
        run_collection(
            target_drive=target_disk,
            staging_root=STAGING_ROOT,
            config_path=args.config,
            scope=args.scope,
            collect_memory=not args.no_memory,
        )


if __name__ == "__main__":
    main()
