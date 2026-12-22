"""
Offline Volatility 3 Symbol Manager (Air-Gapped Support).

Handles:
  1. Writable custom symbol store under <PROJECT_ROOT>/volatility_symbols/
     paired with the bundled tools/volatility_symbols/ packs.
  2. Automatic detection of missing Windows kernel symbols when Volatility 3
     fails in --offline mode, including RSDS PDB GUID+Age extraction directly
     from the memory image to generate a 1-click Microsoft Symbol Server URL.
  3. Offline installation of uploaded symbols via drag-and-drop:
       - Raw Microsoft .pdb files (auto-converted offline via Volatility 3's
         built-in PdbReader into compressed ISF .json.xz!)
       - Pre-converted Volatility 3 ISF files (.json.xz / .json)
       - Symbol pack archives (.zip, e.g. windows.zip / linux.zip / mac.zip)
  4. Volatility 3 identifier.cache invalidation so newly uploaded symbols
     take effect immediately on the next investigation run.
"""
import json
import lzma
import os
import re
import shutil
import struct
import threading
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.utils import get_tools_dir
from db.database import get_project_root

_LOCK = threading.Lock()

# Windows kernel PDB filenames Volatility 3 looks for
_KERNEL_PDB_NAMES = (
    b"ntkrnlmp.pdb",
    b"ntoskrnl.pdb",
    b"ntkrpamp.pdb",
    b"ntkrnlpa.pdb",
)
_KERNEL_PDB_RE = re.compile(
    rb"RSDS(.{16})(.{4})(ntkrnlmp\.pdb|ntoskrnl\.pdb|ntkrpamp\.pdb|ntkrnlpa\.pdb)\x00",
    re.DOTALL,
)
_PDBCONV_HINT_RE = re.compile(
    r"pdbconv(?:\.py)?\s+.*?-p\s+([A-Za-z0-9_.-]+\.pdb)\s+.*?-g\s+([0-9A-Fa-f]{32})([0-9A-Fa-f]+)",
    re.IGNORECASE,
)
_MISSING_SYMBOL_MARKERS = (
    "symbol_table_name",
    "unsatisfied requirement",
    "symbol file could not be downloaded",
    "pdbconv",
    "could not find a suitable symbol",
    "no suitable symbol table",
    "windows.pdb",
    "ntkrnlmp.pdb",
    "ntoskrnl.pdb",
)
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def get_custom_symbols_dir() -> Path:
    """Writable directory under IAI_DATA_DIR / PROJECT_ROOT for user-uploaded symbols."""
    d = Path(get_project_root()) / "volatility_symbols"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_bundled_symbols_dir() -> Optional[Path]:
    """Read-only bundled symbol packs shipped in tools/volatility_symbols/."""
    d = get_tools_dir("volatility_symbols")
    if d.is_dir():
        return d.resolve()
    return None


def get_symbol_dirs_arg() -> Optional[str]:
    """Return semicolon-separated -s argument for Volatility 3 (custom dir first)."""
    dirs: List[str] = []
    env_dir = (os.environ.get("VOLATILITY_SYMBOLS_DIR") or "").strip()
    if env_dir:
        for part in env_dir.split(";"):
            p = Path(part.strip())
            if p.is_dir():
                dirs.append(str(p.resolve()))
    custom = get_custom_symbols_dir().resolve()
    if str(custom) not in dirs:
        dirs.append(str(custom))
    bundled = get_bundled_symbols_dir()
    if bundled and str(bundled) not in dirs:
        dirs.append(str(bundled))
    return ";".join(dirs) if dirs else None


def invalidate_volatility_cache() -> int:
    """Remove Volatility 3's identifier.cache files so newly uploaded symbols
    are discovered immediately without restarting the server."""
    removed = 0
    candidates: List[Path] = []
    for env_var in ("APPDATA", "LOCALAPPDATA", "XDG_CACHE_HOME"):
        val = os.environ.get(env_var)
        if val:
            candidates.append(Path(val) / "volatility3" / "identifier.cache")
    home = Path.home()
    candidates.append(home / ".cache" / "volatility3" / "identifier.cache")
    candidates.append(home / "AppData" / "Roaming" / "volatility3" / "identifier.cache")
    candidates.append(home / "AppData" / "Local" / "volatility3" / "identifier.cache")

    seen = set()
    for p in candidates:
        key = str(p).lower()
        if key in seen:
            continue
        seen.add(key)
        if p.is_file():
            try:
                p.unlink()
                removed += 1
            except OSError:
                pass
    return removed


def _format_ms_guid(raw16: bytes) -> str:
    """Convert a 16-byte Windows mixed-endian GUID into Microsoft Symbol Server
    32-character uppercase hex format."""
    d1, d2, d3 = struct.unpack("<IHH", raw16[:8])
    d4 = raw16[8:16].hex().upper()
    return f"{d1:08X}{d2:04X}{d3:04X}{d4}"


def build_msdl_url(pdb_name: str, guid: str, age_hex: str) -> str:
    return f"https://msdl.microsoft.com/download/symbols/{pdb_name}/{guid.upper()}{age_hex.upper()}/{pdb_name}"


def scan_image_for_pdb_info(image_path: Path, max_scan_mb: int = 512) -> Optional[Dict[str, str]]:
    """Fast streaming scan of a Windows memory dump for the kernel RSDS debug
    header (ntkrnlmp.pdb / ntoskrnl.pdb) to extract exact GUID and Age."""
    if not image_path or not image_path.is_file():
        return None
    chunk_size = 4 * 1024 * 1024
    max_bytes = max_scan_mb * 1024 * 1024
    overlap = 128
    scanned = 0
    tail = b""
    try:
        with open(image_path, "rb") as f:
            while scanned < max_bytes:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                buf = tail + chunk
                m = _KERNEL_PDB_RE.search(buf)
                if m:
                    raw_guid = m.group(1)
                    raw_age = m.group(2)
                    pdb_name = m.group(3).decode("ascii", errors="ignore")
                    age_int = struct.unpack("<I", raw_age)[0]
                    # Sanity check: valid kernel PDB age is small (typically 1..255)
                    if 0 < age_int < 0x10000:
                        guid_hex = _format_ms_guid(raw_guid)
                        age_hex = f"{age_int:X}"
                        return {
                            "pdb_name": pdb_name,
                            "guid": guid_hex,
                            "age": str(age_int),
                            "age_hex": age_hex,
                            "guid_age": f"{guid_hex}{age_hex}",
                            "download_url": build_msdl_url(pdb_name, guid_hex, age_hex),
                            "pdbconv_cmd": (
                                f"python -m volatility3.framework.symbols.windows.pdbconv "
                                f"-p {pdb_name} -g {guid_hex}{age_hex}"
                            ),
                        }
                tail = buf[-overlap:] if len(buf) >= overlap else buf
                scanned += len(chunk)
    except OSError:
        return None
    return None


def detect_missing_symbol(
    stderr_text: str,
    image_path: Optional[Path] = None,
    plugin: str = "",
) -> Optional[Dict[str, Any]]:
    """Inspect a Volatility 3 failure to determine if it was caused by a
    missing offline Windows symbol table. Returns structured metadata with
    a direct Microsoft Symbol Server download URL whenever possible."""
    low = (stderr_text or "").lower()
    if not any(marker in low for marker in _MISSING_SYMBOL_MARKERS):
        return None

    now = datetime.now(timezone.utc).isoformat()
    base: Dict[str, Any] = {
        "image_name": image_path.name if image_path else "unknown",
        "plugin": plugin or "windows.info",
        "detected_at": now,
        "pdb_name": None,
        "guid": None,
        "age": None,
        "age_hex": None,
        "guid_age": None,
        "download_url": None,
        "pdbconv_cmd": None,
        "error_excerpt": (stderr_text or "").strip()[-400:],
    }

    # 1. Try parsing Volatility's own pdbconv hint from stderr first
    m = _PDBCONV_HINT_RE.search(stderr_text or "")
    if m:
        pdb_name = m.group(1)
        guid_hex = m.group(2).upper()
        age_hex = m.group(3).upper()
        try:
            age_int = int(age_hex, 16)
        except ValueError:
            age_int = 1
        base.update({
            "pdb_name": pdb_name,
            "guid": guid_hex,
            "age": str(age_int),
            "age_hex": age_hex,
            "guid_age": f"{guid_hex}{age_hex}",
            "download_url": build_msdl_url(pdb_name, guid_hex, age_hex),
            "pdbconv_cmd": (
                f"python -m volatility3.framework.symbols.windows.pdbconv "
                f"-p {pdb_name} -g {guid_hex}{age_hex}"
            ),
        })
        return base

    # 2. Fall back to scanning the memory image directly for the kernel RSDS header
    if image_path and image_path.is_file():
        scanned = scan_image_for_pdb_info(image_path)
        if scanned:
            base.update(scanned)
            return base

    return base


# ---------------------------------------------------------------------------
# Persistent Missing-Symbols Queue (volatility_symbols/.missing_symbols.json)
# ---------------------------------------------------------------------------

def _missing_file() -> Path:
    return get_custom_symbols_dir() / ".missing_symbols.json"


def _missing_key(item: Dict[str, Any]) -> str:
    if item.get("pdb_name") and item.get("guid_age"):
        return f"{item['pdb_name'].lower()}:{item['guid_age'].upper()}"
    return f"image:{(item.get('image_name') or 'unknown').lower()}"


def list_missing_symbols() -> List[Dict[str, Any]]:
    with _LOCK:
        p = _missing_file()
        if not p.is_file():
            return []
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []


def record_missing_symbol(info: Dict[str, Any]) -> Dict[str, Any]:
    key = _missing_key(info)
    entry = dict(info)
    entry["key"] = key
    with _LOCK:
        p = _missing_file()
        items: List[Dict[str, Any]] = []
        if p.is_file():
            try:
                loaded = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    items = loaded
            except Exception:
                items = []
        items = [it for it in items if it.get("key") != key]
        items.insert(0, entry)
        items = items[:20]
        p.write_text(json.dumps(items, indent=2), encoding="utf-8")
    return entry


def dismiss_missing_symbol(key: str) -> bool:
    with _LOCK:
        p = _missing_file()
        if not p.is_file():
            return False
        try:
            items = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(items, list):
                return False
        except Exception:
            return False
        new_items = [it for it in items if it.get("key") != key]
        changed = len(new_items) != len(items)
        if changed:
            p.write_text(json.dumps(new_items, indent=2), encoding="utf-8")
        return changed


def clear_matching_missing_symbols(pdb_name: Optional[str] = None, guid: Optional[str] = None) -> int:
    """Auto-clear missing symbol alerts once the matching symbol is uploaded."""
    with _LOCK:
        p = _missing_file()
        if not p.is_file():
            return 0
        try:
            items = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(items, list):
                return 0
        except Exception:
            return 0
        kept = []
        cleared = 0
        target_pdb = (pdb_name or "").lower()
        target_guid = (guid or "").upper()
        for it in items:
            it_pdb = (it.get("pdb_name") or "").lower()
            it_guid = (it.get("guid") or "").upper()
            if target_guid and it_guid and target_guid == it_guid:
                cleared += 1
                continue
            if target_pdb and not it_guid and it_pdb == target_pdb:
                cleared += 1
                continue
            kept.append(it)
        if cleared:
            p.write_text(json.dumps(kept, indent=2), encoding="utf-8")
        return cleared


# ---------------------------------------------------------------------------
# Symbol Installation (.pdb auto-convert, .json.xz, .json, .zip)
# ---------------------------------------------------------------------------

def _sanitize_seg(seg: str, fallback: str = "symbol") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", (seg or "").strip()).strip(".")
    return cleaned or fallback


def _extract_isf_metadata(isf_obj: Dict[str, Any]) -> Tuple[str, Optional[str], Optional[str], Optional[str]]:
    """Return (os_type, pdb_name, guid, age) from a Volatility 3 ISF JSON dict."""
    meta = isf_obj.get("metadata") if isinstance(isf_obj, dict) else None
    if not isinstance(meta, dict):
        return "windows", None, None, None
    win = meta.get("windows")
    if isinstance(win, dict):
        pdb = win.get("pdb")
        if isinstance(pdb, dict):
            db = pdb.get("database") or "ntkrnlmp.pdb"
            guid = str(pdb.get("GUID") or "").upper() or None
            age = str(pdb.get("age")) if pdb.get("age") is not None else None
            return "windows", str(db), guid, age
        return "windows", None, None, None
    if "linux" in meta:
        return "linux", None, None, None
    if "mac" in meta:
        return "mac", None, None, None
    return "windows", None, None, None


def _convert_pdb_to_isf(pdb_path: Path, orig_name: str) -> Dict[str, Any]:
    """Convert a raw Microsoft .pdb file into a Volatility 3 ISF .json.xz file
    100% offline using Volatility 3's built-in PdbReader."""
    try:
        from volatility3.framework import contexts
        from volatility3.framework.symbols.windows import pdbconv
    except ImportError as e:
        raise ValueError(f"Volatility 3 pdbconv module is not available: {e}") from e

    pdb_name = _sanitize_seg(os.path.basename(orig_name), "ntkrnlmp.pdb")
    if not pdb_name.lower().endswith(".pdb"):
        pdb_name += ".pdb"

    ctx = contexts.Context()
    location = pdb_path.resolve().as_uri()
    try:
        reader = pdbconv.PdbReader(ctx, location, database_name=pdb_name)
        isf_obj = reader.get_json()
    except Exception as e:
        raise ValueError(
            f"Failed to convert '{orig_name}' to Volatility 3 ISF. "
            f"Ensure it is a valid Microsoft Windows .pdb file: {e}"
        ) from e

    os_type, meta_pdb, guid, age = _extract_isf_metadata(isf_obj)
    final_pdb = _sanitize_seg(meta_pdb or pdb_name, "ntkrnlmp.pdb")
    if guid and age:
        out_name = f"{guid}-{age}.json.xz"
    elif guid:
        out_name = f"{guid}-1.json.xz"
    else:
        stem = _sanitize_seg(os.path.splitext(final_pdb)[0], "symbol")
        out_name = f"{stem}.json.xz"

    dest_dir = get_custom_symbols_dir() / os_type / final_pdb
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_path = dest_dir / out_name

    with lzma.open(dest_path, "wt", encoding="utf-8") as fh:
        json.dump(isf_obj, fh)

    cleared = clear_matching_missing_symbols(final_pdb, guid)
    invalidate_volatility_cache()
    rel = dest_path.relative_to(get_custom_symbols_dir()).as_posix()
    return {
        "installed": [rel],
        "format": "pdb_converted",
        "pdb_name": final_pdb,
        "guid": guid,
        "age": age,
        "os_type": os_type,
        "cleared_alerts": cleared,
        "message": f"Converted '{orig_name}' offline into Volatility 3 ISF ({rel}).",
    }


def _install_isf_file(src_path: Path, orig_name: str, os_hint: str = "auto") -> Dict[str, Any]:
    """Install a .json or .json.xz Volatility 3 ISF file into the right folder."""
    lower = orig_name.lower()
    is_xz = lower.endswith(".json.xz") or lower.endswith(".xz")
    try:
        if is_xz:
            with lzma.open(src_path, "rt", encoding="utf-8") as fh:
                isf_obj = json.load(fh)
        else:
            with open(src_path, "r", encoding="utf-8") as fh:
                isf_obj = json.load(fh)
    except Exception as e:
        raise ValueError(f"'{orig_name}' is not a valid Volatility 3 ISF JSON file: {e}") from e

    if not isinstance(isf_obj, dict) or "metadata" not in isf_obj:
        raise ValueError(f"'{orig_name}' does not look like a Volatility 3 ISF symbol table (missing 'metadata').")

    detected_os, pdb_name, guid, age = _extract_isf_metadata(isf_obj)
    os_type = detected_os if os_hint in ("", "auto") else os_hint

    ext = ".json.xz" if is_xz else ".json"
    if os_type == "windows" and pdb_name:
        safe_pdb = _sanitize_seg(pdb_name, "ntkrnlmp.pdb")
        if guid and age:
            out_name = f"{guid}-{age}{ext}"
        else:
            out_name = _sanitize_seg(os.path.basename(orig_name), f"symbol{ext}")
        dest_dir = get_custom_symbols_dir() / "windows" / safe_pdb
    else:
        safe_pdb = pdb_name
        out_name = _sanitize_seg(os.path.basename(orig_name), f"symbol{ext}")
        dest_dir = get_custom_symbols_dir() / os_type

    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_path = dest_dir / out_name
    shutil.copy2(src_path, dest_path)

    cleared = clear_matching_missing_symbols(safe_pdb, guid)
    invalidate_volatility_cache()
    rel = dest_path.relative_to(get_custom_symbols_dir()).as_posix()
    return {
        "installed": [rel],
        "format": "isf",
        "pdb_name": safe_pdb,
        "guid": guid,
        "age": age,
        "os_type": os_type,
        "cleared_alerts": cleared,
        "message": f"Installed Volatility 3 ISF symbol ({rel}).",
    }


def _install_symbol_zip(zip_path: Path, orig_name: str, os_hint: str = "auto") -> Dict[str, Any]:
    """Install a Volatility 3 symbol pack (.zip) safely with Zip-Slip protection."""
    if not zipfile.is_zipfile(zip_path):
        raise ValueError(f"'{orig_name}' is not a valid ZIP archive.")

    custom_dir = get_custom_symbols_dir()
    base_lower = os.path.basename(orig_name).lower()

    # Validate members against Zip-Slip & symlinks
    with zipfile.ZipFile(zip_path, "r") as zf:
        members = [i for i in zf.infolist() if not i.is_dir()]
        if not members:
            raise ValueError("Uploaded symbol ZIP archive is empty.")
        valid_exts = (".json", ".json.xz", ".pdb")
        has_symbol_files = False
        for info in members:
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                raise ValueError(f"Archive rejected: symlink entry '{info.filename}' is not permitted.")
            raw = info.filename.replace("\\", "/")
            if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
                raise ValueError(f"Archive rejected: unsafe absolute path '{info.filename}'.")
            parts = [p for p in raw.split("/") if p != ""]
            if not parts or any(p in ("..", ".") for p in parts):
                raise ValueError(f"Archive rejected: unsafe path traversal in '{info.filename}'.")
            if raw.lower().endswith(valid_exts):
                has_symbol_files = True
        if not has_symbol_files:
            raise ValueError("ZIP archive does not contain any .json.xz, .json, or .pdb symbol files.")

        # If it is a standard Volatility 3 OS pack (windows.zip / linux.zip / mac.zip),
        # Volatility 3 reads .zip symbol packs directly from the symbols directory!
        if base_lower in ("windows.zip", "linux.zip", "mac.zip"):
            dest_zip = custom_dir / base_lower
            shutil.copy2(zip_path, dest_zip)
            invalidate_volatility_cache()
            return {
                "installed": [base_lower],
                "format": "symbol_pack_zip",
                "os_type": base_lower.replace(".zip", ""),
                "cleared_alerts": 0,
                "message": f"Installed Volatility 3 symbol pack '{base_lower}' ({len(members)} entries).",
            }

        # Otherwise extract individual .json/.json.xz/.pdb files safely
        installed: List[str] = []
        tmp_dir = custom_dir / ".tmp_zip_extract"
        shutil.rmtree(tmp_dir, ignore_errors=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        try:
            for idx, info in enumerate(members):
                low = info.filename.lower()
                if not low.endswith(valid_exts):
                    continue
                fname = os.path.basename(info.filename.replace("\\", "/"))
                tmp_file = tmp_dir / f"{idx}_{_sanitize_seg(fname)}"
                with zf.open(info, "r") as src_fh, open(tmp_file, "wb") as dst_fh:
                    shutil.copyfileobj(src_fh, dst_fh)
                if low.endswith(".pdb"):
                    res = _convert_pdb_to_isf(tmp_file, fname)
                else:
                    res = _install_isf_file(tmp_file, fname, os_hint=os_hint)
                installed.extend(res.get("installed", []))
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    invalidate_volatility_cache()
    return {
        "installed": installed,
        "format": "zip_extracted",
        "os_type": os_hint,
        "cleared_alerts": 0,
        "message": f"Installed {len(installed)} symbol file(s) from '{orig_name}'.",
    }


def install_symbol_file(upload_path: Path, original_filename: str, os_hint: str = "auto") -> Dict[str, Any]:
    """Unified entrypoint for uploading .pdb, .json.xz, .json, or .zip symbols."""
    orig = (original_filename or "").strip()
    low = orig.lower()
    if os_hint not in ("auto", "windows", "linux", "mac"):
        os_hint = "auto"

    if low.endswith(".pdb"):
        return _convert_pdb_to_isf(upload_path, orig)
    if low.endswith(".json.xz") or low.endswith(".json"):
        return _install_isf_file(upload_path, orig, os_hint=os_hint)
    if low.endswith(".zip"):
        return _install_symbol_zip(upload_path, orig, os_hint=os_hint)
    raise ValueError(
        "Unsupported file type. Upload a Microsoft .pdb file (auto-converted offline), "
        "a Volatility 3 .json / .json.xz ISF symbol, or a .zip symbol pack."
    )


def list_installed_symbols() -> Dict[str, Any]:
    """Return both user-uploaded custom symbols and bundled offline packs."""
    custom_dir = get_custom_symbols_dir()
    custom_items: List[Dict[str, Any]] = []
    for root, _dirs, files in os.walk(custom_dir):
        for fname in sorted(files):
            if fname.startswith("."):
                continue
            fpath = Path(root) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(custom_dir).as_posix()
            parts = rel.split("/")
            os_type = parts[0] if len(parts) >= 2 else (fname.replace(".zip", "") if fname.endswith(".zip") else "custom")
            pdb_name = parts[1] if len(parts) >= 3 else (fname if fname.endswith(".zip") else "—")
            st = fpath.stat()
            custom_items.append({
                "rel_path": rel,
                "filename": fname,
                "os_type": os_type,
                "pdb_name": pdb_name,
                "size_bytes": st.st_size,
                "size_kb": round(st.st_size / 1024, 1),
                "modified_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            })

    bundled_items: List[Dict[str, Any]] = []
    bundled_dir = get_bundled_symbols_dir()
    if bundled_dir:
        for p in sorted(bundled_dir.iterdir()):
            if p.is_file() and p.suffix.lower() in (".zip", ".xz", ".json"):
                st = p.stat()
                bundled_items.append({
                    "filename": p.name,
                    "size_bytes": st.st_size,
                    "size_mb": round(st.st_size / (1024 * 1024), 2),
                })

    return {
        "custom_dir": str(custom_dir),
        "bundled_dir": str(bundled_dir) if bundled_dir else None,
        "custom": custom_items,
        "bundled": bundled_items,
        "missing": list_missing_symbols(),
    }


def delete_custom_symbol(rel_path: str) -> bool:
    """Safely delete a user-uploaded symbol file inside custom_symbols_dir."""
    if not rel_path or not isinstance(rel_path, str):
        return False
    clean = rel_path.replace("\\", "/").lstrip("/")
    parts = [p for p in clean.split("/") if p]
    if not parts or any(p in (".", "..") or p.startswith(".") for p in parts):
        return False
    custom_dir = get_custom_symbols_dir().resolve()
    target = (custom_dir / Path(*parts)).resolve()
    try:
        if os.path.commonpath([os.path.normcase(str(custom_dir)), os.path.normcase(str(target))]) != os.path.normcase(str(custom_dir)):
            return False
    except ValueError:
        return False
    if not target.is_file() or target.is_symlink():
        return False
    target.unlink()
    # Prune empty parent folders inside custom_dir
    parent = target.parent
    while parent != custom_dir:
        try:
            parent.rmdir()
        except OSError:
            break
        parent = parent.parent
    invalidate_volatility_cache()
    return True
