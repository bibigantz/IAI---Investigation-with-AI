"""
File Intake Classifier -- Pure Automation (zero LLM tokens).

Stage 0 of the File / Malware Analysis Father Agent. Every other File
Analysis agent consumes this module's output (File_Intake_Manifest.json)
instead of walking the staging folder and guessing file types itself, so
"which files are we analysing, what are they really, and where did they come
from" is answered exactly once:

  1. Walks every staging category's raw/ folder except the ones that hold
     forensic artifacts for the other father agents (hives, EVTX, prefetch,
     memory dumps -- see file_common.NON_FILE_ANALYSIS_CATEGORIES).
  2. Identifies each file by MAGIC BYTES, never by extension (PE/ELF, OLE2,
     OOXML, RTF, PDF, LNK, OneNote, ZIP/7z/RAR/CAB, ISO/UDF/VHD(X), scripts),
     and routes it to the right analyzer family.
  3. Hashes (md5/sha1/sha256 + ssdeep/TLSH when available), whole-file
     entropy, and de-duplicates by sha256 so the same payload collected
     from three folders is analysed once.
  4. Provenance: original evidence path (collector's hash_manifest.csv),
     cross-agent handoff source (handoffs.json), and Mark-of-the-Web
     (Zone.Identifier ADS -- read from the staged copy / live original when
     possible, else from the collector's ADS scan listing).
  5. Name deception: RTLO, double extension, whitespace padding, extension
     vs. content mismatch (ATT&CK T1036.002/.007/.008).
  6. Safely extracts ZIP (incl. the conventional 'infected' password) and
     ISO9660 members into ExtractedContainers/raw/ -- zip-slip and zip-bomb
     guarded, depth-limited -- so a payload hidden inside an ISO/ZIP lure is
     routed and analysed in the same run (MOTW-bypass delivery, T1553.005).
"""
import asyncio
import csv
import json
import os
import re
import sys
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.base_agent import BaseHITLAgent
from core.models import FileIntakeManifest, FileIntakeRecord
from core.utils import locate_staging_directory
from . import file_common as fc

AGENT_NAME = "File_Intake_Classifier"

MAX_INTAKE_FILES = 1500
MAX_CONTAINER_MEMBERS = 300
MAX_MEMBER_BYTES = 50_000_000
MAX_TOTAL_EXTRACT_BYTES = 750_000_000
MAX_CONTAINER_DEPTH = 2
MAX_COMPRESSION_RATIO = 150
ZIP_PASSWORDS = [None, b"infected", b"malware", b"virus"]
_HEAD_BYTES = 0x8800  # far enough to see the ISO9660 'CD001' signature at 0x8001


def _norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(p)) if p else ""


def _load_hash_manifest(staging_root: Path) -> Tuple[Dict[str, str], Dict[str, str]]:
    by_dest, by_hash = {}, {}
    path = staging_root / "hash_manifest.csv"
    if not path.is_file():
        return by_dest, by_hash
    try:
        with open(path, "r", encoding="utf-8", errors="ignore", newline="") as f:
            for row in csv.DictReader(f):
                src = row.get("source_path") or ""
                if row.get("dest_path"):
                    by_dest[_norm(row["dest_path"])] = src
                if row.get("dest_hash"):
                    by_hash.setdefault(row["dest_hash"].lower(), src)
    except Exception:
        pass
    return by_dest, by_hash


def _load_handoffs(staging_root: Path) -> Dict[str, str]:
    path = staging_root / "handoffs.json"
    try:
        records = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
    except Exception:
        return {}
    out = {}
    for r in records if isinstance(records, list) else []:
        if isinstance(r, dict) and r.get("staged_path"):
            out[_norm(r["staged_path"])] = r.get("source_agent") or "unknown_agent"
    return out


def _load_ads_listing(staging_root: Path) -> set:
    """Original paths the collector saw a Zone.Identifier stream on."""
    path = staging_root / "AlternateDataStreams" / "metadata" / "ads_scan_results.txt"
    flagged = set()
    if not path.is_file():
        return flagged
    current = None
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("File: "):
                current = line[6:].strip()
            elif current and "zone.identifier" in line.lower():
                flagged.add(_norm(current))
    except Exception:
        pass
    return flagged


def _read_zone_identifier(path: str) -> Optional[Dict[str, str]]:
    """Reads <path>:Zone.Identifier (NTFS only). ZoneId 3 = Internet,
    4 = Restricted; HostUrl/ReferrerUrl tell you where it was downloaded
    from -- often the single most useful pivot for a phishing payload."""
    if os.name != "nt" or not path:
        return None
    try:
        with open(path + ":Zone.Identifier", "r", encoding="utf-8", errors="ignore") as f:
            content = f.read(4096)
    except OSError:
        return None
    details = {}
    for line in content.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            if k.strip() in ("ZoneId", "HostUrl", "ReferrerUrl", "HostIpAddress", "LastWriterPackageFamilyName"):
                details[k.strip()] = v.strip()[:500]
    return details or {"ZoneId": "unknown"}


_SAFE_COMPONENT = re.compile(r"[^A-Za-z0-9._ \-()\[\]{}@+,=]")
_WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def _has_path_traversal(member_name: str) -> bool:
    """Detect zip-slip / path traversal on the raw archive member name
    BEFORE any sanitization strips '..' or leading slashes/drive prefixes."""
    if not member_name:
        return False
    if member_name.startswith(("/", "\\")):
        return True
    for part in re.split(r"[\\/]+", member_name):
        if part == ".." or re.match(r"^[A-Za-z]:", part):
            return True
    return False


def _safe_member_path(dest_root: Path, member_name: str, member_idx: Optional[int] = None) -> Optional[Path]:
    """Zip-slip guard: drop absolute/drive/parent components, strip trailing
    dots/spaces, prefix Windows reserved device names, and ensure the final
    path resolves inside dest_root."""
    parts = [p for p in re.split(r"[\\/]+", member_name) if p and p not in (".", "..") and not re.match(r"^[A-Za-z]:$", p)]
    if not parts:
        return None
    cleaned = []
    for p in parts:
        c = _SAFE_COMPONENT.sub("_", p)[:120].rstrip(". ")
        if not c or c in (".", ".."):
            c = "_"
        stem = c.split(".", 1)[0].upper()
        if stem in _WINDOWS_RESERVED_NAMES:
            c = "_" + c
        cleaned.append(c)
    if member_idx is not None:
        cleaned[-1] = f"{member_idx:04d}_{cleaned[-1]}"[:128]
    target = (dest_root.joinpath(*cleaned)).resolve()
    try:
        target.relative_to(dest_root.resolve())
    except ValueError:
        return None
    return target


class _ExtractionBudget:
    def __init__(self):
        self.bytes_left = MAX_TOTAL_EXTRACT_BYTES


def _extract_zip(container: Path, dest_root: Path, budget: _ExtractionBudget) -> Tuple[List[Tuple[Path, str]], List[Dict[str, Any]]]:
    extracted, indicators = [], []
    try:
        zf = zipfile.ZipFile(container)
    except Exception as e:
        return [], [{"type": "Unreadable Archive", "severity": "Low", "detail": f"ZIP could not be opened: {e}"}]
    seen_targets: set = set()
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()][:MAX_CONTAINER_MEMBERS]
        encrypted = any(i.flag_bits & 0x1 for i in infos)
        if encrypted:
            indicators.append({"type": "Password-Protected Archive", "severity": "Medium",
                               "detail": "Archive members are encrypted -- a common way to slip payloads past mail/AV scanning (T1027.013)."})
        password_used = None
        for idx, info in enumerate(infos):
            if budget.bytes_left <= 0:
                break
            if _has_path_traversal(info.filename):
                indicators.append({"type": "Path Traversal Member Name", "severity": "High",
                                   "detail": f"Member name '{info.filename}' attempts to escape the extraction folder (zip-slip)."})
                continue
            if info.file_size > MAX_MEMBER_BYTES or info.file_size > budget.bytes_left:
                continue
            if info.compress_size and info.file_size / max(info.compress_size, 1) > MAX_COMPRESSION_RATIO and info.file_size > 1_000_000:
                indicators.append({"type": "Zip Bomb Pattern", "severity": "Medium",
                                   "detail": f"Member '{info.filename}' expands {info.file_size // max(info.compress_size, 1)}x -- skipped."})
                continue
            target = _safe_member_path(dest_root, info.filename)
            if target is None:
                indicators.append({"type": "Path Traversal Member Name", "severity": "High",
                                   "detail": f"Member name '{info.filename}' attempts to escape the extraction folder (zip-slip)."})
                continue
            target_key = os.path.normcase(str(target))
            if target_key in seen_targets:
                target = _safe_member_path(dest_root, info.filename, member_idx=idx)
                if target is None:
                    continue
                target_key = os.path.normcase(str(target))
            read_limit = min(MAX_MEMBER_BYTES, budget.bytes_left)
            data = None
            candidates = [password_used] if password_used is not None else ZIP_PASSWORDS
            for pwd in candidates:
                try:
                    with zf.open(info, pwd=pwd) as fh:
                        data = fh.read(read_limit + 1)
                    password_used = pwd
                    break
                except RuntimeError:
                    continue
                except Exception:
                    break
            if data is None:
                continue
            actual_ratio = len(data) / max(info.compress_size, 1)
            if actual_ratio > MAX_COMPRESSION_RATIO and len(data) > 65_536:
                indicators.append({"type": "Zip Bomb Pattern", "severity": "Medium",
                                   "detail": f"Member '{info.filename}' decompressed {int(actual_ratio)}x ({len(data)} bytes) -- skipped."})
                continue
            if len(data) > read_limit:
                indicators.append({"type": "Zip Bomb Pattern", "severity": "Medium",
                                   "detail": f"Member '{info.filename}' exceeded extraction size limit ({read_limit} bytes) -- skipped."})
                continue
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                if not (target.exists() and target.stat().st_size == len(data)):
                    target.write_bytes(data)
                seen_targets.add(target_key)
                budget.bytes_left -= len(data)
                extracted.append((target, info.filename))
            except OSError:
                continue
        if encrypted and password_used:
            indicators.append({"type": "Archive Opened With Known Password", "severity": "Low",
                               "detail": f"Decrypted with password '{password_used.decode()}'."})
        elif encrypted and not extracted:
            indicators.append({"type": "Archive Password Unknown", "severity": "Medium",
                               "detail": "Encrypted members could not be opened with the standard sample passwords -- obtain the password from the lure email/message."})
    return extracted, indicators


def _extract_iso(container: Path, dest_root: Path, budget: _ExtractionBudget) -> Tuple[List[Tuple[Path, str]], List[Dict[str, Any]]]:
    extracted, indicators = [], []
    try:
        reader = fc.Iso9660Reader(container)
        entries = reader.walk(max_entries=MAX_CONTAINER_MEMBERS)
    except Exception as e:
        return [], [{"type": "Unreadable Disk Image", "severity": "Low", "detail": f"ISO9660 parse failed: {e}"}]
    hidden = [e["path"] for e in entries if e.get("hidden")]
    if hidden:
        indicators.append({"type": "Hidden Files in Disk Image", "severity": "High",
                           "detail": f"ISO members flagged hidden (classic LNK-lure + hidden DLL layout): {', '.join(hidden[:10])}"})
    seen_targets: set = set()
    for idx, entry in enumerate(entries):
        if budget.bytes_left <= 0:
            break
        if _has_path_traversal(entry["path"]):
            indicators.append({"type": "Path Traversal Member Name", "severity": "High",
                               "detail": f"ISO member name '{entry['path']}' attempts to escape the extraction folder."})
            continue
        if entry["size"] > MAX_MEMBER_BYTES or entry["size"] > budget.bytes_left:
            continue
        target = _safe_member_path(dest_root, entry["path"])
        if target is None:
            continue
        target_key = os.path.normcase(str(target))
        if target_key in seen_targets:
            target = _safe_member_path(dest_root, entry["path"], member_idx=idx)
            if target is None:
                continue
            target_key = os.path.normcase(str(target))
        try:
            data = reader.read_member(entry, min(MAX_MEMBER_BYTES, budget.bytes_left))
            target.parent.mkdir(parents=True, exist_ok=True)
            if not (target.exists() and target.stat().st_size == len(data)):
                target.write_bytes(data)
            seen_targets.add(target_key)
            budget.bytes_left -= len(data)
            extracted.append((target, entry["path"]))
        except OSError:
            continue
    return extracted, indicators


def _record_for_file(
    fpath: Path, staging_root: Path, category: str,
    by_dest: Dict[str, str], by_hash: Dict[str, str], handoffs: Dict[str, str], ads_flagged: set,
    original_override: Optional[str] = None, parent_container: Optional[str] = None,
) -> Tuple[Optional[FileIntakeRecord], Optional[Dict[str, Any]]]:
    try:
        if fpath.is_symlink():
            return None, {"path": str(fpath), "reason": "skipped symlink"}
        resolved = fpath.resolve()
        if not resolved.is_relative_to(staging_root.resolve()):
            return None, {"path": str(fpath), "reason": "path escapes staging root"}
    except OSError as e:
        return None, {"path": str(fpath), "reason": f"path validation failed: {e}"}
    try:
        size = fpath.stat().st_size
    except OSError as e:
        return None, {"path": str(fpath), "reason": f"stat failed: {e}"}
    if size == 0:
        return None, {"path": str(fpath), "reason": "empty file"}

    rel = str(fpath.relative_to(staging_root)) if fpath.is_relative_to(staging_root) else str(fpath)
    data = None
    try:
        if size <= fc.MAX_ANALYSIS_BYTES:
            data = fpath.read_bytes()
            head = data[:_HEAD_BYTES]
        else:
            with open(fpath, "rb") as f:
                head = f.read(_HEAD_BYTES)
    except OSError as e:
        return None, {"path": rel, "reason": f"read failed: {e}"}

    detected_type, family, script_lang = fc.identify_file_type(fpath, head, size)
    hashes = fc.compute_hashes(fpath, data)
    route = fc.route_for_family(family)
    indicators = fc.name_deception_indicators(fpath.name, family, detected_type)

    original = original_override or by_dest.get(_norm(str(fpath))) or (by_hash.get(hashes.sha256) if hashes.sha256 else None)
    handoff_agent = handoffs.get(_norm(str(fpath)))
    if not handoff_agent and fpath.name.startswith("handoff_"):
        handoff_agent = "unknown_agent (see handoffs.json)"

    is_unc = bool(original) and original.replace("/", "\\").startswith("\\\\")
    motw = _read_zone_identifier(str(fpath)) or (
        _read_zone_identifier(original) if original and not is_unc and Path(original).exists() else None
    )
    has_motw = bool(motw) or (bool(original) and _norm(original) in ads_flagged)

    entropy = fc.shannon_entropy(data) if data is not None else 0.0
    if family in ("script", "other") and entropy > 7.5 and size > 4096:
        indicators.append({"type": "High-Entropy Opaque Blob", "severity": "Medium",
                           "detail": f"Entropy {entropy:.2f} with no recognised format -- possibly an encrypted payload or config awaiting a loader."})
    if family == "other" and detected_type.startswith("MS-DOS MZ"):
        indicators.append({"type": "Corrupt / Truncated PE", "severity": "Medium",
                           "detail": "Starts with 'MZ' but has no valid PE header -- truncated download, carved fragment, or tampered header."})
    if detected_type.startswith("Compiled HTML Help"):
        indicators.append({"type": "CHM File", "severity": "Medium",
                           "detail": "Compiled HTML Help files can run script/commands when opened (T1218.001)."})
    if has_motw and family in ("pe", "script", "lnk", "disk_image", "onenote"):
        zone = (motw or {}).get("ZoneId", "?")
        src = (motw or {}).get("HostUrl") or (motw or {}).get("ReferrerUrl")
        indicators.append({"type": "Internet-Origin Executable Content", "severity": "Medium",
                           "detail": f"Mark-of-the-Web present (ZoneId={zone}{', from ' + src if src else ''}) on {detected_type}."})
    if family == "disk_image" and size < 200_000_000:
        indicators.append({"type": "Disk Image Container", "severity": "Medium",
                           "detail": f"{detected_type}: small mountable images are used to deliver payloads that do not inherit "
                                     "Mark-of-the-Web (T1553.005)."})

    record = FileIntakeRecord(
        staged_path=str(fpath), relative_path=rel, original_path=original,
        source_category=category, filename=fpath.name, size_bytes=size, hashes=hashes,
        entropy=entropy, detected_type=detected_type, type_family=family,
        analysis_route=route if size <= fc.MAX_ANALYSIS_BYTES else "none",
        script_language=script_lang,
        extension_mismatch=any(i["type"] == "Extension / Content Mismatch" for i in indicators),
        mismatch_detail=next((i["detail"] for i in indicators if i["type"] == "Extension / Content Mismatch"), None),
        has_motw=has_motw, motw_details=motw or {}, handoff_source_agent=handoff_agent,
        parent_container=parent_container, indicators=indicators,
    )
    if size > fc.MAX_ANALYSIS_BYTES:
        return record, {"path": rel, "reason": f"larger than {fc.MAX_ANALYSIS_BYTES // 1_000_000}MB -- hashed and typed only"}
    return record, None


def build_intake_manifest(staging_root: Path) -> FileIntakeManifest:
    """Pure automation entry point (also used by every child agent's
    standalone fallback -- see file_common.ensure_intake_manifest())."""
    staging_root = Path(staging_root).resolve()
    by_dest, by_hash = _load_hash_manifest(staging_root)
    handoffs = _load_handoffs(staging_root)
    ads_flagged = _load_ads_listing(staging_root)

    records: List[FileIntakeRecord] = []
    skipped: List[Dict[str, Any]] = []
    first_by_hash: Dict[str, str] = {}
    seen_files = 0
    budget = _ExtractionBudget()

    queue: List[Tuple[Path, str, Optional[str], Optional[str], int]] = []
    for category_dir in sorted(p for p in staging_root.iterdir() if not p.is_symlink() and p.is_dir()):
        if category_dir.name in fc.NON_FILE_ANALYSIS_CATEGORIES:
            continue
        raw_dir = category_dir / "raw"
        if raw_dir.is_symlink() or not raw_dir.is_dir():
            continue
        for root, dirs, files in os.walk(raw_dir):
            dirs[:] = [d for d in dirs if not (Path(root) / d).is_symlink()]
            for fname in sorted(files):
                candidate = Path(root) / fname
                try:
                    if candidate.is_symlink() or not candidate.resolve().is_relative_to(staging_root):
                        skipped.append({"path": str(candidate), "reason": "skipped symlink or out-of-root path"})
                        continue
                except OSError:
                    continue
                queue.append((candidate, category_dir.name, None, None, 0))

    extracted_count = 0
    while queue:
        fpath, category, original_override, parent, depth = queue.pop(0)
        if seen_files >= MAX_INTAKE_FILES:
            skipped.append({"path": str(fpath), "reason": f"intake cap of {MAX_INTAKE_FILES} files reached"})
            continue
        seen_files += 1
        record, skip = _record_for_file(fpath, staging_root, category, by_dest, by_hash, handoffs, ads_flagged,
                                        original_override=original_override, parent_container=parent)
        if skip:
            skipped.append(skip)
        if record is None:
            continue

        sha = record.hashes.sha256
        if sha and sha in first_by_hash:
            record.duplicate_of = first_by_hash[sha]
            record.analysis_route = "none"
        elif sha:
            first_by_hash[sha] = record.relative_path
        records.append(record)

        is_zip = record.type_family == "archive" and record.detected_type.startswith(("ZIP", "Java", "Android APK"))
        is_iso = record.type_family == "disk_image" and record.detected_type.startswith("ISO9660")
        if record.duplicate_of or depth >= MAX_CONTAINER_DEPTH or not (is_zip or is_iso):
            continue
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", record.filename)[:60]
        dest_root = staging_root / fc.EXTRACTED_CATEGORY / "raw" / f"{(sha or 'nohash')[:12]}_{safe_name}"
        members, container_indicators = (_extract_zip if is_zip else _extract_iso)(Path(record.staged_path), dest_root, budget)
        record.indicators.extend(container_indicators)
        container_label = record.original_path or record.relative_path
        for member_path, member_name in members:
            extracted_count += 1
            queue.append((member_path, fc.EXTRACTED_CATEGORY, f"{container_label}!/{member_name}", record.relative_path, depth + 1))

    by_family: Dict[str, int] = {}
    for r in records:
        if not r.duplicate_of:
            by_family[r.type_family] = by_family.get(r.type_family, 0) + 1

    return FileIntakeManifest(
        staging_root=str(staging_root), timestamp=datetime.now().isoformat(),
        total_files_seen=seen_files, unique_files=len(first_by_hash), by_family=by_family,
        records=records, skipped=skipped, extracted_from_containers=extracted_count,
    )


def write_manifest(manifest: FileIntakeManifest, staging_root: Path) -> Path:
    path = Path(staging_root) / fc.INTAKE_MANIFEST_FILENAME
    path.write_text(json.dumps(manifest.dict(), indent=2, default=str), encoding="utf-8")
    csv_path = Path(staging_root) / "File_Intake_Manifest.csv"
    try:
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["relative_path", "original_path", "category", "detected_type", "family", "route",
                             "size_bytes", "md5", "sha1", "sha256", "ssdeep", "entropy", "motw", "handoff_from",
                             "parent_container", "duplicate_of", "indicators"])
            for r in manifest.records:
                row = [r.relative_path, r.original_path or "", r.source_category, r.detected_type,
                       r.type_family, r.analysis_route, r.size_bytes, r.hashes.md5, r.hashes.sha1,
                       r.hashes.sha256, r.hashes.ssdeep or "", r.entropy, r.has_motw,
                       r.handoff_source_agent or "", r.parent_container or "", r.duplicate_of or "",
                       "; ".join(i["type"] for i in r.indicators)]
                writer.writerow([fc.sanitize_csv_cell(c) for c in row])
    except OSError:
        pass
    return path


class FileIntakeClassifierAgent(BaseHITLAgent):
    """Pure automation -- never calls execute_llm_analysis()."""

    def __init__(self):
        super().__init__(
            agent_name=AGENT_NAME,
            system_prompt="Deterministic automation agent -- this system prompt is unused. See agents/file_analysis/file_intake.py.",
            include_event_context=False,
        )

    async def process_task(self, staging_root: Path):
        staging_root = Path(staging_root)
        manifest = await asyncio.to_thread(build_intake_manifest, staging_root)
        write_manifest(manifest, staging_root)

        if not manifest.records:
            return await self.submit_skipped(
                "No candidate files found in any staging raw/ folder (artifact-only categories are excluded).",
                parsed_tool_data={"staging_root": str(staging_root), "skipped": manifest.skipped[:100]},
            )

        anomalies = []
        for r in manifest.records:
            for ind in r.indicators:
                anomalies.append(fc.make_anomaly(
                    r.relative_path, ind["type"], ind["severity"], ind["detail"] + fc.describe(r),
                    "Confirm the file's true type/origin; it is routed to the matching File Analysis agent automatically.",
                ))

        severities = [a["severity"] for a in anomalies]
        status = "Critical" if "Critical" in severities else ("Suspicious" if any(s in ("High", "Medium") for s in severities) else "Clean")
        family_text = ", ".join(f"{v} {k}" for k, v in sorted(manifest.by_family.items())) or "none"
        deterministic = {
            "agent_name": self.agent_name,
            "status": status,
            "anomalies_found": anomalies,
            "summary": (f"{manifest.total_files_seen} file(s) seen, {manifest.unique_files} unique by sha256 "
                        f"({family_text}); {manifest.extracted_from_containers} extracted from containers; "
                        f"{len(manifest.skipped)} skipped."),
        }
        parsed = {
            "staging_root": str(staging_root),
            "manifest_file": fc.INTAKE_MANIFEST_FILENAME,
            "by_family": manifest.by_family,
            "records": [
                {k: v for k, v in r.dict().items() if k not in ("staged_path",)}
                for r in manifest.records[:300]
            ],
            "records_truncated": max(0, len(manifest.records) - 300),
            "skipped": manifest.skipped[:100],
        }
        response = await self.run_automated_with_hitl(parsed_tool_data=parsed, deterministic_analysis=deterministic)
        response.ai_analysis["_intake_manifest_path"] = str(staging_root / fc.INTAKE_MANIFEST_FILENAME)
        return response


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    root = locate_staging_directory(explicit_path=explicit_path)
    asyncio.run(FileIntakeClassifierAgent().process_task(root))
