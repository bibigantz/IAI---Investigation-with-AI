"""
Cross-agent file handoff -- the mechanism that lets any Windows Forensics or
Memory Analysis agent's finding result in an actual file landing in front of
the File / Malware Analysis pipeline within the SAME investigation run.

The problem this solves: most agents only ever *describe* a suspicious file
in their `ForensicAnomaly.filepath` field (e.g. a Services/Drivers/Autoruns
agent reading a registry ImagePath, or a ProgramData_Analyzer reading a
directory listing) -- but the referenced binary was often never actually
copied into the staging folder by collectors/collector.py (e.g. ProgramData
is only listed, not collected; a persistence target buried in a user's
AppData subfolder is never swept, only top-level files are). Without an
explicit handoff, that file is simply invisible to File_Analysis_Father_Agent
no matter how loudly a Windows Forensics agent flagged it.

scan_and_handoff_suspicious_files() is called once by MasterAnalystAgent after
each father agent completes (see agents/orchestrators/master_analyst.py) --
not by individual leaf agents -- so this required touching one file instead
of every leaf agent: it recursively walks that father's entire (arbitrarily
nested) compiled report for every `anomalies_found[].filepath` at any depth,
and for every one that is a real, existing, not-yet-staged Windows path to a
file type File Analysis's Static Triage module actually knows how to parse,
copies it into ProgramDataList/raw/ (the same intake folder /api/upload/
extract and the memory module's malware handoff already use) and records a
HandoffRecord for the final executive report's cross-agent traceability.
"""
import hashlib
import json
import os
import re
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

HANDOFF_LOG_FILENAME = "handoffs.json"
HANDOFF_INTAKE_CATEGORY = "ProgramDataList"

# Matches a local absolute Windows path (C:\...) -- explicitly rejects UNC paths
# (\\server\share\...) to prevent SMB/NTLM credential leaks and remote access,
# and excludes non-filesystem identifiers (memory addresses, registry keys, sockets).
_WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:\\[^<>:\"|?*\n]+$")
_SAFE_AGENT_RE = re.compile(r"[^A-Za-z0-9_-]+")

# Every file type the File / Malware Analysis tree has an analyzer for --
# binaries (Static Triage / CAPA / RE), documents (Office / PDF), scripts
# (Script Deobfuscator) and shortcuts / containers (LNK & Container). The
# File Intake Classifier then identifies the real type by magic bytes, so
# this list only needs to decide what is *worth copying*, not how to parse it.
_HANDOFF_ELIGIBLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".cpl", ".ocx", ".drv", ".efi", ".pif", ".elf", ".so", ".bin",
    ".doc", ".docm", ".docx", ".dot", ".dotm", ".xls", ".xlsm", ".xlsb", ".xlsx", ".xlam", ".ppt", ".pptm", ".pptx",
    ".rtf", ".one", ".pdf",
    ".ps1", ".psm1", ".js", ".jse", ".vbs", ".vbe", ".hta", ".bat", ".cmd", ".wsf", ".wsc", ".sct",
    ".lnk", ".url", ".iso", ".img", ".vhd", ".vhdx", ".zip", ".7z", ".rar", ".cab", ".chm",
}
_MAX_HANDOFF_FILE_BYTES = 50_000_000


def iter_anomalies(node: Any, _seen: Optional[Set[int]] = None) -> Iterator[Tuple[str, Dict[str, Any]]]:
    """Recursively walks an arbitrarily-nested father-agent report (sub-master
    reports nest inside father reports nest inside the investigation summary)
    and yields (agent_name, anomaly_dict) for every anomalies_found entry at
    any depth, without assuming any specific report shape. Cycle-safe and does
    not re-recurse into anomalies_found lists."""
    if _seen is None:
        _seen = set()
    node_id = id(node)
    if isinstance(node, (dict, list)):
        if node_id in _seen:
            return
        _seen.add(node_id)
    if isinstance(node, dict):
        agent_name = node.get("agent_name", "unknown_agent")
        anomalies = node.get("anomalies_found")
        if isinstance(anomalies, list):
            for a in anomalies:
                if isinstance(a, dict):
                    yield agent_name, a
        for key, value in node.items():
            if key == "anomalies_found":
                continue
            yield from iter_anomalies(value, _seen)
    elif isinstance(node, list):
        for item in node:
            yield from iter_anomalies(item, _seen)


def _sha256(path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    hasher = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _collect_staged_hashes(staging_root: Path) -> set:
    """sha256 of every already-collected binary under any category's raw/ --
    used so a file already sitting in e.g. Downloads/raw/ (already
    discoverable by File Analysis's generic per-category scan) isn't copied
    a second time just because a Windows Forensics agent also flagged it."""
    hashes = set()
    for raw_dir in staging_root.glob("*/raw"):
        if not raw_dir.is_dir():
            continue
        for fpath in raw_dir.rglob("*"):
            if not fpath.is_file() or fpath.suffix.lower() not in _HANDOFF_ELIGIBLE_EXTENSIONS:
                continue
            try:
                if fpath.stat().st_size > _MAX_HANDOFF_FILE_BYTES:
                    continue
                hashes.add(_sha256(fpath))
            except Exception:
                continue
    return hashes


def _append_handoff_log(staging_root: Path, records: List[Dict[str, Any]]) -> None:
    log_path = staging_root / HANDOFF_LOG_FILENAME
    try:
        existing = json.loads(log_path.read_text(encoding="utf-8")) if log_path.is_file() else []
        if not isinstance(existing, list):
            existing = []
    except Exception:
        existing = []
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(staging_root),
            prefix=".handoffs_",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = tf.name
            json.dump(existing + records, tf, indent=2, default=str)
        os.replace(tmp_path, str(log_path))
    except Exception:
        if tmp_path:
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except OSError:
                pass


def _is_relative_to(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def scan_and_handoff_suspicious_files(report_tree: Any, staging_root: Path) -> List[Dict[str, Any]]:
    """Call once per father agent, immediately after it completes (see
    master_analyst.py). Best-effort throughout: a file that can no longer be
    read, a hash that fails, a copy that fails -- every failure mode is
    skipped silently rather than raised, since a missed handoff should never
    be allowed to abort the rest of the investigation."""
    handoffs: List[Dict[str, Any]] = []
    staged_hashes = None  # computed lazily, only if a real candidate is found
    resolved_staging = staging_root.resolve()

    for agent_name, anomaly in iter_anomalies(report_tree):
        filepath = anomaly.get("filepath")
        if not filepath or not isinstance(filepath, str):
            continue
        filepath = filepath.strip()
        # Reject ALL UNC paths and non-local paths
        if filepath.startswith("\\\\") or filepath.startswith("//"):
            continue
        if not _WINDOWS_PATH_RE.match(filepath):
            continue

        src = Path(filepath)
        if src.suffix.lower() not in _HANDOFF_ELIGIBLE_EXTENSIONS:
            continue
        try:
            if src.is_symlink():
                continue
            src_resolved = src.resolve()
            # Only allow local paths strictly inside staging_root
            if not _is_relative_to(src_resolved, resolved_staging):
                continue
            if not src_resolved.is_file() or src_resolved.stat().st_size > _MAX_HANDOFF_FILE_BYTES:
                continue
            file_hash = _sha256(src_resolved)
        except Exception:
            continue

        if staged_hashes is None:
            staged_hashes = _collect_staged_hashes(staging_root)
        if file_hash in staged_hashes:
            continue  # already discoverable by File Analysis's generic scan

        dest_dir = staging_root / HANDOFF_INTAKE_CATEGORY / "raw"
        safe_agent = _SAFE_AGENT_RE.sub("_", str(agent_name)).strip("_") or "agent"
        safe_basename = Path(src_resolved.name).name
        try:
            dest_dir.mkdir(parents=True, exist_ok=True)
            resolved_dest_dir = dest_dir.resolve()
            # sha256 prefix disambiguates two different files sharing a
            # basename (e.g. two flagged "svchost.exe"s), so the second can't
            # overwrite the first while its handoffs.json record still points
            # at this path. Deterministic, so no exists()-check TOCTOU race.
            dest = resolved_dest_dir / f"handoff_{safe_agent}_{file_hash[:12]}_{safe_basename}"
            if not _is_relative_to(dest.resolve(), resolved_dest_dir):
                continue
            shutil.copy2(src_resolved, dest)
        except Exception:
            continue

        staged_hashes.add(file_hash)
        record = {
            "source_agent": agent_name,
            "original_path": str(src_resolved),
            "staged_path": str(dest),
            "sha256": file_hash,
            "reason": anomaly.get("justification", ""),
            "severity": anomaly.get("severity"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        handoffs.append(record)
        try:
            from bridge.hitl_bridge import bridge
            bridge.log_event(
                agent_name,
                f"Handed off '{safe_basename}' to the File Analysis pipeline for deeper inspection.",
                level="WARN",
            )
        except Exception:
            pass

    if handoffs:
        _append_handoff_log(staging_root, handoffs)
    return handoffs
