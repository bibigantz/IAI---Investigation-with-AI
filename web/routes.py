import hashlib
import math
import os
import re
import sys
import json
import time
import uuid
import threading
import asyncio
import shutil
import subprocess
import zipfile
from datetime import datetime, timezone
from flask import render_template, jsonify, request, send_from_directory, send_file, Response
from sqlalchemy.exc import IntegrityError
from werkzeug.utils import secure_filename
from core.utils import safe_unicode_filename
from bridge.hitl_bridge import bridge
from core import finding_utils
from db.database import get_session, get_project_root
from db.models import (
    FindingOverlay, ManualFinding, LocalIOC, AuditLogEntry, EnrichmentJob,
    SavedView, FindingLock, FindingComment,
)
from web.auth import current_user

MASTER_REPORT_FILENAME = "Master_Executive_Intelligence_Report.json"
ALLOWED_REPORT_FILENAMES = {
    MASTER_REPORT_FILENAME,
    "Windows_Forensics_Master_Report.json",
    "File_Analysis_Master_Report.json",
    "Memory_Analysis_Master_Report.json",
    "Master_Forensic_Report.json",
    "Execution_Artifacts_Report.json",
    "Binary_Analysis_Report.json",
    "Document_Script_Analysis_Report.json",
    "File_Intake_Manifest.json",
    "Generic_Router_Manifest.json",
    "Generic_Cyber_Expert_Report.json",
}
# A bare Windows drive letter, e.g. "D:" -- the only drive form the collector accepts.
_DRIVE_LETTER_RE = re.compile(r"[A-Za-z]:")
_STAGING_DIR_RE = re.compile(r"^investigation_staging_[A-Za-z0-9_.-]+$")
_VALID_SCOPES = {"ALL", "MEMORY", "WINDOWS", "FILE"}
_VALID_DISMISS_STATUSES = {"dismissed", "false_positive", "acknowledged", "escalated"}
MAX_EXTRACT_FILES = 10_000

# Shared pipeline lifecycle state (also used by management force-reset).
_pipeline_launch_lock = threading.Lock()
_upload_gates = {}  # staging_dir -> threading.Event
_pipeline_run_gen = 0
_active_collector_proc = None


def _json_dict() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _str_strip(val, default: str = "") -> str:
    return val.strip() if isinstance(val, str) else default


def _validate_str_list(val, field_name: str):
    if not isinstance(val, list):
        return None, f"{field_name} must be a list of non-empty strings"
    cleaned = []
    for item in val:
        if not isinstance(item, str) or not item.strip():
            return None, f"Every item in {field_name} must be a non-empty string"
        cleaned.append(item.strip())
    return list(dict.fromkeys(cleaned)), None


def _is_unc_path(path: str) -> bool:
    if not path or not isinstance(path, str):
        return False
    norm = path.replace("/", "\\")
    if norm.startswith("\\\\"):
        return True
    try:
        return os.path.splitdrive(os.path.abspath(path))[0].startswith("\\\\")
    except Exception:
        return False


def _unc_path_allowed(path: str) -> bool:
    """Gate for analyst-directed 'pick an investigation target' entry points
    (folder browse, investigation start/resume) only -- NOT for paths merely
    referenced inside untrusted data (findings/handoff), which must stay
    blocked unconditionally regardless of this allow-list. True if path isn't
    UNC at all, or is UNC but under an admin-configured trusted root."""
    if not _is_unc_path(path):
        return True
    from core.utils import is_unc_root_allowed
    return is_unc_root_allowed(path)


def cancel_active_pipeline():
    """Cancel any active investigation/collector and invalidate older worker threads."""
    global _pipeline_run_gen, _active_collector_proc
    with _pipeline_launch_lock:
        _pipeline_run_gen += 1
        if hasattr(bridge, "cancel_event"):
            bridge.cancel_event.set()
        if hasattr(bridge, "cancel_pending_waits"):
            bridge.cancel_pending_waits()
        for ev in list(_upload_gates.values()):
            ev.set()
        _upload_gates.clear()
        proc = _active_collector_proc
        _active_collector_proc = None
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
        bridge.pipeline_status = "IDLE"
        bridge.active_investigation_id = None


def register_routes(app):
    PROJECT_ROOT = app.config.get("PROJECT_ROOT") or get_project_root()
    UPLOAD_FOLDER = os.path.join(PROJECT_ROOT, "uploads")
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)

    UPLOAD_GATE_TIMEOUT_SECONDS = 900
    BUSY_PIPELINE_STATUSES = ("RUNNING", "COLLECTING", "PAUSED")

    def _actor() -> str:
        user = current_user()
        return user["username"] if user else "Analyst"

    def safe_staging_path(folder_name):
        """Validate a staging folder NAME and return its absolute path as a
        direct child of PROJECT_ROOT, strictly enforcing the
        investigation_staging_* naming convention so application directories
        (agents/, web/, db/, tools/, instance/, .git/) can never be targeted."""
        if not folder_name or not isinstance(folder_name, str):
            return None
        folder_name = folder_name.strip()
        if not _STAGING_DIR_RE.fullmatch(folder_name):
            return None
        if ".." in folder_name or os.sep in folder_name or "/" in folder_name or (os.altsep and os.altsep in folder_name):
            return None
        root = os.path.realpath(PROJECT_ROOT)
        candidate = os.path.realpath(os.path.join(root, folder_name))
        try:
            if os.path.commonpath([os.path.normcase(root), os.path.normcase(candidate)]) != os.path.normcase(root):
                return None
        except ValueError:
            return None
        if os.path.normcase(candidate) == os.path.normcase(root):
            return None
        return candidate

    def resolve_staging_dir(folder_name):
        """Safely resolve a staging folder name to an absolute path guaranteed
        to be an existing investigation_staging_* directory under PROJECT_ROOT."""
        candidate = safe_staging_path(folder_name)
        if not candidate or not os.path.isdir(candidate) or os.path.islink(candidate):
            return None
        return candidate

    def _max_upload_extract_bytes():
        try:
            from agents.file_analysis.file_intake import MAX_TOTAL_EXTRACT_BYTES
            return MAX_TOTAL_EXTRACT_BYTES
        except Exception:
            return 750_000_000

    def _safe_extract_zip(zip_path: str, dest_dir: str, pwd=None):
        """Stream-extract a ZIP archive enforcing a real decompressed byte cap
        (never trusting spoofable central-directory file_size headers),
        blocking Zip-Slip traversal and symlink entries."""
        from core.utils import get_upload_limits
        limits = get_upload_limits()
        max_files = limits["max_host_zip_files"]
        cap = limits["max_host_zip_bytes"]
        real_dest = os.path.realpath(dest_dir)
        norm_dest = os.path.normcase(real_dest)
        extracted = []
        total_written = 0
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if max_files > 0 and len(infos) > max_files:
                raise ValueError(
                    f"ZIP archive contains {len(infos):,} entries (exceeds configured limit of {max_files:,}). "
                    "Adjust or set to 0 (Unlimited) in System Management -> Upload & Archive Limits."
                )
            for info in infos:
                if info.is_dir():
                    continue
                # Reject symlink entries in ZIP archives.
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    continue
                raw_name = info.filename.replace("\\", "/").lstrip("/")
                parts = [p for p in raw_name.split("/") if p not in ("", ".", "..")]
                if not parts:
                    continue
                # safe_unicode_filename (not secure_filename, which is
                # ASCII-only and destroys Hebrew/non-Latin member names) --
                # traversal is already blocked above (".."/"." stripped from
                # parts) and by the commonpath check below, so this only
                # needs to strip genuinely unsafe characters.
                safe_parts = [safe_unicode_filename(p, fallback=f"item_{len(extracted)}") for p in parts]
                rel_out = os.path.join(*safe_parts)
                out_path = os.path.realpath(os.path.join(real_dest, rel_out))
                try:
                    if os.path.commonpath([norm_dest, os.path.normcase(out_path)]) != norm_dest:
                        continue
                except ValueError:
                    continue
                os.makedirs(os.path.dirname(out_path), exist_ok=True)
                with zf.open(info, "r", pwd=pwd) as src_fh, open(out_path, "wb") as dst_fh:
                    while True:
                        chunk = src_fh.read(65536)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if cap > 0 and total_written > cap:
                            dst_fh.close()
                            try:
                                os.remove(out_path)
                            except OSError:
                                pass
                            raise ValueError(
                                f"ZIP extraction exceeded the configured decompression limit ({cap:,} bytes). "
                                "Adjust or set to 0 (Unlimited) in System Management -> Upload & Archive Limits."
                            )
                        dst_fh.write(chunk)
                extracted.append(rel_out)
        return extracted

    @app.route("/")
    def index_dashboard():
        return render_template("dashboard.html")

    @app.route("/topology")
    def topology_view():
        return render_template("topology.html")

    @app.route("/agents")
    def agents_control():
        return render_template("agents.html")

    @app.route("/findings")
    def findings_view():
        return render_template("findings.html")

    @app.route("/iocs")
    def iocs_view():
        return render_template("iocs.html")

    @app.route("/api/status", methods=["GET"])
    def get_status():
        with bridge._lock:
            execution_mode = bridge.execution_mode
            pipeline_status = bridge.pipeline_status
            active_investigation_id = bridge.active_investigation_id
            pending_count = len(bridge.pending_approvals)
            nodes_values = list(bridge.nodes.values())
            is_paused = bridge.is_paused

        has_master_report = False
        collection_progress = None
        if active_investigation_id:
            staging_path = resolve_staging_dir(active_investigation_id)
            if staging_path:
                has_master_report = os.path.isfile(os.path.join(staging_path, MASTER_REPORT_FILENAME))
                progress_path = os.path.join(staging_path, "collection_progress.json")
                if os.path.isfile(progress_path):
                    try:
                        with open(progress_path, "r", encoding="utf-8") as f:
                            p = json.load(f)
                        collection_progress = {
                            "completed_categories": len(p.get("completed_categories", [])),
                            "completed_steps": len(p.get("completed_steps", [])),
                            "scope": p.get("scope", "ALL"),
                            "stopped": bool(p.get("stopped")),
                        }
                    except Exception:
                        pass

        # Unified real-time progress object for Collecting & Investigation phases
        progress_info = {
            "phase": pipeline_status,
            "phase_label": "Idle",
            "percent": 0,
            "completed": 0,
            "total": 0,
            "current_step": "",
            "active_agents": [],
        }
        if pipeline_status in ("COLLECTING", "COLLECTION_STOPPED"):
            cp = collection_progress or {}
            scope_expected = {"ALL": 18, "WINDOWS": 16, "FILE": 8, "MEMORY": 2}
            c_scope = str(cp.get("scope", "ALL")).upper()
            total_steps = scope_expected.get(c_scope, 16)
            done_steps = int(cp.get("completed_categories", 0)) + int(cp.get("completed_steps", 0))
            if done_steps > total_steps:
                total_steps = done_steps + 1
            pct = min(98, max(4, int(round((done_steps / max(1, total_steps)) * 100)))) if done_steps > 0 else 5
            step_label = getattr(bridge, "current_collection_step", "") or "Initializing forensic collector..."
            if pipeline_status == "COLLECTION_STOPPED":
                step_label = f"Paused after {done_steps} step(s) -- click Continue Collecting to resume."
            progress_info = {
                "phase": pipeline_status,
                "phase_label": "Collecting Forensic Evidence" if pipeline_status == "COLLECTING" else "Collection Paused",
                "percent": pct,
                "completed": done_steps,
                "total": total_steps,
                "current_step": step_label,
                "active_agents": [],
            }
        elif pipeline_status in ("RUNNING", "PAUSED", "COMPLETED", "ERROR"):
            total_n = len(nodes_values)
            finished_n = sum(1 for n in nodes_values if n.get("state") in ("BLUE", "SKIPPED", "RED"))
            active_names = [n.get("label") or n.get("id", "") for n in nodes_values if n.get("state") == "GREEN"]
            waiting_names = [n.get("label") or n.get("id", "") for n in nodes_values if n.get("state") == "YELLOW"]
            if pipeline_status == "COMPLETED":
                pct = 100
                cur_step = "Investigation complete -- Executive Report ready."
            elif pipeline_status == "ERROR":
                pct = int(round((finished_n / max(1, total_n)) * 100))
                cur_step = "Pipeline stopped with an error -- inspect Live Logs below."
            else:
                pct = min(99, int(round((finished_n / max(1, total_n)) * 100)))
                if pipeline_status == "PAUSED":
                    cur_step = "Swarm paused -- click Resume to continue."
                elif waiting_names:
                    cur_step = f"Waiting for HITL approval: {', '.join(waiting_names[:3])}"
                elif active_names:
                    cur_step = f"Running: {', '.join(active_names[:3])}" + (f" (+{len(active_names)-3} more)" if len(active_names) > 3 else "")
                else:
                    cur_step = "Orchestrating AI Swarm agents..."
            progress_info = {
                "phase": pipeline_status,
                "phase_label": "AI Swarm Investigation" if pipeline_status != "COMPLETED" else "Investigation Complete",
                "percent": pct,
                "completed": finished_n,
                "total": total_n,
                "current_step": cur_step,
                "active_agents": active_names,
            }

        try:
            from core.vol_symbols import list_missing_symbols
            missing_vol_symbols = list_missing_symbols()
        except Exception:
            missing_vol_symbols = []

        return jsonify({
            "execution_mode": execution_mode,
            "pipeline_status": pipeline_status,
            "active_investigation_id": active_investigation_id,
            "pending_count": pending_count,
            "total_nodes": len(nodes_values),
            "approved_count": sum(1 for n in nodes_values if n["state"] == "BLUE"),
            "active_count": sum(1 for n in nodes_values if n["state"] in ["GREEN", "YELLOW"]),
            "is_paused": is_paused,
            "has_master_report": has_master_report,
            "collection_progress": collection_progress,
            "progress": progress_info,
            "missing_vol_symbols": missing_vol_symbols,
        })

    @app.route("/api/mode", methods=["POST"])
    def set_mode():
        data = _json_dict()
        raw_mode = data.get("mode", "SUPERVISED")
        new_mode = raw_mode.strip().upper() if isinstance(raw_mode, str) else ""
        if new_mode in ["SUPERVISED", "AUTOMATIC"]:
            bridge.execution_mode = new_mode
            bridge.log_event("SYSTEM", f"Global execution mode switched to: {new_mode}", level="WARN")
            if new_mode == "AUTOMATIC":
                # An agent already parked in send_to_dashboard_and_wait's
                # await event.wait() never re-checks execution_mode -- only
                # agents that haven't yet reached their HITL checkpoint see
                # the new flag. Auto-resolve every currently-pending approval
                # too, so switching to AUTOMATIC doesn't leave an in-flight
                # agent stuck waiting forever for a click that will never come.
                with bridge._lock:
                    pending_agent_names = list(bridge.pending_approvals.keys())
                for agent_name in pending_agent_names:
                    bridge.submit_hitl_decision(agent_name, "APPROVE")
            return jsonify({"success": True, "execution_mode": bridge.execution_mode})
        return jsonify({"success": False, "error": "Invalid mode"}), 400

    @app.route("/api/drives", methods=["GET"])
    def list_drives():
        return jsonify({"drives": bridge.get_available_drives()})

    @app.route("/api/browse-folder", methods=["GET"])
    def browse_folder():
        """Backs the in-app folder picker for 'investigate a specific
        folder' -- restricted to admin/analyst and blocks UNC paths."""
        user = current_user()
        if not user or user["role"] == "viewer":
            return jsonify({"success": False, "error": "Viewer accounts cannot browse server folders."}), 403
        path = (request.args.get("path") or "").strip()

        if not path:
            drives = bridge.get_available_drives()
            entries = [{"name": f"{d['letter']}:\\", "path": f"{d['letter']}:\\"} for d in drives]
            return jsonify({"success": True, "path": "", "parent": None, "entries": entries})

        if not _unc_path_allowed(path):
            return jsonify({"success": False, "error": "Network (UNC) paths are not permitted unless pre-approved in System Management -> Upload & Archive Limits."}), 400

        if len(path) == 2 and path[1] == ":":
            path += "\\"

        if not os.path.isdir(path):
            return jsonify({"success": False, "error": "Folder not found or inaccessible."}), 400

        try:
            entries = []
            with os.scandir(path) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            entries.append({"name": entry.name, "path": entry.path})
                    except OSError:
                        continue
            entries.sort(key=lambda e: e["name"].lower())
        except PermissionError:
            return jsonify({"success": False, "error": "Permission denied for this folder."}), 403
        except Exception:
            return jsonify({"success": False, "error": "Failed to read folder contents."}), 500

        _, tail = os.path.splitdrive(path)
        is_drive_root = tail in ("\\", "/", "")
        parent = "" if is_drive_root else os.path.dirname(path.rstrip("\\/"))

        return jsonify({"success": True, "path": path, "parent": parent, "entries": entries})

    @app.route("/api/investigations/existing", methods=["GET"])
    def list_existing_investigations():
        return jsonify({"investigations": bridge.get_existing_investigations(search_root=PROJECT_ROOT)})

    @app.route("/api/investigations/delete", methods=["POST"])
    def delete_investigation():
        data = _json_dict()
        folder_name = _str_strip(data.get("folder_name"))
        target = resolve_staging_dir(folder_name)
        if not target:
            return jsonify({"success": False, "error": "Investigation not found"}), 404
        with _pipeline_launch_lock:
            if bridge.pipeline_status in BUSY_PIPELINE_STATUSES and bridge.active_investigation_id == folder_name:
                return jsonify({"success": False, "error": "Cannot delete an active running investigation. Stop it first."}), 409
            try:
                shutil.rmtree(target)
                if bridge.active_investigation_id == folder_name:
                    bridge.active_investigation_id = None
            except Exception:
                return jsonify({"success": False, "error": "Failed to delete investigation directory."}), 500
        bridge.log_event("SYSTEM", f"Deleted investigation session: {folder_name} by {_actor()}", level="WARN")
        return jsonify({"success": True})

    def _audit(finding_id, action, actor, reason=None, details=None):
        with get_session() as session:
            session.add(AuditLogEntry(
                finding_id=finding_id, action=action, actor=actor or "Analyst", reason=reason,
                timestamp=datetime.now(timezone.utc).isoformat(), details=details,
            ))
        bridge.log_event("FINDINGS", f"[{finding_id}] {action} by {actor or 'Analyst'}"
                          + (f" -- {reason}" if reason else ""), level="HITL")

    _FILE_ANALYSIS_AGENT_IDS = {
        "File_Analysis_Father_Agent",
        "File_Intake_Classifier",
        "Binary_Analysis_SubMaster",
        "PeStudio_Static_Triage_Analyzer",
        "CAPA_Capability_Mapper",
        "Ghidra_Reverse_Engineering_Agent",
        "Document_Script_SubMaster",
        "Office_Macro_Analyzer",
        "PDF_Document_Analyzer",
        "Script_Deobfuscation_Analyzer",
        "LNK_Container_Analyzer",
        "YARA_Signature_Scanner",
        "File_Verdict_Correlator",
    }
    _SUSPICIOUS_FILE_EXTS = (
        ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".msi", ".msp", ".ocx",
        ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
        ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptm", ".rtf", ".pdf",
        ".lnk", ".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".jar", ".py", ".sh", ".elf", ".bin", ".dat",
    )
    _file_analysis_bg_lock = threading.Lock()
    _file_analysis_running = {"active": False}

    def _extract_finding_filename(filepath: str) -> str:
        if not filepath or not isinstance(filepath, str):
            return ""
        raw = filepath.strip().strip('"').strip("'")
        # Ignore registry paths and pure PID/address strings
        upper = raw.upper()
        if upper.startswith(("HKLM\\", "HKCU\\", "HKCR\\", "HKU\\", "HKCC\\", "HKEY_")):
            return ""
        # Handle "C:\path\evil.exe" or "evil.exe (args...)" or "PID 123 (evil.exe)"
        m_path = re.search(r'([A-Za-z0-9_.\- ]+\.[A-Za-z0-9]{2,5})\b', raw.replace("\\", "/").split("/")[-1])
        if not m_path:
            return ""
        name = m_path.group(1).strip()
        if any(name.lower().endswith(ext) for ext in _SUSPICIOUS_FILE_EXTS):
            return name
        return ""

    def _is_suspicious_file_finding(f: dict) -> str:
        """Return the suspicious filename if this finding points to a file that
        hasn't already been analyzed by the File & Malware Analysis tree."""
        if not isinstance(f, dict):
            return ""
        if f.get("agent_id") in _FILE_ANALYSIS_AGENT_IDS:
            return ""
        return _extract_finding_filename(f.get("filepath") or "")

    def _handoff_decisions_path(staging_abs: str) -> str:
        return os.path.join(staging_abs, ".file_handoff_decisions.json")

    def _load_handoff_decisions(staging_abs: str) -> dict:
        if not staging_abs:
            return {}
        p = _handoff_decisions_path(staging_abs)
        if not os.path.isfile(p):
            return {}
        try:
            with open(p, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save_handoff_decision(staging_abs: str, finding_id: str, decision: str) -> None:
        if not staging_abs:
            return
        p = _handoff_decisions_path(staging_abs)
        decisions = _load_handoff_decisions(staging_abs)
        decisions[finding_id] = decision
        try:
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(decisions, fh, indent=2)
        except OSError:
            pass

    def _find_staged_or_local_file(staging_abs: str, filepath: str, filename: str):
        """Locate a suspicious file inside the staging directory (*/raw/ or Extracted_Files/)
        or as an existing local non-UNC file on disk."""
        target_low = (filename or "").lower()
        if staging_abs and target_low:
            for root_dir, _dirs, files in os.walk(staging_abs):
                for fname in files:
                    if fname.lower() == target_low:
                        cand = os.path.join(root_dir, fname)
                        if os.path.isfile(cand) and not os.path.islink(cand):
                            return cand
        if filepath and isinstance(filepath, str):
            cleaned = filepath.strip().strip('"').strip("'")
            if cleaned and not _is_unc_path(cleaned) and os.path.isfile(cleaned) and not os.path.islink(cleaned):
                return cleaned
        return None

    def _trigger_file_analysis_background(staging_dir: str, reason_label: str = "Added file") -> dict:
        """Run FileAnalysisMaster on staging_dir in a background thread so newly added
        files or Finding-approved suspicious files are analyzed automatically."""
        staging_abs = resolve_staging_dir(staging_dir)
        if not staging_abs:
            return {"started": False, "error": "Invalid staging directory"}

        with _file_analysis_bg_lock:
            if _file_analysis_running["active"]:
                bridge.log_event(
                    "File_Analysis_Father_Agent",
                    f"File & Malware Analysis is already running -- '{reason_label}' is staged for analysis.",
                    level="INFO",
                )
                return {"started": True, "already_running": True}
            _file_analysis_running["active"] = True

        bridge.log_event(
            "File_Analysis_Father_Agent",
            f"Launching File & Malware Analysis agent ({reason_label}) on {staging_dir}...",
            level="INFO",
        )

        def _worker():
            manage_pipeline_status = False
            try:
                from agents.orchestrators.file_analysis_master import FileAnalysisMaster
                with _pipeline_launch_lock:
                    if bridge.pipeline_status not in BUSY_PIPELINE_STATUSES:
                        bridge.pipeline_status = "RUNNING"
                        manage_pipeline_status = True
                        if hasattr(bridge, "cancel_event"):
                            bridge.cancel_event.clear()
                        bridge.set_pause_state(False, announce=False)
                        bridge.active_investigation_id = staging_dir

                master = FileAnalysisMaster()
                asyncio.run(master.execute_investigation(staging_dir=staging_abs))
                bridge.save_snapshot(force=True)
                bridge.log_event(
                    "File_Analysis_Father_Agent",
                    f"File & Malware Analysis completed ({reason_label}) -- check Findings for results.",
                    level="INFO",
                )
                if manage_pipeline_status:
                    bridge.pipeline_status = "COMPLETED"
            except Exception as exc:
                bridge.log_event(
                    "File_Analysis_Father_Agent",
                    f"File & Malware Analysis encountered an error ({reason_label}): {exc}",
                    level="ERROR",
                )
                if manage_pipeline_status:
                    bridge.pipeline_status = "COMPLETED"
            finally:
                with _file_analysis_bg_lock:
                    _file_analysis_running["active"] = False

        threading.Thread(target=_worker, daemon=True).start()
        return {"started": True, "already_running": False}

    def _trigger_yara_rerun_background(staging_dir: str, reason_label: str = "Manual re-run") -> dict:
        """Re-run just the YARA Signature Scanner against already-staged
        files, without re-running the rest of File & Malware Analysis (static
        triage, reverse engineering, sandbox, ...). There's no other 're-run'
        entry point for YARA specifically -- this is useful, for example,
        after an analyst fixes/re-uploads a file that originally lost its
        real (Hebrew/non-ASCII) name during staging."""
        from pathlib import Path as _Path
        staging_abs = resolve_staging_dir(staging_dir)
        if not staging_abs:
            return {"started": False, "error": "Invalid staging directory"}

        with _file_analysis_bg_lock:
            if _file_analysis_running["active"]:
                return {"started": False, "error": "File & Malware Analysis is already running -- try again once it finishes."}
            _file_analysis_running["active"] = True

        bridge.log_event("YARA_Signature_Scanner", f"Re-running YARA scan ({reason_label}) on {staging_dir}...", level="INFO")

        def _worker():
            try:
                from agents.file_analysis.yara_scanner import YaraSignatureScannerAgent
                asyncio.run(YaraSignatureScannerAgent().process_task(_Path(staging_abs)))
                bridge.save_snapshot(force=True)
                bridge.log_event("YARA_Signature_Scanner", f"YARA re-scan completed ({reason_label}) -- check Findings for results.", level="INFO")
            except Exception as exc:
                bridge.log_event("YARA_Signature_Scanner", f"YARA re-scan failed ({reason_label}): {exc}", level="ERROR")
            finally:
                with _file_analysis_bg_lock:
                    _file_analysis_running["active"] = False

        threading.Thread(target=_worker, daemon=True).start()
        return {"started": True}

    @app.route("/api/investigation/rerun-yara", methods=["POST"])
    def rerun_yara_endpoint():
        data = _json_dict()
        staging_dir = _str_strip(data.get("staging_dir")) or bridge.active_investigation_id
        if not staging_dir or not resolve_staging_dir(staging_dir):
            return jsonify({"success": False, "error": "Invalid or unknown staging directory."}), 400
        res = _trigger_yara_rerun_background(staging_dir, reason_label=f"Requested by {_actor()}")
        if not res.get("started"):
            return jsonify({"success": False, "error": res.get("error", "Could not start YARA re-scan.")}), 409
        return jsonify({"success": True, "started": True})

    @app.route("/api/findings/count", methods=["GET"])
    def get_findings_count():
        """Cheap nav-badge endpoint: every page polls this (the badge lives
        in the shared navbar), so it must stay far lighter than the full
        /api/findings payload that only the Findings page itself needs."""
        findings = bridge.get_all_findings(include_deleted=True, include_excluded=True)
        active_count = sum(
            1 for f in findings
            if f.get("status") not in ("dismissed", "false_positive") and not f.get("excluded")
        )
        return jsonify({"active_count": active_count})

    @app.route("/api/findings", methods=["GET"])
    def get_findings():
        include_dismissed = request.args.get("include_dismissed", "false").lower() == "true"
        include_excluded = request.args.get("include_excluded", "false").lower() == "true"
        findings = bridge.get_all_findings(include_deleted=include_dismissed, include_excluded=include_excluded)
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "OTHER": 0}
        for f in findings:
            key = str(f.get("severity") or "").strip().upper()
            counts[key if key in counts else "OTHER"] += 1
        with get_session() as session:
            locks = {
                l.finding_id: l.locked_by for l in session.query(FindingLock).all() if not l.is_stale()
            }
        active_staging_abs = resolve_staging_dir(bridge.active_investigation_id) if bridge.active_investigation_id else None
        handoff_decisions = _load_handoff_decisions(active_staging_abs) if active_staging_abs else {}
        for f in findings:
            f["locked_by"] = locks.get(f["finding_id"])
            susp_name = _is_suspicious_file_finding(f)
            if susp_name:
                f["file_analysis_prompt"] = {
                    "eligible": True,
                    "filename": susp_name,
                    "decision": handoff_decisions.get(f["finding_id"]),
                }
            else:
                f["file_analysis_prompt"] = {"eligible": False, "filename": None, "decision": None}
        return jsonify({"findings": findings, "counts": counts, "total": len(findings)})

    @app.route("/api/findings/<finding_id>/file-analysis-decision", methods=["POST"])
    def finding_file_analysis_decision(finding_id):
        data = _json_dict()
        decision = _str_strip(data.get("decision")).lower()
        if decision not in ("yes", "no"):
            return jsonify({"success": False, "error": "decision must be 'yes' or 'no'"}), 400

        finding = bridge.get_finding_by_id(finding_id)
        if not finding:
            return jsonify({"success": False, "error": "Finding not found"}), 404

        staging_dir = bridge.active_investigation_id
        staging_abs = resolve_staging_dir(staging_dir) if staging_dir else None
        if not staging_abs:
            return jsonify({"success": False, "error": "No active investigation staging directory."}), 400

        filename = _is_suspicious_file_finding(finding) or os.path.basename((finding.get("filepath") or "").replace("\\", "/")) or "suspicious_file"

        if decision == "no":
            _save_handoff_decision(staging_abs, finding_id, "declined")
            _audit(finding_id, "file_analysis_declined", _actor(), reason=f"Declined File Analysis for {filename}")
            return jsonify({"success": True, "decision": "declined", "filename": filename})

        # decision == "yes": locate the file in staging or local disk and stage into ProgramDataList/raw
        located = _find_staged_or_local_file(staging_abs, finding.get("filepath") or "", filename)
        if not located:
            return jsonify({
                "success": True,
                "decision": "needs_upload",
                "needs_upload": True,
                "filename": filename,
                "message": f"'{filename}' is not staged locally yet -- select the file to upload and analyze it now.",
            })

        analysis_raw_dir = os.path.join(staging_abs, "ProgramDataList", "raw")
        os.makedirs(analysis_raw_dir, exist_ok=True)
        safe_name = safe_unicode_filename(os.path.basename(located), fallback="") or safe_unicode_filename(filename, fallback="suspicious_file.bin")
        dst_path = os.path.join(analysis_raw_dir, safe_name)
        if os.path.normcase(os.path.realpath(located)) != os.path.normcase(os.path.realpath(dst_path)):
            shutil.copy2(located, dst_path)

        _save_handoff_decision(staging_abs, finding_id, "sent")
        _audit(finding_id, "sent_to_file_analysis", _actor(), reason=f"Sent {safe_name} to File & Malware Analysis")
        run_res = _trigger_file_analysis_background(staging_dir, reason_label=f"Finding: {safe_name}")
        return jsonify({
            "success": True,
            "decision": "sent",
            "filename": safe_name,
            "already_running": bool(run_res.get("already_running")),
            "message": f"Sent '{safe_name}' to File & Malware Analysis agent!",
        })

    @app.route("/api/investigation/analyze-files", methods=["POST"])
    def trigger_file_analysis_endpoint():
        data = _json_dict()
        staging_dir = _str_strip(data.get("staging_dir")) or bridge.active_investigation_id
        if not staging_dir or not resolve_staging_dir(staging_dir):
            return jsonify({"success": False, "error": "Invalid or unknown staging directory."}), 400
        filenames = data.get("filenames")
        label = ", ".join(str(x) for x in filenames[:3]) if isinstance(filenames, list) and filenames else "Added file(s)"
        finding_id = _str_strip(data.get("finding_id"))
        if finding_id:
            _save_handoff_decision(resolve_staging_dir(staging_dir), finding_id, "sent")
            _audit(finding_id, "sent_to_file_analysis", _actor(), reason=f"Uploaded & sent {label} to File & Malware Analysis")
        res = _trigger_file_analysis_background(staging_dir, reason_label=label)
        if not res.get("started"):
            return jsonify({"success": False, "error": res.get("error", "Could not start File Analysis.")}), 400
        return jsonify({"success": True, **res})

    # ==========================================================================
    # FINDINGS -- status / dismiss / restore / assign / tags / MITRE / confidence
    # ==========================================================================

    @app.route("/api/findings/dismiss", methods=["POST"])
    def dismiss_finding():
        data = _json_dict()
        finding_id = data.get("finding_id")
        status = data.get("status", "dismissed")
        reason = _str_strip(data.get("reason"))
        actor = _actor()
        if not finding_id or not isinstance(finding_id, str) or not isinstance(status, str) or status not in _VALID_DISMISS_STATUSES:
            return jsonify({"success": False, "error": "Missing finding_id or invalid status"}), 400

        with get_session() as session:
            overlay = session.get(FindingOverlay, finding_id) or FindingOverlay(finding_id=finding_id)
            overlay.status = status
            overlay.dismissed_by = actor
            overlay.dismissed_reason = reason
            overlay.dismissed_at = datetime.now(timezone.utc).isoformat()
            overlay.updated_at = overlay.dismissed_at
            session.merge(overlay)

        _audit(finding_id, status, actor, reason)
        return jsonify({"success": True})

    @app.route("/api/findings/bulk-dismiss", methods=["POST"])
    def bulk_dismiss_findings():
        data = _json_dict()
        finding_ids, err = _validate_str_list(data.get("finding_ids"), "finding_ids")
        status = data.get("status", "dismissed")
        reason = _str_strip(data.get("reason"))
        actor = _actor()
        if err or not finding_ids or not isinstance(status, str) or status not in _VALID_DISMISS_STATUSES:
            return jsonify({"success": False, "error": err or "No findings selected or invalid status"}), 400

        now = datetime.now(timezone.utc).isoformat()
        with get_session() as session:
            for finding_id in finding_ids:
                overlay = session.get(FindingOverlay, finding_id) or FindingOverlay(finding_id=finding_id)
                overlay.status = status
                overlay.dismissed_by = actor
                overlay.dismissed_reason = reason
                overlay.dismissed_at = now
                overlay.updated_at = now
                session.merge(overlay)
        for finding_id in finding_ids:
            _audit(finding_id, status, actor, reason)
        return jsonify({"success": True, "count": len(finding_ids)})

    @app.route("/api/findings/restore", methods=["POST"])
    def restore_finding():
        data = _json_dict()
        finding_id = data.get("finding_id")
        actor = _actor()
        if not finding_id or not isinstance(finding_id, str):
            return jsonify({"success": False, "error": "Missing finding_id"}), 400
        with get_session() as session:
            overlay = session.get(FindingOverlay, finding_id) or FindingOverlay(finding_id=finding_id)
            overlay.status = "new"
            overlay.dismissed_by = None
            overlay.dismissed_reason = None
            overlay.dismissed_at = None
            overlay.updated_at = datetime.now(timezone.utc).isoformat()
            session.merge(overlay)
        _audit(finding_id, "restored", actor)
        return jsonify({"success": True})

    @app.route("/api/findings/delete", methods=["POST"])
    def delete_finding_permanently():
        data = _json_dict()
        finding_id = data.get("finding_id")
        reason = _str_strip(data.get("reason"))
        actor = _actor()
        if not finding_id or not isinstance(finding_id, str):
            return jsonify({"success": False, "error": "Missing finding_id"}), 400

        finding = bridge.get_finding_by_id(finding_id)
        if not finding:
            return jsonify({"success": False, "error": "Finding not found"}), 404

        now = datetime.now(timezone.utc).isoformat()
        with get_session() as session:
            if finding.get("source") == "manual":
                manual_row = session.get(ManualFinding, finding_id)
                if manual_row:
                    session.delete(manual_row)
            overlay = session.get(FindingOverlay, finding_id) or FindingOverlay(finding_id=finding_id)
            overlay.status = "deleted"
            overlay.dismissed_by = actor
            overlay.dismissed_reason = reason or "Permanently deleted"
            overlay.dismissed_at = now
            overlay.updated_at = now
            session.merge(overlay)

        _audit(finding_id, "deleted_permanently", actor, reason)
        return jsonify({"success": True})

    @app.route("/api/findings/bulk-delete", methods=["POST"])
    def bulk_delete_findings_permanently():
        data = _json_dict()
        finding_ids, err = _validate_str_list(data.get("finding_ids"), "finding_ids")
        reason = _str_strip(data.get("reason"))
        actor = _actor()
        if err or not finding_ids:
            return jsonify({"success": False, "error": err or "No findings selected"}), 400

        now = datetime.now(timezone.utc).isoformat()
        deleted_ids = []
        with get_session() as session:
            for finding_id in finding_ids:
                finding = bridge.get_finding_by_id(finding_id)
                if not finding:
                    continue
                if finding.get("source") == "manual":
                    manual_row = session.get(ManualFinding, finding_id)
                    if manual_row:
                        session.delete(manual_row)
                overlay = session.get(FindingOverlay, finding_id) or FindingOverlay(finding_id=finding_id)
                overlay.status = "deleted"
                overlay.dismissed_by = actor
                overlay.dismissed_reason = reason or "Permanently deleted"
                overlay.dismissed_at = now
                overlay.updated_at = now
                session.merge(overlay)
                deleted_ids.append(finding_id)
        for finding_id in deleted_ids:
            _audit(finding_id, "deleted_permanently", actor, reason)
        return jsonify({"success": True, "count": len(deleted_ids)})

    @app.route("/api/findings/assign", methods=["POST"])
    def assign_finding():
        data = _json_dict()
        finding_id = data.get("finding_id")
        assigned_to = _str_strip(data.get("assigned_to")) or None
        actor = _actor()
        if not finding_id or not isinstance(finding_id, str):
            return jsonify({"success": False, "error": "Missing finding_id"}), 400
        with get_session() as session:
            overlay = session.get(FindingOverlay, finding_id) or FindingOverlay(finding_id=finding_id)
            overlay.assigned_to = assigned_to
            overlay.updated_at = datetime.now(timezone.utc).isoformat()
            session.merge(overlay)
        _audit(finding_id, "assigned", actor, reason=f"assigned_to={assigned_to}")
        return jsonify({"success": True})

    @app.route("/api/findings/tag", methods=["POST"])
    def tag_finding():
        data = _json_dict()
        finding_id = data.get("finding_id")
        tags = data.get("tags")
        if not finding_id or not isinstance(finding_id, str) or not isinstance(tags, list):
            return jsonify({"success": False, "error": "Missing finding_id or tags (must be a list)"}), 400
        with get_session() as session:
            overlay = session.get(FindingOverlay, finding_id) or FindingOverlay(finding_id=finding_id)
            overlay.tags = list(dict.fromkeys([str(t).strip() for t in tags if str(t).strip()]))
            overlay.updated_at = datetime.now(timezone.utc).isoformat()
            session.merge(overlay)
        return jsonify({"success": True})

    @app.route("/api/findings/bulk-tag", methods=["POST"])
    def bulk_tag_findings():
        data = _json_dict()
        finding_ids, err = _validate_str_list(data.get("finding_ids"), "finding_ids")
        if err or not finding_ids:
            return jsonify({"success": False, "error": err or "Missing finding_ids"}), 400
        add_tags, tag_err = _validate_str_list(data.get("add_tags"), "add_tags")
        if tag_err or not add_tags:
            return jsonify({"success": False, "error": tag_err or "Missing add_tags"}), 400
        now = datetime.now(timezone.utc).isoformat()
        with get_session() as session:
            for finding_id in finding_ids:
                overlay = session.get(FindingOverlay, finding_id) or FindingOverlay(finding_id=finding_id)
                overlay.tags = list(dict.fromkeys((overlay.tags or []) + add_tags))
                overlay.updated_at = now
                session.merge(overlay)
        return jsonify({"success": True, "count": len(finding_ids)})

    @app.route("/api/findings/mitre", methods=["POST"])
    def set_finding_mitre():
        data = _json_dict()
        finding_id = data.get("finding_id")
        techniques = data.get("mitre_techniques")
        if not finding_id or not isinstance(finding_id, str) or not isinstance(techniques, list):
            return jsonify({"success": False, "error": "Missing finding_id or mitre_techniques (must be a list)"}), 400
        with get_session() as session:
            overlay = session.get(FindingOverlay, finding_id) or FindingOverlay(finding_id=finding_id)
            overlay.mitre_techniques = list(dict.fromkeys([str(t).strip() for t in techniques if str(t).strip()]))
            overlay.updated_at = datetime.now(timezone.utc).isoformat()
            session.merge(overlay)
        return jsonify({"success": True})

    @app.route("/api/findings/mitre-lookup", methods=["GET"])
    def mitre_lookup():
        return jsonify({"techniques": finding_utils.mitre_lookup()})

    @app.route("/api/findings/confidence", methods=["POST"])
    def set_finding_confidence():
        data = _json_dict()
        finding_id = data.get("finding_id")
        confidence = data.get("confidence")
        if not finding_id or not isinstance(finding_id, str) or confidence is None:
            return jsonify({"success": False, "error": "Missing finding_id or confidence"}), 400
        try:
            confidence = float(confidence)
            if not math.isfinite(confidence):
                return jsonify({"success": False, "error": "confidence must be a finite number 0-100"}), 400
            confidence = max(0, min(100, confidence))
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "confidence must be a number 0-100"}), 400
        with get_session() as session:
            overlay = session.get(FindingOverlay, finding_id) or FindingOverlay(finding_id=finding_id)
            overlay.confidence = confidence
            overlay.updated_at = datetime.now(timezone.utc).isoformat()
            session.merge(overlay)
        return jsonify({"success": True})

    @app.route("/api/findings/cluster", methods=["POST"])
    def cluster_findings():
        data = _json_dict()
        finding_ids, err = _validate_str_list(data.get("finding_ids"), "finding_ids")
        if err or len(finding_ids) < 2:
            return jsonify({"success": False, "error": err or "Select at least 2 findings to merge"}), 400
        cluster_id = "manual-" + uuid.uuid4().hex[:12]
        now = datetime.now(timezone.utc).isoformat()
        with get_session() as session:
            for finding_id in finding_ids:
                overlay = session.get(FindingOverlay, finding_id) or FindingOverlay(finding_id=finding_id)
                overlay.cluster_id = cluster_id
                overlay.updated_at = now
                session.merge(overlay)
        return jsonify({"success": True, "cluster_id": cluster_id})

    # ==========================================================================
    # FINDINGS -- manual entry
    # ==========================================================================

    @app.route("/api/findings/manual", methods=["POST"])
    def add_manual_finding():
        data = _json_dict()
        anomaly_type = _str_strip(data.get("anomaly_type"))
        severity = _str_strip(data.get("severity"), "Medium") or "Medium"
        justification = _str_strip(data.get("justification"))
        if not anomaly_type or not justification:
            return jsonify({"success": False, "error": "anomaly_type and justification are required"}), 400

        finding_id = "manual-" + uuid.uuid4().hex[:16]
        now = datetime.now(timezone.utc).isoformat()
        with get_session() as session:
            session.add(ManualFinding(
                finding_id=finding_id,
                case_staging_dir=bridge.active_investigation_id,
                agent_label=_str_strip(data.get("agent_label"), "Manual Entry") or "Manual Entry",
                filepath=_str_strip(data.get("filepath")) or None,
                anomaly_type=anomaly_type,
                severity=severity,
                justification=justification,
                recommended_action=_str_strip(data.get("recommended_action")),
                artifact_note=_str_strip(data.get("artifact_note")) or None,
                created_by=_actor(),
                created_at=now,
            ))
        _audit(finding_id, "created_manual", _actor())
        return jsonify({"success": True, "finding_id": finding_id})

    # ==========================================================================
    # FINDINGS -- comments, locks (poll-based presence), audit log
    # ==========================================================================

    @app.route("/api/findings/<finding_id>/comments", methods=["GET"])
    def get_finding_comments(finding_id):
        with get_session() as session:
            rows = session.query(FindingComment).filter(
                FindingComment.finding_id == finding_id
            ).order_by(FindingComment.id.asc()).all()
            return jsonify({"comments": [
                {"id": r.id, "author": r.author, "body": r.body, "created_at": r.created_at} for r in rows
            ]})

    @app.route("/api/findings/<finding_id>/comments", methods=["POST"])
    def add_finding_comment(finding_id):
        data = _json_dict()
        body = _str_strip(data.get("body"))
        author = _actor()
        if not body:
            return jsonify({"success": False, "error": "Comment body is required"}), 400
        with get_session() as session:
            session.add(FindingComment(
                finding_id=finding_id, author=author, body=body,
                created_at=datetime.now(timezone.utc).isoformat(),
            ))
        return jsonify({"success": True})

    @app.route("/api/findings/<finding_id>/audit-log", methods=["GET"])
    def get_finding_audit_log(finding_id):
        with get_session() as session:
            rows = session.query(AuditLogEntry).filter(
                AuditLogEntry.finding_id == finding_id
            ).order_by(AuditLogEntry.id.asc()).all()
            return jsonify({"entries": [
                {"action": r.action, "actor": r.actor, "reason": r.reason, "timestamp": r.timestamp,
                 "details": r.details} for r in rows
            ]})

    @app.route("/api/findings/<finding_id>/lock", methods=["POST"])
    def heartbeat_finding_lock(finding_id):
        actor = _actor()
        now = time.time()
        try:
            with get_session() as session:
                lock = session.get(FindingLock, finding_id)
                if lock and not lock.is_stale() and lock.locked_by != actor:
                    return jsonify({"success": False, "locked_by": lock.locked_by}), 409
                if lock is None:
                    lock = FindingLock(finding_id=finding_id, locked_by=actor, locked_at=now)
                    session.add(lock)
                else:
                    lock.locked_by = actor
                    lock.locked_at = now
        except IntegrityError:
            with get_session() as session:
                existing = session.get(FindingLock, finding_id)
                locked_by = existing.locked_by if existing else "another analyst"
            return jsonify({"success": False, "locked_by": locked_by}), 409
        return jsonify({"success": True})

    @app.route("/api/findings/<finding_id>/lock", methods=["DELETE"])
    def release_finding_lock(finding_id):
        user = current_user()
        actor = _actor()
        with get_session() as session:
            lock = session.get(FindingLock, finding_id)
            if lock:
                if lock.locked_by != actor and (not user or user["role"] != "admin") and not lock.is_stale():
                    return jsonify({"success": False, "error": "Lock is held by another analyst"}), 403
                session.delete(lock)
        return jsonify({"success": True})

    # ==========================================================================
    # FINDINGS -- pivot / hunt links, timeline correlation
    # ==========================================================================

    @app.route("/api/findings/pivot", methods=["GET"])
    def get_pivot_links():
        value = (request.args.get("value") or "").strip()
        if not value:
            return jsonify({"success": False, "error": "Missing value"}), 400
        return jsonify({"value": value, "links": finding_utils.build_pivot_links(value)})

    def _resolve_staging_artifact_file(filepath) -> str:
        """Return the real path iff `filepath` resolves inside one of PROJECT_ROOT's
        investigation_staging_* directories and is an existing regular file."""
        if not filepath or not isinstance(filepath, str) or _is_unc_path(filepath):
            return ""
        try:
            real_root = os.path.realpath(PROJECT_ROOT)
            real_path = os.path.realpath(filepath)
            norm_root = os.path.normcase(real_root)
            norm_path = os.path.normcase(real_path)
            if os.path.commonpath([norm_root, norm_path]) != norm_root or norm_path == norm_root:
                return ""
            rel = os.path.relpath(real_path, real_root)
            top_dir = rel.split(os.sep)[0]
            if not _STAGING_DIR_RE.fullmatch(top_dir):
                return ""
            if not os.path.isfile(real_path):
                return ""
            return real_path
        except (ValueError, OSError):
            return ""

    @app.route("/api/findings/<finding_id>/timeline-context", methods=["GET"])
    def get_finding_timeline_context(finding_id):
        """Best-effort temporal context for a finding: if its artifact path
        resolves inside an investigation_staging_* directory under PROJECT_ROOT,
        derive filesystem timestamps from it."""
        finding = bridge.get_finding_by_id(finding_id)
        if not finding:
            return jsonify({"success": False, "error": "Finding not found"}), 404
        resolved_path = _resolve_staging_artifact_file(finding.get("filepath"))
        if not resolved_path:
            return jsonify({
                "success": True, "available": False,
                "note": "No on-disk artifact path available inside investigation staging for this finding to derive timestamps from.",
            })
        try:
            stats = os.stat(resolved_path)
            return jsonify({
                "success": True, "available": True,
                "created_utc": datetime.fromtimestamp(stats.st_ctime, tz=timezone.utc).isoformat(),
                "modified_utc": datetime.fromtimestamp(stats.st_mtime, tz=timezone.utc).isoformat(),
                "accessed_utc": datetime.fromtimestamp(stats.st_atime, tz=timezone.utc).isoformat(),
                "note": "Derived from filesystem metadata; no super-timeline store exists to cross-reference.",
            })
        except Exception as e:
            return jsonify({"success": False, "error": str(e)}), 500

    # ==========================================================================
    # IOCs -- save as IOC, local library, export
    # ==========================================================================

    @app.route("/api/findings/save-as-ioc", methods=["POST"])
    def save_findings_as_ioc():
        data = _json_dict()
        finding_ids, err = _validate_str_list(data.get("finding_ids"), "finding_ids")
        tlp = _str_strip(data.get("tlp"), "amber") or "amber"
        actor = _actor()
        if err or not finding_ids:
            return jsonify({"success": False, "error": err or "No findings selected"}), 400

        created = []
        audit_pairs = []
        now = datetime.now(timezone.utc).isoformat()
        with get_session() as session:
            for finding_id in finding_ids:
                finding = bridge.get_finding_by_id(finding_id)
                if not finding:
                    continue
                value = finding.get("filepath") or finding.get("anomaly_type")
                if not value:
                    continue
                ioc_type = finding_utils.classify_ioc_type(value)
                ioc_id = "ioc-" + uuid.uuid4().hex[:16]
                session.add(LocalIOC(
                    ioc_id=ioc_id, ioc_type=ioc_type, value=value, source_finding_id=finding_id,
                    case_staging_dir=bridge.active_investigation_id, tlp=tlp, added_by=actor,
                    added_at=now, notes=finding.get("justification"),
                ))
                created.append(ioc_id)
                audit_pairs.append((finding_id, ioc_id))
        for finding_id, ioc_id in audit_pairs:
            _audit(finding_id, "saved_as_ioc", actor, details={"ioc_id": ioc_id})
        return jsonify({"success": True, "created_ioc_ids": created})

    @app.route("/api/iocs", methods=["GET"])
    def list_iocs():
        with get_session() as session:
            rows = session.query(LocalIOC).order_by(LocalIOC.added_at.desc()).all()
            return jsonify({"iocs": [
                {"ioc_id": r.ioc_id, "ioc_type": r.ioc_type, "value": r.value,
                 "source_finding_id": r.source_finding_id, "tlp": r.tlp, "added_by": r.added_by,
                 "added_at": r.added_at, "notes": r.notes} for r in rows
            ]})

    @app.route("/api/iocs/<ioc_id>", methods=["DELETE"])
    def delete_ioc(ioc_id):
        with get_session() as session:
            row = session.get(LocalIOC, ioc_id)
            if not row:
                return jsonify({"success": False, "error": "IOC not found"}), 404
            session.delete(row)
        return jsonify({"success": True})

    @app.route("/api/iocs/export", methods=["GET"])
    def export_iocs():
        fmt = request.args.get("format", "csv").lower()
        with get_session() as session:
            iocs = [
                {"ioc_id": r.ioc_id, "ioc_type": r.ioc_type, "value": r.value,
                 "source_finding_id": r.source_finding_id, "tlp": r.tlp, "added_by": r.added_by,
                 "added_at": r.added_at, "notes": r.notes}
                for r in session.query(LocalIOC).all()
            ]
        if not iocs:
            return jsonify({"success": False, "error": "No IOCs saved yet"}), 404

        if fmt == "stix":
            body = finding_utils.build_stix_bundle(iocs)
            return Response(body, mimetype="application/json",
                             headers={"Content-Disposition": "attachment; filename=iocs_stix_bundle.json"})
        if fmt == "misp":
            body = json.dumps(finding_utils.build_misp_shaped_json(iocs, "IAI investigation IOC export"), indent=2)
            return Response(body, mimetype="application/json",
                             headers={"Content-Disposition": "attachment; filename=iocs_misp_event.json"})
        if fmt == "json":
            return Response(json.dumps(iocs, indent=2), mimetype="application/json",
                             headers={"Content-Disposition": "attachment; filename=iocs.json"})

        import csv, io
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["ioc_id", "ioc_type", "value", "source_finding_id", "tlp",
                                                    "added_by", "added_at", "notes"])
        writer.writeheader()
        writer.writerows(finding_utils.csv_safe_row(r) for r in iocs)
        return Response(buf.getvalue(), mimetype="text/csv",
                         headers={"Content-Disposition": "attachment; filename=iocs.csv"})

    # ==========================================================================
    # FINDINGS -- export to report
    # ==========================================================================

    @app.route("/api/findings/export", methods=["POST"])
    def export_findings_report():
        data = _json_dict()
        raw_ids = data.get("finding_ids")
        if raw_ids is not None:
            finding_ids, err = _validate_str_list(raw_ids, "finding_ids")
            if err:
                return jsonify({"success": False, "error": err}), 400
        else:
            finding_ids = []
        raw_fmt = data.get("format", "markdown")
        fmt = raw_fmt.strip().lower() if isinstance(raw_fmt, str) else "markdown"
        template = data.get("template", "technical_forensic")
        if not isinstance(template, str):
            template = "technical_forensic"
        redact_pii = bool(data.get("redact_pii", False))
        include_chain_of_custody = bool(data.get("include_chain_of_custody", True))

        all_findings = {f["finding_id"]: f for f in bridge.get_all_findings(include_deleted=True)}
        selected = [all_findings[fid] for fid in finding_ids if fid in all_findings] if finding_ids \
            else list(all_findings.values())
        if not selected:
            return jsonify({"success": False, "error": "No matching findings to export"}), 404
        if redact_pii:
            selected = [finding_utils.redact_finding(f) for f in selected]

        case_label = bridge.active_investigation_id or "Unknown investigation"

        if fmt == "csv":
            body = finding_utils.render_report_csv(selected)
            return Response(body, mimetype="text/csv",
                             headers={"Content-Disposition": "attachment; filename=findings_report.csv"})
        if fmt == "json":
            return Response(json.dumps(selected, indent=2), mimetype="application/json",
                             headers={"Content-Disposition": "attachment; filename=findings_report.json"})

        body = finding_utils.render_report_markdown(selected, template, case_label, include_chain_of_custody)
        return Response(body, mimetype="text/markdown",
                         headers={"Content-Disposition": "attachment; filename=findings_report.md"})

    @app.route("/api/findings/ai-summary", methods=["POST"])
    def generate_findings_ai_summary():
        """Findings page 'Generate Summary': an LLM-grounded summary of the
        current findings + any log errors/warnings, cleanly reformatted."""
        from core.ai_summary import generate_ai_summary_markdown
        try:
            summary_md = asyncio.run(generate_ai_summary_markdown(bridge))
            return jsonify({"success": True, "summary_markdown": summary_md})
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 502

    @app.route("/api/investigation/report/ai-summary", methods=["GET"])
    def download_ai_summary_report():
        """Dashboard 'Download Report': the AI-Prettified / Analyzed Summary
        export, alongside the existing raw JSON download -- rendered as
        clean HTML or converted to PDF."""
        from core.ai_summary import generate_ai_summary_markdown, render_summary_html, render_summary_pdf
        fmt = (request.args.get("format") or "html").strip().lower()
        if fmt not in ("html", "pdf"):
            return jsonify({"success": False, "error": "format must be 'html' or 'pdf'."}), 400
        try:
            summary_md = asyncio.run(generate_ai_summary_markdown(bridge))
        except Exception as exc:
            return jsonify({"success": False, "error": str(exc)}), 502

        case_label = bridge.active_investigation_id or "Unknown investigation"
        html_str = render_summary_html(summary_md, title=f"AI Investigation Summary -- {case_label}")
        if fmt == "html":
            return Response(html_str, mimetype="text/html",
                             headers={"Content-Disposition": "attachment; filename=ai_investigation_summary.html"})
        try:
            pdf_bytes = render_summary_pdf(html_str)
        except Exception as exc:
            return jsonify({"success": False, "error": f"PDF rendering failed: {exc}"}), 500
        return Response(pdf_bytes, mimetype="application/pdf",
                         headers={"Content-Disposition": "attachment; filename=ai_investigation_summary.pdf"})

    # ==========================================================================
    # FINDINGS -- agent enrichment ("Deep Analyze with Agent")
    # ==========================================================================

    @app.route("/api/findings/<finding_id>/enrich", methods=["POST"])
    def enrich_finding(finding_id):
        data = _json_dict()
        raw_action = data.get("action", "deep_analyze")
        action = raw_action.strip() if isinstance(raw_action, str) and raw_action.strip() else "deep_analyze"
        finding = bridge.get_finding_by_id(finding_id)
        if not finding:
            return jsonify({"success": False, "error": "Finding not found"}), 404
        if finding.get("source") != "agent":
            return jsonify({"success": False, "error": "Only agent-derived findings can be re-analyzed"}), 400

        agent_id = finding["agent_id"]
        origin_inv_id = bridge.active_investigation_id
        job_id = "job-" + uuid.uuid4().hex[:16]
        now = datetime.now(timezone.utc).isoformat()
        with get_session() as session:
            session.add(EnrichmentJob(
                job_id=job_id, finding_id=finding_id, agent_id=agent_id, action=action,
                status="queued", submitted_at=now,
            ))

        def run_enrichment():
            with get_session() as session:
                job = session.get(EnrichmentJob, job_id)
                job.status = "running"
                session.merge(job)
            try:
                with bridge._lock:
                    state = dict(bridge.agent_states.get(agent_id, {}))
                raw_data_parsed = state.get("raw_data_parsed")
                prior_ai_analysis = dict(state.get("ai_analysis") or {})
                result = asyncio.run(finding_utils.run_deep_analysis(
                    finding.get("agent_label", agent_id), raw_data_parsed, prior_ai_analysis, action
                ))
                if result.get("error"):
                    raise RuntimeError(result.get("raw_exception", result["error"]))

                new_anomalies = result.get("anomalies_found") or []
                if isinstance(new_anomalies, list) and new_anomalies:
                    with bridge._lock:
                        if origin_inv_id and bridge.active_investigation_id == origin_inv_id:
                            cur_state = dict(bridge.agent_states.get(agent_id, {}))
                            cur_ai = cur_state.get("ai_analysis") or prior_ai_analysis
                            merged = list(cur_ai.get("anomalies_found") or []) + new_anomalies
                            cur_state["ai_analysis"] = {
                                **cur_ai,
                                "anomalies_found": merged,
                                "summary": result.get("summary", cur_ai.get("summary", "")),
                            }
                            bridge.agent_states[agent_id] = cur_state
                            bridge.save_snapshot(force=True)

                summary = result.get("summary") or "Deep analysis completed with no summary returned."
                with get_session() as session:
                    job = session.get(EnrichmentJob, job_id)
                    job.status = "succeeded"
                    job.completed_at = datetime.now(timezone.utc).isoformat()
                    job.result_summary = summary
                    session.merge(job)
                bridge.log_event(agent_id, f"Deep analysis ({action}) completed: {summary}", level="INFO")
            except Exception as e:
                with get_session() as session:
                    job = session.get(EnrichmentJob, job_id)
                    job.status = "failed"
                    job.completed_at = datetime.now(timezone.utc).isoformat()
                    job.error = str(e)
                    session.merge(job)
                bridge.log_event(agent_id, f"Deep analysis ({action}) failed: {e}", level="ERROR")

        threading.Thread(target=run_enrichment, daemon=True).start()
        return jsonify({"success": True, "job_id": job_id})

    @app.route("/api/enrichment-jobs/<job_id>", methods=["GET"])
    def get_enrichment_job(job_id):
        with get_session() as session:
            job = session.get(EnrichmentJob, job_id)
            if not job:
                return jsonify({"success": False, "error": "Job not found"}), 404
            return jsonify({
                "job_id": job.job_id, "finding_id": job.finding_id, "status": job.status,
                "submitted_at": job.submitted_at, "completed_at": job.completed_at,
                "result_summary": job.result_summary, "error": job.error,
            })

    @app.route("/api/findings/<finding_id>/enrichment-jobs", methods=["GET"])
    def list_finding_enrichment_jobs(finding_id):
        with get_session() as session:
            rows = session.query(EnrichmentJob).filter(
                EnrichmentJob.finding_id == finding_id
            ).order_by(EnrichmentJob.submitted_at.desc()).all()
            return jsonify({"jobs": [
                {"job_id": r.job_id, "action": r.action, "status": r.status, "submitted_at": r.submitted_at,
                 "completed_at": r.completed_at, "result_summary": r.result_summary, "error": r.error}
                for r in rows
            ]})

    # ==========================================================================
    # SAVED VIEWS
    # ==========================================================================

    @app.route("/api/saved-views", methods=["GET"])
    def list_saved_views():
        with get_session() as session:
            rows = session.query(SavedView).order_by(SavedView.created_at.desc()).all()
            return jsonify({"views": [
                {"id": r.id, "name": r.name, "filters": r.filters, "created_by": r.created_by,
                 "created_at": r.created_at} for r in rows
            ]})

    @app.route("/api/saved-views", methods=["POST"])
    def create_saved_view():
        data = _json_dict()
        name = _str_strip(data.get("name"))
        if not name:
            return jsonify({"success": False, "error": "Name is required"}), 400
        filters = data.get("filters")
        if not isinstance(filters, dict):
            filters = {}
        with get_session() as session:
            view = SavedView(name=name, filters=filters,
                              created_by=_actor(),
                              created_at=datetime.now(timezone.utc).isoformat())
            session.add(view)
            session.flush()
            return jsonify({"success": True, "id": view.id})

    @app.route("/api/saved-views/<int:view_id>", methods=["DELETE"])
    def delete_saved_view(view_id):
        with get_session() as session:
            row = session.get(SavedView, view_id)
            if not row:
                return jsonify({"success": False, "error": "View not found"}), 404
            session.delete(row)
        return jsonify({"success": True})

    @app.route("/api/investigation/report", methods=["GET"])
    def download_investigation_report():
        folder_name = request.args.get("staging_dir", "").strip()
        filename = request.args.get("file", MASTER_REPORT_FILENAME).strip()

        staging_path = resolve_staging_dir(folder_name)
        if not staging_path:
            return jsonify({"success": False, "error": "Invalid or unknown staging directory"}), 404
        if filename not in ALLOWED_REPORT_FILENAMES:
            return jsonify({"success": False, "error": "Unknown report file"}), 400
        if not os.path.isfile(os.path.join(staging_path, filename)):
            return jsonify({"success": False, "error": f"{filename} does not exist yet for this investigation"}), 404

        return send_from_directory(staging_path, filename, as_attachment=True)

    @app.route("/api/topology", methods=["GET"])
    def get_topology():
        return jsonify(bridge.get_topology())

    @app.route("/api/logs", methods=["GET"])
    def get_logs():
        # Incremental fetch: ?since_seq=<N> returns only entries with
        # seq > N instead of the entire (up to 2000-entry) buffer, so the
        # 2s dashboard poll stays cheap once a session has caught up.
        # Omit since_seq (or send 0) for the full buffer, e.g. on first load.
        try:
            since_seq = int(request.args.get("since_seq", 0))
        except (TypeError, ValueError):
            since_seq = 0
        with bridge._lock:
            logs_copy = list(bridge.logs)
            latest_seq = bridge._log_seq_counter
        if since_seq > 0:
            logs_copy = [e for e in logs_copy if e.get("seq", 0) > since_seq]
        return jsonify({"logs": logs_copy, "latest_seq": latest_seq})

    # ==========================================================================
    # LIVE INVESTIGATION LOG STREAM — ALL-IN-ONE SYSTEM AI COPILOT
    # ==========================================================================

    @app.route("/api/investigation/log-chat", methods=["POST"])
    def investigation_log_chat():
        from core.copilot_context import build_full_system_copilot_prompt
        from core.llm_config import create_offline_openai_client, get_active_llm_config
        data = _json_dict()
        user_message = _str_strip(data.get("message"))
        if not user_message:
            return jsonify({"success": False, "error": "Message cannot be empty."}), 400
        if len(user_message) > 4000:
            user_message = user_message[:4000]

        raw_history = data.get("history") if isinstance(data.get("history"), list) else []
        history_msgs = []
        for turn in raw_history[-8:]:
            if isinstance(turn, dict) and turn.get("role") in ("user", "assistant") and isinstance(turn.get("content"), str):
                history_msgs.append({"role": turn["role"], "content": turn["content"][:2000]})

        cfg = get_active_llm_config()
        base_url = str(cfg.get("base_url") or "").strip()
        model_name = str(cfg.get("model_name") or "").strip()
        if not base_url or not model_name:
            return jsonify({
                "success": False,
                "error": "No LLM provider configured. Configure one in System Management -> LLM Provider Configuration.",
            }), 400

        ctx = build_full_system_copilot_prompt(
            app=app,
            bridge=bridge,
            project_root=PROJECT_ROOT,
            resolve_staging_dir=resolve_staging_dir,
            user_message=user_message,
        )

        messages = [
            {"role": "system", "content": ctx["system_prompt"]},
            *history_msgs,
            {"role": "user", "content": user_message},
        ]

        async def _call_copilot():
            async with create_offline_openai_client(
                base_url,
                cfg.get("api_key"),
                timeout=60.0,
                verify_ssl=cfg.get("verify_ssl"),
            ) as client:
                resp = await client.chat.completions.create(
                    model=model_name,
                    messages=messages,
                    temperature=0.2,
                )
                return (resp.choices[0].message.content or "").strip()

        try:
            raw_reply = asyncio.run(_call_copilot())
            clean_reply = re.sub(r"<think>.*?</think>", "", raw_reply, flags=re.DOTALL | re.IGNORECASE).strip() or raw_reply
            # Persist server-side (not just returned to this request) so the
            # conversation survives a page navigation/reload -- a plain JS
            # variable doesn't, since this is a server-rendered multi-page
            # app, not an SPA.
            bridge.append_copilot_turn(user_message, clean_reply)
            return jsonify({
                "success": True,
                "reply": clean_reply,
                "model": model_name,
                "context_stats": ctx["context_stats"],
            })
        except Exception as exc:
            return jsonify({
                "success": False,
                "error": f"IAI Copilot could not reach the LLM ({type(exc).__name__}: {str(exc)[:220]}). Check System Management -> LLM Provider Configuration.",
            }), 502

    @app.route("/api/investigation/log-chat/history", methods=["GET"])
    def investigation_log_chat_history():
        with bridge._lock:
            history_copy = list(bridge.copilot_history)
        return jsonify({"success": True, "history": history_copy})

    @app.route("/api/investigation/log-chat/clear", methods=["POST"])
    def investigation_log_chat_clear():
        bridge.clear_copilot_history()
        return jsonify({"success": True})

    @app.route("/api/hitl/pending", methods=["GET"])
    def get_pending_hitl():
        with bridge._lock:
            pending_items = list(bridge.pending_approvals.items())
        pending_list = []
        for agent_name, record in pending_items:
            pending_list.append({
                "agent_name": agent_name,
                "timestamp": record["timestamp"],
                "raw_data_parsed": record["raw_data_parsed"],
                "ai_analysis": record["ai_analysis"]
            })
        return jsonify({"pending": pending_list})

    @app.route("/api/hitl/approve", methods=["POST"])
    def approve_hitl():
        data = _json_dict()
        agent_name = data.get("agent_name")
        if not agent_name or not isinstance(agent_name, str):
            return jsonify({"success": False, "error": "Missing agent_name"}), 400
        success = bridge.submit_hitl_decision(agent_name=agent_name, action="APPROVE")
        return jsonify({"success": success})

    @app.route("/api/hitl/revise", methods=["POST"])
    def revise_hitl():
        data = _json_dict()
        agent_name = data.get("agent_name")
        feedback = _str_strip(data.get("feedback"))
        if not agent_name or not isinstance(agent_name, str) or not feedback:
            return jsonify({"success": False, "error": "Missing agent_name or feedback"}), 400
        success = bridge.submit_hitl_decision(agent_name=agent_name, action="REVISE", feedback=feedback)
        return jsonify({"success": success})

    @app.route("/api/investigation/pause", methods=["POST"])
    def pause_investigation():
        if bridge.pipeline_status != "RUNNING":
            return jsonify({"success": False, "error": "Can only pause a running investigation."}), 400
        bridge.set_pause_state(True)
        return jsonify({"success": True, "status": "PAUSED"})

    @app.route("/api/investigation/resume", methods=["POST"])
    def resume_investigation():
        if bridge.pipeline_status != "PAUSED":
            return jsonify({"success": False, "error": "Can only resume a paused investigation."}), 400
        bridge.set_pause_state(False)
        return jsonify({"success": True, "status": "RUNNING"})

    @app.route("/api/investigation/stop", methods=["POST"])
    def stop_investigation_endpoint():
        if bridge.pipeline_status == "COLLECTING" and bridge.active_investigation_id:
            active_path = resolve_staging_dir(bridge.active_investigation_id)
            if active_path:
                try:
                    with open(os.path.join(active_path, "STOP_REQUESTED.flag"), "w", encoding="utf-8") as f:
                        f.write(datetime.now(timezone.utc).isoformat())
                except Exception:
                    pass

        bridge.save_snapshot(force=True)
        cancel_active_pipeline()
        bridge.set_pause_state(False, announce=False)
        bridge.reset_state()
        if hasattr(bridge, "cancel_event"):
            bridge.cancel_event.set()
        bridge.log_event("SYSTEM", f"Pipeline reset back to IDLE setup state by {_actor()}.", level="WARN")
        return jsonify({"success": True})

    @app.route("/api/investigation/context", methods=["POST"])
    def save_case_context():
        data = _json_dict()
        context_text = _str_strip(data.get("context_text"))
        staging_dir = data.get("staging_dir")
        staging_path = None
        if staging_dir:
            staging_path = resolve_staging_dir(staging_dir)
            if not staging_path:
                return jsonify({"success": False, "error": "Invalid staging directory"}), 400
        try:
            paths_to_write = [os.path.join(PROJECT_ROOT, "event_context.txt")]
            if staging_path:
                paths_to_write.append(os.path.join(staging_path, "event_context.txt"))
            for path in paths_to_write:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(context_text)
            bridge.log_event("SYSTEM", f"Case context brief updated by {_actor()}.", level="INFO")
            return jsonify({"success": True})
        except Exception:
            return jsonify({"success": False, "error": "Failed to save case context."}), 500

    @app.route("/api/upload/file", methods=["POST"])
    def upload_file_to_staging():
        category = secure_filename(request.form.get("category", "ProgramDataList") or "")
        staging_dir = request.form.get("staging_dir")

        if 'file' not in request.files:
            return jsonify({"success": False, "error": "No file uploaded"}), 400
        if not category:
            return jsonify({"success": False, "error": "Invalid category"}), 400
        staging_path = resolve_staging_dir(staging_dir)
        if not staging_path:
            return jsonify({"success": False, "error": "Invalid staging directory"}), 400

        uploaded_files = request.files.getlist('file')
        results = []

        for file in uploaded_files:
            if file.filename == '':
                continue

            filename = safe_unicode_filename(file.filename, fallback="")
            if not filename:
                results.append({"filename": file.filename, "error": "Invalid filename"})
                continue
            # Each file is isolated in its own try/except: a single bad file
            # (e.g. an overly long path raising Errno 2) must not abort the
            # rest of the batch -- it's recorded as a per-file error instead.
            try:
                target_dir = os.path.join(staging_path, category, "raw")
                os.makedirs(target_dir, exist_ok=True)
                target_path = os.path.join(target_dir, filename)

                file.save(target_path)
                bridge.log_event("SYSTEM", f"Uploaded forensic file: {filename} into {category}/raw", level="INFO")

                if filename.lower().endswith('.zip'):
                    try:
                        extracted_names = _safe_extract_zip(target_path, target_dir, pwd=b'infected')
                        bridge.log_event("SYSTEM", f"Auto-extracted ZIP '{filename}' ({len(extracted_names)} files) with password 'infected'", level="INFO")
                        results.append({"filename": filename, "extracted": extracted_names})
                    except RuntimeError:
                        try:
                            extracted_names = _safe_extract_zip(target_path, target_dir, pwd=None)
                            bridge.log_event("SYSTEM", f"Auto-extracted ZIP '{filename}' ({len(extracted_names)} files) without password", level="INFO")
                            results.append({"filename": filename, "extracted": extracted_names})
                        except Exception as e2:
                            bridge.log_event("SYSTEM", f"ZIP extraction failed for '{filename}': {e2}", level="ERROR")
                            results.append({"filename": filename, "error": "ZIP extraction failed or exceeded limits."})
                    except Exception as e:
                        bridge.log_event("SYSTEM", f"ZIP extraction refused for '{filename}': {e}", level="ERROR")
                        results.append({"filename": filename, "error": str(e)})
                else:
                    results.append({"filename": filename, "path": target_path})
            except Exception as e:
                bridge.log_event("SYSTEM", f"Failed to save uploaded file '{filename}': {e}", level="ERROR")
                results.append({"filename": filename, "error": str(e)})

        return jsonify({"success": True, "results": results})

    @app.route("/api/upload/extract", methods=["POST"])
    def upload_and_extract_files():
        staging_dir = request.form.get("staging_dir")

        if 'file' not in request.files:
            return jsonify({"success": False, "error": "No file uploaded"}), 400
        staging_path = resolve_staging_dir(staging_dir)
        if not staging_path:
            return jsonify({"success": False, "error": "Invalid staging directory"}), 400

        uploaded_files = request.files.getlist('file')
        results = []

        extracted_dir = os.path.join(staging_path, "Extracted_Files")
        os.makedirs(extracted_dir, exist_ok=True)

        analysis_raw_dir = os.path.join(staging_path, "ProgramDataList", "raw")
        os.makedirs(analysis_raw_dir, exist_ok=True)

        for file in uploaded_files:
            if file.filename == '':
                continue
            filename = safe_unicode_filename(file.filename, fallback="")
            if not filename:
                results.append({"filename": file.filename, "error": "Invalid filename"})
                continue
            # Each file is isolated in its own try/except: a single bad file
            # (e.g. an overly long path raising Errno 2) must not abort the
            # rest of the batch -- it's recorded as a per-file error instead.
            try:
                dest_path = os.path.join(extracted_dir, filename)
                file.save(dest_path)

                if filename.lower().endswith('.zip'):
                    try:
                        try:
                            extracted_names = _safe_extract_zip(dest_path, extracted_dir, pwd=b'infected')
                        except RuntimeError:
                            extracted_names = _safe_extract_zip(dest_path, extracted_dir, pwd=None)
                        bridge.log_event("FILE_EXTRACTOR", f"Extracted malware ZIP '{filename}': {len(extracted_names)} file(s)", level="WARN")
                        real_ext = os.path.normcase(os.path.realpath(extracted_dir))
                        for idx, name in enumerate(extracted_names):
                            src = os.path.realpath(os.path.join(extracted_dir, name))
                            try:
                                if os.path.commonpath([real_ext, os.path.normcase(src)]) != real_ext:
                                    continue
                            except ValueError:
                                continue
                            if os.path.isfile(src):
                                safe_base = safe_unicode_filename(os.path.basename(name), fallback=f"extracted_{idx}")
                                dst = os.path.join(analysis_raw_dir, safe_base)
                                if os.path.exists(dst):
                                    dst = os.path.join(analysis_raw_dir, f"{idx:03d}_{safe_base}")
                                shutil.copy2(src, dst)
                        results.append({"filename": filename, "extracted": extracted_names, "staged_for_analysis": True})
                    except Exception as e:
                        bridge.log_event("FILE_EXTRACTOR", f"Failed to extract '{filename}': {e}", level="ERROR")
                        results.append({"filename": filename, "error": str(e)})
                else:
                    shutil.copy2(dest_path, os.path.join(analysis_raw_dir, filename))
                    bridge.log_event("FILE_EXTRACTOR", f"Staged '{filename}' for File Analysis pipeline", level="INFO")
                    results.append({"filename": filename, "path": dest_path, "staged_for_analysis": True})
            except Exception as e:
                bridge.log_event("FILE_EXTRACTOR", f"Failed to save uploaded file '{filename}': {e}", level="ERROR")
                results.append({"filename": filename, "error": str(e)})

        return jsonify({"success": True, "results": results})

    @app.route("/api/agents", methods=["GET"])
    def list_agents():
        with bridge._lock:
            nodes_snapshot = list(bridge.nodes.items())
            states_snapshot = dict(bridge.agent_states)
            pending_snapshot = dict(bridge.pending_approvals)
            prompts_snapshot = dict(bridge.prompt_overrides)
        agents_data = []
        for agent_id, node in nodes_snapshot:
            state_record = states_snapshot.get(agent_id, {})
            hitl_record = pending_snapshot.get(agent_id, {})
            prompt = prompts_snapshot.get(agent_id, f"Baseline System Prompt for {node['label']}")
            agents_data.append({
                "id": agent_id,
                "label": node["label"],
                "type": node["type"],
                "state": node["state"],
                "parent": node["parent"],
                "role": node["role"],
                "system_prompt": prompt,
                "raw_data_parsed": hitl_record.get("raw_data_parsed") or state_record.get("raw_data_parsed"),
                "ai_analysis": hitl_record.get("ai_analysis") or state_record.get("ai_analysis")
            })
        return jsonify({"agents": agents_data})

    @app.route("/api/agents/<agent_name>/prompt", methods=["POST"])
    def update_agent_prompt(agent_name):
        data = _json_dict()
        new_prompt = _str_strip(data.get("system_prompt"))
        if not new_prompt:
            return jsonify({"success": False, "error": "Prompt cannot be empty"}), 400
        with bridge._lock:
            bridge.prompt_overrides[agent_name] = new_prompt
        bridge.log_event(agent_name, "System prompt overridden by analyst.", level="INFO")
        return jsonify({"success": True, "agent_name": agent_name, "system_prompt": new_prompt})

    def _run_collector_subprocess(staging_dir, drive_letter, scope, folder_path=None):
        """Spawns the collector subprocess, streams its stdout into the live
        log, and returns 'completed' / 'stopped' / 'failed'. 'stopped'
        specifically means the analyst clicked Stop Collecting: the flag
        file it left behind made the collector save collection_progress.json
        and exit cleanly (code 0), rather than being killed -- that's what
        lets Continue Collecting resume from exactly where it left off
        instead of redoing everything.

        When folder_path is given, the collector ingests just that folder
        (which may be nested arbitrarily deep on any drive) instead of
        sweeping a whole drive letter."""
        staging_abs = safe_staging_path(staging_dir) or os.path.abspath(staging_dir)
        if getattr(sys, "frozen", False):
            collector_cmd = [
                sys.executable, "--run-collector",
                "--staging", staging_abs,
                "--scope", scope,
            ]
            collector_cwd = os.path.dirname(os.path.abspath(sys.executable))
        else:
            collector_cmd = [
                sys.executable, "-m", "collectors.collector",
                "--staging", staging_abs,
                "--scope", scope,
            ]
            collector_cwd = app.config.get("BUNDLE_ROOT") or PROJECT_ROOT
        if folder_path:
            collector_cmd += ["--folder", folder_path]
        else:
            collector_cmd += ["--drive", drive_letter]
        # Merge stderr into stdout to avoid classic Windows 4KB pipe buffer
        # deadlocks, and enforce a real wall-clock timeout (admin-configurable,
        # Management -> Runtime Timeouts & Limits). collectors/collector.py
        # stays import-light (also bundled standalone into the Field
        # Collection Kit .exe) so its own per-tool timeouts are injected here
        # as env vars rather than it importing core.utils directly.
        from core.utils import get_runtime_timeout
        overall_timeout = get_runtime_timeout("collector_overall_timeout_seconds")
        global _active_collector_proc
        proc = subprocess.Popen(
            collector_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            errors='replace',
            cwd=collector_cwd,
            env={
                **os.environ,
                "PYTHONUNBUFFERED": "1",
                "IAI_AUTORUNS_TIMEOUT_SECONDS": str(get_runtime_timeout("autoruns_timeout_seconds")),
                "IAI_EZ_TOOL_PARSE_TIMEOUT_SECONDS": str(get_runtime_timeout("ez_tool_parse_timeout_seconds")),
                "IAI_REGRIPPER_TIMEOUT_SECONDS": str(get_runtime_timeout("regripper_timeout_seconds")),
                "IAI_RAM_ACQUISITION_TIMEOUT_SECONDS": str(get_runtime_timeout("ram_acquisition_timeout_seconds")),
            },
        )
        with _pipeline_launch_lock:
            _active_collector_proc = proc
        deadline = time.time() + overall_timeout
        tail_lines = []
        timed_out = False

        def _watchdog():
            nonlocal timed_out
            while proc.poll() is None:
                if hasattr(bridge, "cancel_event") and bridge.cancel_event.is_set():
                    try:
                        proc.terminate()
                    except OSError:
                        pass
                    return
                if time.time() > deadline:
                    timed_out = True
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    return
                time.sleep(1)

        wd = threading.Thread(target=_watchdog, daemon=True)
        wd.start()
        _ansi_re = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
        bridge.current_collection_step = "Starting forensic collector..."
        try:
            for line in iter(proc.stdout.readline, ''):
                clean = _ansi_re.sub("", line).strip()
                if clean:
                    low = clean.lower()
                    if any(tok in low for tok in ("[error]", "[-]", "fatal", "traceback")):
                        lvl = "ERROR"
                    elif any(tok in low for tok in ("[warn]", "[!]")):
                        lvl = "WARN"
                    elif clean.startswith("[+]") or "[success]" in low:
                        lvl = "SUCCESS"
                    else:
                        lvl = "INFO"
                    bridge.log_event("COLLECTOR", clean, level=lvl)
                    if not clean.startswith("===="):
                        bridge.current_collection_step = clean[:140]
                    tail_lines.append(clean)
                    if len(tail_lines) > 20:
                        tail_lines.pop(0)
            proc.stdout.close()
            proc.wait(timeout=30)
        finally:
            with _pipeline_launch_lock:
                if _active_collector_proc is proc:
                    _active_collector_proc = None
        if timed_out:
            raise subprocess.TimeoutExpired(collector_cmd, overall_timeout)
        if proc.returncode != 0:
            err_msg = " | ".join(tail_lines[-5:]) if tail_lines else "Unknown error"
            bridge.log_event("COLLECTOR", f"Collection failed: {err_msg}", level="ERROR")
            return "failed"

        progress_path = os.path.join(staging_abs, "collection_progress.json")
        if os.path.isfile(progress_path):
            try:
                with open(progress_path, "r", encoding="utf-8") as f:
                    progress = json.load(f)
                if progress.get("stopped"):
                    return "stopped"
            except Exception:
                pass
        return "completed"

    def _run_agent_swarm(staging_dir, scope, run_gen=None):
        from agents.orchestrators.master_analyst import MasterAnalystAgent
        staging_abs = safe_staging_path(staging_dir) or staging_dir
        master = MasterAnalystAgent()
        final_report = asyncio.run(master.execute_full_investigation(staging_dir=staging_abs, scope=scope))

        if (hasattr(bridge, "cancel_event") and bridge.cancel_event.is_set()) or (
            run_gen is not None and run_gen != _pipeline_run_gen
        ):
            return

        father_errors = final_report.get("father_agent_errors", {})
        father_reports = final_report.get("father_agent_reports", {})
        if father_errors and not father_reports:
            # Every father agent that was supposed to run failed -- there's
            # a written report, but it holds nothing but errors, so this
            # was not a completed investigation.
            bridge.pipeline_status = "ERROR"
            bridge.log_event("MASTER", f"Investigation failed: {father_errors}", level="ERROR")
        elif father_errors:
            bridge.pipeline_status = "COMPLETED"
            bridge.log_event(
                "MASTER",
                f"Investigation completed with partial results -- {list(father_errors.keys())} failed "
                f"and were skipped; see Master_Executive_Intelligence_Report.json for what did complete.",
                level="WARN",
            )
        else:
            bridge.pipeline_status = "COMPLETED"
            bridge.log_event("MASTER", "Investigation completed successfully!", level="INFO")

    @app.route("/api/investigation/start", methods=["POST"])
    def start_investigation():
        global _pipeline_run_gen
        data = _json_dict()
        staging_dir = data.get("staging_dir")
        scope = _str_strip(data.get("scope"), "ALL").upper() or "ALL"
        raw_drive = data.get("drive_letter", "SKIP")
        drive_letter = raw_drive.strip() if isinstance(raw_drive, str) else str(raw_drive).strip()
        target_folder = _str_strip(data.get("target_folder"))
        context_text = _str_strip(data.get("context_text"))

        if scope not in _VALID_SCOPES:
            return jsonify({"success": False, "error": f"Invalid scope: {scope!r}"}), 400
        if drive_letter != "SKIP" and not _DRIVE_LETTER_RE.fullmatch(drive_letter):
            return jsonify({"success": False, "error": f"Invalid drive_letter: {drive_letter!r} (expected e.g. 'D:' or 'SKIP')"}), 400
        if target_folder and not _unc_path_allowed(target_folder):
            return jsonify({"success": False, "error": "Network (UNC) folder paths are not permitted unless pre-approved in System Management -> Upload & Archive Limits."}), 400

        if bridge.pipeline_status in BUSY_PIPELINE_STATUSES:
            return jsonify({"success": False, "error": "Investigation is already running"}), 400

        if target_folder and not os.path.isdir(target_folder):
            return jsonify({"success": False, "error": f"Folder path does not exist or is not accessible: {target_folder}"}), 400

        from datetime import datetime as _dt
        is_new_investigation = not staging_dir or staging_dir == "NEW"
        if is_new_investigation:
            staging_dir = f"investigation_staging_{_dt.now().strftime('%Y%m%d_%H%M%S')}"
        staging_abs = safe_staging_path(staging_dir)
        if not staging_abs:
            return jsonify({"success": False, "error": "Invalid staging directory"}), 400

        initial_status = "COLLECTING" if (drive_letter != "SKIP" or target_folder) else "RUNNING"
        with _pipeline_launch_lock:
            if bridge.pipeline_status in BUSY_PIPELINE_STATUSES:
                return jsonify({"success": False, "error": "Investigation is already running"}), 400
            previous_status = bridge.pipeline_status
            bridge.pipeline_status = initial_status
            _pipeline_run_gen += 1
            run_gen = _pipeline_run_gen

        try:
            os.makedirs(staging_abs, exist_ok=True)

            if context_text:
                with open(os.path.join(PROJECT_ROOT, "event_context.txt"), "w", encoding="utf-8") as f:
                    f.write(context_text)
                with open(os.path.join(staging_abs, "event_context.txt"), "w", encoding="utf-8") as f:
                    f.write(context_text)
        except Exception:
            with _pipeline_launch_lock:
                if run_gen == _pipeline_run_gen:
                    bridge.pipeline_status = previous_status
            return jsonify({"success": False, "error": "Could not prepare staging directory."}), 500

        # A brand new investigation starts from a clean slate; resuming an
        # existing one restores whatever topology/findings/log state it was
        # last left with instead of wiping it.
        # Perform all bridge state transitions under _pipeline_launch_lock after
        # verifying run_gen so an interleaved /api/investigation/stop cannot be
        # clobbered by a stale launch.
        upload_gate = None
        with _pipeline_launch_lock:
            if run_gen != _pipeline_run_gen:
                return jsonify({"success": False, "error": "Investigation was cancelled before starting."}), 409
            if is_new_investigation:
                bridge.reset_state()
            else:
                bridge.load_snapshot(staging_dir)
            # Clear cancel_event AFTER reset_state()/load_snapshot(), because
            # reset_state() invokes cancel_pending_waits() which sets cancel_event.
            if hasattr(bridge, "cancel_event"):
                bridge.cancel_event.clear()
            bridge.set_pause_state(False, announce=False)
            bridge.active_investigation_id = staging_dir

            # The dashboard creates the investigation FIRST and uploads attached
            # files/dumps AFTERWARDS (it needs the staging_dir this call returns).
            # Without a gate, a SKIP-drive run would start File/Memory analysis
            # before the uploads land and analyse an empty folder. The client sets
            # wait_for_uploads and calls /api/investigation/uploads-complete when
            # it is done; the timeout guarantees a crashed browser can't wedge it.
            if data.get("wait_for_uploads"):
                upload_gate = threading.Event()
                _upload_gates[staging_dir] = upload_gate

        bridge.log_event("MASTER", f"Starting investigation scope {scope} on staging: {staging_dir}", level="INFO")

        def _is_cancelled() -> bool:
            return (hasattr(bridge, "cancel_event") and bridge.cancel_event.is_set()) or run_gen != _pipeline_run_gen

        def run_wrapper():
            if _is_cancelled():
                return
            try:
                # Phase 1: Run collector if a drive or a custom folder was specified
                if drive_letter != "SKIP" or target_folder:
                    collection_label = target_folder or drive_letter
                    bridge.log_event("COLLECTOR", f"Starting evidence collection on {collection_label} into {staging_dir}", level="INFO")
                    bridge.update_node_state("Master_Analyst_Agent", "GREEN")
                    bridge.pipeline_status = "COLLECTING"
                    outcome = _run_collector_subprocess(staging_dir, drive_letter, scope, folder_path=target_folder or None)
                    if _is_cancelled():
                        return
                    if outcome == "failed":
                        bridge.pipeline_status = "ERROR"
                        return
                    if outcome == "stopped":
                        bridge.pipeline_status = "COLLECTION_STOPPED"
                        bridge.log_event(
                            "COLLECTOR",
                            "Evidence collection stopped -- click Continue Collecting to resume from where it left off.",
                            level="WARN",
                        )
                        return
                    bridge.log_event("COLLECTOR", "Evidence collection completed successfully", level="INFO")

                # Phase 2: AI Agent Swarm Analysis
                if _is_cancelled():
                    return
                bridge.pipeline_status = "RUNNING"
                if upload_gate is not None:
                    bridge.log_event("MASTER", "Waiting for attached file uploads to finish before analysis...", level="INFO")
                    if not upload_gate.wait(timeout=UPLOAD_GATE_TIMEOUT_SECONDS):
                        if not _is_cancelled():
                            bridge.log_event("MASTER", "Upload confirmation not received in time -- starting analysis with whatever was uploaded.", level="WARN")
                    with _pipeline_launch_lock:
                        _upload_gates.pop(staging_dir, None)
                    if _is_cancelled():
                        return
                bridge.pipeline_status = "RUNNING"
                _run_agent_swarm(staging_dir, scope, run_gen=run_gen)
            except subprocess.TimeoutExpired:
                if _is_cancelled():
                    return
                bridge.pipeline_status = "ERROR"
                bridge.log_event("COLLECTOR", "Collection timed out after 30 minutes", level="ERROR")
            except Exception as e:
                if _is_cancelled():
                    return
                bridge.pipeline_status = "ERROR"
                bridge.log_event("MASTER", f"Investigation encountered error: {e}", level="ERROR")

        thread = threading.Thread(target=run_wrapper, daemon=True)
        try:
            thread.start()
        except Exception as e:
            with _pipeline_launch_lock:
                if run_gen == _pipeline_run_gen:
                    bridge.pipeline_status = "ERROR"
                _upload_gates.pop(staging_dir, None)
            return jsonify({"success": False, "error": f"Could not start investigation thread: {e}"}), 500

        return jsonify({
            "success": True,
            "status": initial_status,
            "staging_dir": staging_dir,
            "scope": scope
        })

    @app.route("/api/investigation/uploads-complete", methods=["POST"])
    def uploads_complete():
        """Releases the upload gate created by /api/investigation/start
        (wait_for_uploads=true) so Phase 2 analysis can begin."""
        data = _json_dict()
        with _pipeline_launch_lock:
            gate = _upload_gates.get(_str_strip(data.get("staging_dir")))
        if gate is None:
            return jsonify({"success": False, "error": "No investigation is waiting for uploads"}), 404
        gate.set()
        return jsonify({"success": True})

    @app.route("/api/investigation/stop-collecting", methods=["POST"])
    def stop_collecting():
        """Graceful stop: drops a flag file the collector subprocess checks
        between categories/steps, so it finishes whatever single step it's
        mid-way through, saves collection_progress.json, and exits cleanly
        -- as opposed to killing the subprocess outright, which would risk
        a half-written file and would lose the "how far did we get" record
        Continue Collecting depends on."""
        if bridge.pipeline_status != "COLLECTING":
            return jsonify({"success": False, "error": "Not currently collecting evidence."}), 400
        staging_dir = bridge.active_investigation_id
        if not staging_dir:
            return jsonify({"success": False, "error": "No active investigation."}), 400
        staging_path = resolve_staging_dir(staging_dir)
        if not staging_path:
            return jsonify({"success": False, "error": "Invalid active investigation."}), 400
        try:
            with open(os.path.join(staging_path, "STOP_REQUESTED.flag"), "w", encoding="utf-8") as f:
                f.write(datetime.now(timezone.utc).isoformat())
        except Exception:
            return jsonify({"success": False, "error": "Failed to write stop flag."}), 500
        bridge.log_event(
            "COLLECTOR",
            "Stop requested by analyst -- will halt after the current collection step finishes and save progress.",
            level="WARN",
        )
        return jsonify({"success": True})

    @app.route("/api/investigation/continue-collecting", methods=["POST"])
    def continue_collecting():
        global _pipeline_run_gen
        data = _json_dict()
        staging_dir = data.get("staging_dir") or bridge.active_investigation_id
        staging_abs = resolve_staging_dir(staging_dir) if staging_dir else None
        if not staging_abs:
            return jsonify({"success": False, "error": "Invalid or unknown staging directory."}), 404
        if bridge.pipeline_status in BUSY_PIPELINE_STATUSES:
            return jsonify({"success": False, "error": "An investigation is already active."}), 400

        progress_path = os.path.join(staging_abs, "collection_progress.json")
        if not os.path.isfile(progress_path):
            return jsonify({"success": False, "error": "No saved collection progress found for this investigation."}), 404
        try:
            with open(progress_path, "r", encoding="utf-8") as f:
                progress = json.load(f)
        except Exception:
            return jsonify({"success": False, "error": "Could not read collection progress."}), 500

        drive_letter = progress.get("drive_letter")
        if drive_letter is not None:
            drive_letter = str(drive_letter).strip().rstrip("\\/")
        folder_path = progress.get("folder_path")
        scope = str(progress.get("scope", "ALL")).upper()
        if scope not in _VALID_SCOPES:
            scope = "ALL"
        if folder_path:
            if not _unc_path_allowed(str(folder_path)) or not os.path.isdir(folder_path):
                return jsonify({"success": False, "error": "Recorded target folder is invalid or inaccessible."}), 400
        elif not drive_letter or not _DRIVE_LETTER_RE.fullmatch(drive_letter):
            return jsonify({"success": False, "error": "No valid drive letter or folder recorded for this collection."}), 400

        with _pipeline_launch_lock:
            if bridge.pipeline_status in BUSY_PIPELINE_STATUSES:
                return jsonify({"success": False, "error": "An investigation is already active."}), 400
            bridge.pipeline_status = "COLLECTING"
            _pipeline_run_gen += 1
            run_gen = _pipeline_run_gen

            stop_flag = os.path.join(staging_abs, "STOP_REQUESTED.flag")
            if os.path.isfile(stop_flag):
                try:
                    os.remove(stop_flag)
                except Exception:
                    pass

            bridge.load_snapshot(staging_dir)
            if hasattr(bridge, "cancel_event"):
                bridge.cancel_event.clear()
            bridge.set_pause_state(False, announce=False)
            bridge.active_investigation_id = staging_dir
            bridge.update_node_state("Master_Analyst_Agent", "GREEN")

        done = len(progress.get("completed_categories", []))
        bridge.log_event(
            "COLLECTOR",
            f"Resuming evidence collection into {staging_dir} ({done} categor{'y' if done == 1 else 'ies'} "
            f"already collected -- continuing from where it left off).",
            level="INFO",
        )

        def _is_cancelled() -> bool:
            return (hasattr(bridge, "cancel_event") and bridge.cancel_event.is_set()) or run_gen != _pipeline_run_gen

        def continue_wrapper():
            if _is_cancelled():
                return
            try:
                outcome = _run_collector_subprocess(staging_dir, drive_letter or "SKIP", scope, folder_path=folder_path)
                if _is_cancelled():
                    return
                if outcome == "failed":
                    bridge.pipeline_status = "ERROR"
                    return
                if outcome == "stopped":
                    bridge.pipeline_status = "COLLECTION_STOPPED"
                    bridge.log_event("COLLECTOR", "Evidence collection stopped again -- click Continue Collecting to resume.", level="WARN")
                    return
                bridge.log_event("COLLECTOR", "Evidence collection completed successfully", level="INFO")
                if _is_cancelled():
                    return
                bridge.pipeline_status = "RUNNING"
                _run_agent_swarm(staging_dir, scope, run_gen=run_gen)
            except subprocess.TimeoutExpired:
                if _is_cancelled():
                    return
                bridge.pipeline_status = "ERROR"
                bridge.log_event("COLLECTOR", "Collection timed out after 30 minutes", level="ERROR")
            except Exception as e:
                if _is_cancelled():
                    return
                bridge.pipeline_status = "ERROR"
                bridge.log_event("MASTER", f"Investigation encountered error: {e}", level="ERROR")

        thread = threading.Thread(target=continue_wrapper, daemon=True)
        try:
            thread.start()
        except Exception as e:
            with _pipeline_launch_lock:
                if run_gen == _pipeline_run_gen:
                    bridge.pipeline_status = "ERROR"
            return jsonify({"success": False, "error": f"Could not start collection thread: {e}"}), 500
        return jsonify({"success": True, "status": "COLLECTING", "staging_dir": staging_dir})

    # ==========================================================================
    # STANDALONE COLLECTOR .EXE DOWNLOAD
    # ==========================================================================

    _collector_hash_cache = {"key": None, "sha256": None}

    def _locate_collector_exe():
        bundle_root = app.config.get("BUNDLE_ROOT") or PROJECT_ROOT
        candidates = [
            os.path.join(PROJECT_ROOT, "downloads", "IAI_Collector.exe"),
        ]
        if getattr(sys, "frozen", False):
            candidates.append(os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "downloads", "IAI_Collector.exe"))
        candidates.extend([
            os.path.join(bundle_root, "downloads", "IAI_Collector.exe"),
            os.path.join(PROJECT_ROOT, "dist", "IAI_Collector.exe"),
            os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "downloads", "IAI_Collector.exe"),
        ])
        for path in candidates:
            if os.path.isfile(path):
                return path
        return None

    def _get_collector_metadata():
        path = _locate_collector_exe()
        if not path:
            return {"available": False, "filename": "IAI_Collector.exe", "size_bytes": 0, "size_mb": 0.0, "sha256": None}
        st = os.stat(path)
        cache_key = (path, st.st_mtime_ns, st.st_size)
        if _collector_hash_cache["key"] != cache_key:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    h.update(chunk)
            _collector_hash_cache["key"] = cache_key
            _collector_hash_cache["sha256"] = h.hexdigest()
        return {
            "available": True,
            "filename": "IAI_Collector.exe",
            "size_bytes": st.st_size,
            "size_mb": round(st.st_size / (1024 * 1024), 2),
            "sha256": _collector_hash_cache["sha256"],
        }

    @app.route("/api/collector/info", methods=["GET"])
    def collector_info():
        return jsonify(_get_collector_metadata())

    @app.route("/api/collector/download", methods=["GET"])
    def download_collector_exe():
        user = current_user()
        if not user or user["role"] == "viewer":
            return jsonify({"success": False, "error": "Viewer accounts cannot download the collector binary."}), 403
        path = _locate_collector_exe()
        if not path:
            return jsonify({"success": False, "error": "IAI_Collector.exe has not been built yet. Run build_collector_exe.py on the build machine."}), 404
        bridge.log_event("COLLECTOR", f"IAI_Collector.exe downloaded by {_actor()}", level="INFO")
        return send_file(path, as_attachment=True, download_name="IAI_Collector.exe", mimetype="application/octet-stream")

    # ==========================================================================
    # HOST INVESTIGATION ("חקירת עמדה") ZIP UPLOAD & SERVER-SIDE EXTRACTION
    # ==========================================================================

    _WIN_RESERVED_NAMES = {
        "con", "prn", "aux", "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
    _MAX_HOST_ZIP_FILES = 20_000
    _MAX_HOST_ZIP_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB decompressed cap

    def _safe_extract_host_zip(zip_path: str, staging_abs: str):
        """Validate and safely extract a host-collection .zip into staging_abs.
        - Rejects Zip-Slip traversal ('..', absolute paths, drive letters)
        - Rejects symlink entries
        - Neutralizes Windows reserved device names & trailing dots/spaces
        - Enforces hard streaming decompressed byte cap & file count cap
        - Flattens a single top-level wrapper folder (e.g. IAI_Collection_HOST_...)
          so Prefetch/raw, EVTX/raw, Registry/raw, hash_manifest.csv land directly
          in staging_abs.
        """
        real_dest = os.path.realpath(staging_abs)
        norm_dest = os.path.normcase(real_dest)

        from core.utils import get_upload_limits
        limits = get_upload_limits()
        max_host_files = limits["max_host_zip_files"]
        max_host_bytes = limits["max_host_zip_bytes"]
        with zipfile.ZipFile(zip_path, "r") as zf:
            members = [i for i in zf.infolist() if not i.is_dir()]
            if not members:
                raise ValueError("Uploaded ZIP archive contains no files.")
            if max_host_files > 0 and len(members) > max_host_files:
                raise ValueError(
                    f"ZIP archive exceeds the configured limit of {max_host_files:,} files. "
                    "Change or set to 0 (Unlimited) in System Management -> Upload & Archive Limits."
                )

            # First pass: validate every member name for path traversal / Zip-Slip
            # and detect whether all files share a single wrapper root directory.
            normalized_entries = []
            top_roots = set()
            for info in members:
                # Reject symlinks inside ZIP archives.
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    raise ValueError(f"Archive rejected: symlink entry '{info.filename}' is not permitted.")
                raw = info.filename.replace("\\", "/")
                if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
                    raise ValueError(f"Archive rejected: unsafe absolute path '{info.filename}' (Zip-Slip protection).")
                parts = [p for p in raw.split("/") if p != ""]
                if not parts or any(p == ".." or p == "." for p in parts):
                    raise ValueError(f"Archive rejected: path traversal segment in '{info.filename}' (Zip-Slip protection).")
                normalized_entries.append((info, parts))
                if len(parts) >= 2:
                    top_roots.add(parts[0])
                else:
                    top_roots.add(None)

            strip_single_root = (len(top_roots) == 1 and None not in top_roots)

            extracted_files = []
            total_written = 0
            categories = set()

            for idx, (info, parts) in enumerate(normalized_entries):
                rel_parts = parts[1:] if strip_single_root else parts
                if not rel_parts:
                    continue
                safe_parts = []
                for p in rel_parts:
                    cleaned = p.rstrip(". ")
                    cleaned = re.sub(r'[<>:"|?*\x00-\x1f]', "_", cleaned)
                    if not cleaned or cleaned in (".", ".."):
                        cleaned = f"item_{idx}"
                    stem = cleaned.split(".")[0].lower()
                    if stem in _WIN_RESERVED_NAMES:
                        cleaned = f"_{cleaned}"
                    safe_parts.append(cleaned)

                rel_out = os.path.join(*safe_parts)
                out_path = os.path.realpath(os.path.join(real_dest, rel_out))
                try:
                    if os.path.commonpath([norm_dest, os.path.normcase(out_path)]) != norm_dest:
                        raise ValueError(f"Archive rejected: resolved path escapes staging directory ({info.filename}).")
                except ValueError as ve:
                    raise ValueError(f"Archive rejected: invalid path '{info.filename}'.") from ve

                os.makedirs(os.path.dirname(out_path), exist_ok=True)
                with zf.open(info, "r") as src_fh, open(out_path, "wb") as dst_fh:
                    while True:
                        chunk = src_fh.read(65536)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if max_host_bytes > 0 and total_written > max_host_bytes:
                            dst_fh.close()
                            raise ValueError(
                                f"ZIP extraction exceeded the configured {limits['max_host_zip_gb']} GB decompressed limit. "
                                "Change or set to 0 (Unlimited) in System Management -> Upload & Archive Limits."
                            )
                        dst_fh.write(chunk)
                extracted_files.append(rel_out)
                if len(safe_parts) >= 2:
                    categories.add(safe_parts[0])

        return extracted_files, total_written, sorted(categories)

    @app.route("/api/investigation/upload-host-zip", methods=["POST"])
    def upload_host_investigation_zip():
        """Host Investigation (חקירת עמדה) ZIP ingestion endpoint:
        validates the uploaded .zip, creates a brand-new investigation staging
        directory, safely extracts the archive server-side, registers the case,
        and optionally auto-starts the AI Swarm analysis."""
        global _pipeline_run_gen
        if "file" not in request.files:
            return jsonify({"success": False, "error": "No .zip file provided."}), 400
        up_file = request.files["file"]
        orig_name = (up_file.filename or "").strip()
        if not orig_name or not orig_name.lower().endswith(".zip"):
            return jsonify({"success": False, "error": "Only .zip host collection archives are accepted."}), 400

        scope = (request.form.get("scope") or "ALL").strip().upper()
        if scope not in _VALID_SCOPES:
            return jsonify({"success": False, "error": f"Invalid scope: {scope!r}"}), 400
        context_text = (request.form.get("context_text") or "").strip()
        auto_start = (request.form.get("auto_start") or "true").strip().lower() in ("1", "true", "yes", "on")

        # Build a clean, collision-free investigation_staging_* folder name.
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        stem = re.sub(r"[^A-Za-z0-9_-]+", "_", os.path.splitext(os.path.basename(orig_name))[0]).strip("_")
        # Strip redundant IAI_Collection_ prefix if present so folder name stays concise.
        stem = re.sub(r"^IAI_Collection_", "", stem, flags=re.IGNORECASE)[:32].strip("_")
        staging_dir = f"investigation_staging_{stamp}_{stem}" if stem else f"investigation_staging_{stamp}"
        staging_abs = safe_staging_path(staging_dir)
        if not staging_abs:
            staging_dir = f"investigation_staging_{stamp}_{uuid.uuid4().hex[:6]}"
            staging_abs = safe_staging_path(staging_dir)
        elif os.path.exists(staging_abs):
            staging_dir = f"{staging_dir}_{uuid.uuid4().hex[:4]}"
            staging_abs = safe_staging_path(staging_dir)

        tmp_zip = os.path.join(UPLOAD_FOLDER, f"host_zip_{uuid.uuid4().hex}.zip")
        try:
            up_file.save(tmp_zip)
            if not zipfile.is_zipfile(tmp_zip):
                return jsonify({"success": False, "error": "Uploaded file is not a valid ZIP archive."}), 400

            os.makedirs(staging_abs, exist_ok=True)
            try:
                extracted_files, total_bytes, categories = _safe_extract_host_zip(tmp_zip, staging_abs)
            except Exception as e:
                shutil.rmtree(staging_abs, ignore_errors=True)
                return jsonify({"success": False, "error": str(e)}), 400

            if not extracted_files:
                shutil.rmtree(staging_abs, ignore_errors=True)
                return jsonify({"success": False, "error": "ZIP archive did not contain any extractable files."}), 400

            # If the analyst uploaded a ZIP containing raw memory dumps at the
            # archive root (without MemoryDumps/raw/), auto-route them into
            # MemoryDumps/raw/ so Volatility 3 finds them automatically.
            _mem_exts = (".raw", ".dmp", ".vmem", ".mem", ".lime")
            for rel_f in list(extracted_files):
                if "/" not in rel_f and "\\" not in rel_f and rel_f.lower().endswith(_mem_exts):
                    mem_raw_dir = os.path.join(staging_abs, "MemoryDumps", "raw")
                    os.makedirs(mem_raw_dir, exist_ok=True)
                    src_f = os.path.join(staging_abs, rel_f)
                    dst_f = os.path.join(mem_raw_dir, os.path.basename(rel_f))
                    if os.path.isfile(src_f) and not os.path.exists(dst_f):
                        shutil.move(src_f, dst_f)
                        if "MemoryDumps" not in categories:
                            categories.append("MemoryDumps")

            # If the ZIP is a Memory-Only collection (only MemoryDumps present)
            # and the user left scope on ALL, auto-narrow to MEMORY so Volatility 3
            # runs directly without unnecessary empty Windows/File agent runs.
            if scope == "ALL" and categories == ["MemoryDumps"]:
                scope = "MEMORY"

            if context_text:
                with open(os.path.join(PROJECT_ROOT, "event_context.txt"), "w", encoding="utf-8") as f:
                    f.write(context_text)
                with open(os.path.join(staging_abs, "event_context.txt"), "w", encoding="utf-8") as f:
                    f.write(context_text)

            meta = {
                "source": "host_zip_upload",
                # The real original filename (not run through secure_filename,
                # which is ASCII-only and would destroy a Hebrew/non-Latin
                # archive name) -- this is metadata text, never a filesystem
                # path, so there's no traversal/unsafe-character concern here.
                "original_filename": orig_name,
                "uploaded_by": _actor(),
                "uploaded_at": datetime.now(timezone.utc).isoformat(),
                "scope": scope,
                "extracted_file_count": len(extracted_files),
                "extracted_bytes": total_bytes,
                "categories": categories,
            }
            with open(os.path.join(staging_abs, "host_zip_metadata.json"), "w", encoding="utf-8") as f:
                json.dump(meta, f, indent=2, ensure_ascii=False)

            bridge.log_event(
                "HOST_UPLOAD",
                f"Host investigation ZIP '{orig_name}' extracted into {staging_dir} "
                f"({len(extracted_files)} file(s), {round(total_bytes / (1024 * 1024), 2)} MB) by {_actor()}",
                level="INFO",
            )

            started = False
            run_gen = None
            if auto_start:
                with _pipeline_launch_lock:
                    if bridge.pipeline_status not in BUSY_PIPELINE_STATUSES:
                        bridge.pipeline_status = "RUNNING"
                        _pipeline_run_gen += 1
                        run_gen = _pipeline_run_gen
                        bridge.reset_state()
                        if hasattr(bridge, "cancel_event"):
                            bridge.cancel_event.clear()
                        bridge.set_pause_state(False, announce=False)
                        bridge.active_investigation_id = staging_dir
                        bridge.save_snapshot(force=True)
                        started = True

            if started:
                def _is_cancelled() -> bool:
                    return (hasattr(bridge, "cancel_event") and bridge.cancel_event.is_set()) or run_gen != _pipeline_run_gen

                def _run_uploaded_host():
                    if _is_cancelled():
                        return
                    try:
                        _run_agent_swarm(staging_dir, scope, run_gen=run_gen)
                    except Exception as ex:
                        if _is_cancelled():
                            return
                        bridge.pipeline_status = "ERROR"
                        bridge.log_event("MASTER", f"Host ZIP investigation encountered error: {ex}", level="ERROR")

                threading.Thread(target=_run_uploaded_host, daemon=True).start()

            return jsonify({
                "success": True,
                "staging_dir": staging_dir,
                "extracted_count": len(extracted_files),
                "extracted_bytes": total_bytes,
                "categories": categories,
                "auto_started": started,
                "scope": scope,
            })
        finally:
            if os.path.isfile(tmp_zip):
                try:
                    os.remove(tmp_zip)
                except OSError:
                    pass

    # ==========================================================================
    # HEBREW SOP (נוהל עבודה) PAGE + GENERATED PDF DOWNLOAD
    # ==========================================================================

    @app.route("/sop")
    def hebrew_sop_page():
        return render_template("sop.html", collector=_get_collector_metadata())

    @app.route("/api/sop/pdf", methods=["GET"])
    def download_hebrew_sop_pdf():
        bundle_root = app.config.get("BUNDLE_ROOT") or PROJECT_ROOT
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        candidates = [
            os.path.join(bundle_root, "static", "docs", "IAI_Comprehensive_User_Guide_HE.pdf"),
            os.path.join(PROJECT_ROOT, "static", "docs", "IAI_Comprehensive_User_Guide_HE.pdf"),
            os.path.join(repo_root, "static", "docs", "IAI_Comprehensive_User_Guide_HE.pdf"),
            os.path.join(bundle_root, "static", "docs", "IAI_Host_Investigation_SOP_HE.pdf"),
        ]
        pdf_path = next((p for p in candidates if os.path.isfile(p)), None)
        if not pdf_path:
            return jsonify({"success": False, "error": "Hebrew SOP PDF has not been generated yet."}), 404
        return send_file(
            pdf_path,
            as_attachment=True,
            download_name="IAI_Comprehensive_User_Guide_HE.pdf",
            mimetype="application/pdf",
        )
