import asyncio
import csv
import ctypes
import io
import ipaddress
import json
import math
import os
import platform
import re
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import uuid
import zipfile
import zlib
from datetime import datetime, timezone
from urllib.parse import urlparse
from flask import render_template, jsonify, request, redirect, Response, send_file, after_this_request
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash
from werkzeug.utils import secure_filename

from bridge.hitl_bridge import bridge
from core import exclusion_engine, yara_engine, retention, sigma_engine, finding_utils
from web.auth import current_user, _USERNAME_RE
from web.routes import cancel_active_pipeline, _validate_str_list
from db.database import get_session, get_project_root, DB_PATH
from db.models import (
    ExclusionRule, User, LlmProviderConfig, YaraRule, SigmaRule, RetentionPolicy,
    AuditLogEntry, EnrichmentJob, LocalIOC,
)

MANAGEMENT_TABS = [
    "overview",
    "logs",
    "access",
    "exclusions",
    "yara-sigma",
    "iocs",
    "baselines",
    "symbols",
    "llm",
    "retention",
]


_PLACEHOLDER_API_KEYS = {"", "replace-with-your-openwebui-api-key"}


def _is_real_api_key(key) -> bool:
    return isinstance(key, str) and key.strip() not in _PLACEHOLDER_API_KEYS


def _json_dict() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _str_strip(val, default: str = "") -> str:
    return val.strip() if isinstance(val, str) else default


def _is_blocked_ip(ip_obj) -> bool:
    return bool(ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified)


def _validate_llm_url(url: str):
    """Validate LLM base_url: require http/https and block link-local,
    multicast, and unspecified addresses (including via hostname or obfuscated
    IP resolution) while permitting localhost and private LAN for offline Open WebUI."""
    if not url or not isinstance(url, str):
        return "base_url is required."
    try:
        parsed = urlparse(url.strip())
        _ = parsed.port
    except ValueError:
        return "base_url must be a valid http:// or https:// URL."
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "base_url must be a valid http:// or https:// URL."
    host = parsed.hostname.strip().lower()
    try:
        ip = ipaddress.ip_address(host)
        if _is_blocked_ip(ip):
            return "Link-local, multicast, or unspecified IP addresses are not permitted."
        return None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
        for _family, _type, _proto, _canon, sockaddr in infos:
            addr = sockaddr[0]
            try:
                resolved_ip = ipaddress.ip_address(addr.split("%")[0])
                if _is_blocked_ip(resolved_ip):
                    return "Hostname resolves to a link-local, multicast, or unspecified IP address."
            except ValueError:
                continue
    except socket.gaierror:
        pass
    return None


def _get_memory_stats():
    """Return system RAM stats without requiring psutil (Windows ctypes
    GlobalMemoryStatusEx with graceful fallback)."""
    try:
        import psutil
        vm = psutil.virtual_memory()
        return {
            "total_bytes": vm.total,
            "used_bytes": vm.used,
            "percent": round(vm.percent, 1),
        }
    except Exception:
        pass
    if os.name == "nt":
        try:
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
            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                used = stat.ullTotalPhys - stat.ullAvailPhys
                return {
                    "total_bytes": int(stat.ullTotalPhys),
                    "used_bytes": int(used),
                    "percent": float(stat.dwMemoryLoad),
                }
        except Exception:
            pass
    return {"total_bytes": 0, "used_bytes": 0, "percent": 0.0}


def register_management_routes(app):
    PROJECT_ROOT = app.config.get("PROJECT_ROOT") or get_project_root()

    # ==========================================================================
    # PAGE ROUTES
    # ==========================================================================

    @app.route("/management")
    def management_default():
        return redirect("/management/overview")

    @app.route("/management/<tab>")
    def management_page(tab):
        if tab not in MANAGEMENT_TABS:
            tab = "overview"
        return render_template("management.html", active_tab=tab)

    # ==========================================================================
    # SERVER STATUS, OPERATIONAL CONTROLS & LIVE LOGS VIEWER
    # ==========================================================================

    @app.route("/api/management/server-status", methods=["GET"])
    def management_server_status():
        start_time = app.config.get("SERVER_START_TIME", time.time())
        uptime_seconds = max(0, int(time.time() - start_time))
        disk = shutil.disk_usage(PROJECT_ROOT)
        mem = _get_memory_stats()
        db_size = os.path.getsize(DB_PATH) if os.path.isfile(DB_PATH) else 0

        upload_dir = app.config.get("UPLOAD_FOLDER", os.path.join(PROJECT_ROOT, "uploads"))
        upload_count = 0
        upload_bytes = 0
        if os.path.isdir(upload_dir):
            for root_dir, _dirs, files in os.walk(upload_dir):
                for fname in files:
                    upload_count += 1
                    try:
                        upload_bytes += os.path.getsize(os.path.join(root_dir, fname))
                    except OSError:
                        pass

        with get_session() as session:
            users = session.query(User).all()
            user_counts = {
                "total": len(users),
                "pending": sum(1 for u in users if u.approval_status == "pending"),
                "approved": sum(1 for u in users if u.approval_status == "approved"),
                "disabled": sum(1 for u in users if u.approval_status == "disabled"),
                "rejected": sum(1 for u in users if u.approval_status == "rejected"),
            }
            llm_row = session.get(LlmProviderConfig, 1)
            llm_summary = {
                "provider_label": llm_row.provider_label if llm_row else "Unconfigured",
                "base_url": llm_row.base_url if llm_row else "",
                "model_name": llm_row.model_name if llm_row else "",
                "api_key_set": _is_real_api_key(llm_row.api_key if llm_row else None),
            }
            active_jobs = session.query(EnrichmentJob).filter(
                EnrichmentJob.status.in_(["queued", "running"])
            ).count()

        with bridge._lock:
            pipeline_status = bridge.pipeline_status
            execution_mode = bridge.execution_mode
            active_investigation_id = bridge.active_investigation_id
            pending_hitl = len(bridge.pending_approvals)
            log_entries_count = len(bridge.logs)

        investigations = bridge.get_existing_investigations(search_root=PROJECT_ROOT)
        return jsonify({
            "version": app.config.get("APP_VERSION", "2.4.0-offline"),
            "uptime_seconds": uptime_seconds,
            "python_version": platform.python_version(),
            "platform": f"{platform.system()} {platform.release()}",
            "pid": os.getpid(),
            "active_threads": threading.active_count(),
            "maintenance_mode": bool(app.config.get("MAINTENANCE_MODE", False)),
            "pipeline_status": pipeline_status,
            "execution_mode": execution_mode,
            "active_investigation_id": active_investigation_id,
            "pending_hitl": pending_hitl,
            "active_enrichment_jobs": active_jobs,
            "investigations_count": len(investigations),
            "log_entries_count": log_entries_count,
            "users": user_counts,
            "llm": llm_summary,
            "storage": {
                "disk_total_bytes": disk.total,
                "disk_used_bytes": disk.used,
                "disk_free_bytes": disk.free,
                "disk_percent": round((disk.used / disk.total) * 100, 1) if disk.total else 0.0,
                "db_bytes": db_size,
                "uploads_count": upload_count,
                "uploads_bytes": upload_bytes,
            },
            "memory": mem,
        })

    @app.route("/api/management/upload-limits", methods=["GET"])
    def get_management_upload_limits():
        from core.utils import get_upload_limits
        return jsonify({"success": True, **get_upload_limits()})

    @app.route("/api/management/upload-limits", methods=["POST"])
    def update_management_upload_limits():
        from db.models import SystemSetting
        data = _json_dict()
        try:
            max_files = int(data.get("max_host_zip_files", 0))
            if max_files < 0:
                return jsonify({"success": False, "error": "max_host_zip_files must be 0 (unlimited) or a positive integer."}), 400
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "max_host_zip_files must be an integer."}), 400
        try:
            max_gb = float(data.get("max_host_zip_gb", 0))
            if not math.isfinite(max_gb) or max_gb < 0:
                return jsonify({"success": False, "error": "max_host_zip_gb must be 0 (unlimited) or a positive number."}), 400
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "max_host_zip_gb must be a number."}), 400

        now = datetime.now(timezone.utc).isoformat()
        with get_session() as session:
            for k, v in (("max_host_zip_files", str(max_files)), ("max_host_zip_gb", str(max_gb))):
                row = session.get(SystemSetting, k)
                if row is None:
                    session.add(SystemSetting(key=k, value=v, updated_at=now))
                else:
                    row.value = v
                    row.updated_at = now
        actor = current_user()["username"]
        bridge.log_event(
            "MANAGEMENT",
            f"Upload limits updated by {actor}: max_files={max_files or 'Unlimited'}, max_gb={max_gb or 'Unlimited'}",
            level="WARN",
        )
        return jsonify({"success": True, "max_host_zip_files": max_files, "max_host_zip_gb": max_gb})

    @app.route("/api/management/unc-allowlist", methods=["GET"])
    def get_unc_allowlist():
        from core.utils import get_allowed_unc_roots
        return jsonify({"success": True, "allowed_unc_roots": get_allowed_unc_roots()})

    @app.route("/api/management/unc-allowlist", methods=["POST"])
    def update_unc_allowlist():
        from db.models import SystemSetting
        data = _json_dict()
        raw_roots = data.get("allowed_unc_roots", [])
        if isinstance(raw_roots, str):
            raw_roots = raw_roots.splitlines()
        if not isinstance(raw_roots, list):
            return jsonify({"success": False, "error": "allowed_unc_roots must be a list of \\\\server\\share paths."}), 400
        cleaned = []
        for root in raw_roots:
            root = str(root).strip().rstrip("\\/")
            if not root:
                continue
            if not root.replace("/", "\\").startswith("\\\\"):
                return jsonify({"success": False, "error": f"'{root}' is not a UNC path (expected \\\\server\\share)."}), 400
            cleaned.append(root)

        value = "\n".join(cleaned)
        now = datetime.now(timezone.utc).isoformat()
        with get_session() as session:
            row = session.get(SystemSetting, "allowed_unc_roots")
            if row is None:
                session.add(SystemSetting(key="allowed_unc_roots", value=value, updated_at=now))
            else:
                row.value = value
                row.updated_at = now
        bridge.log_event(
            "MANAGEMENT",
            f"Allowed UNC roots updated by {current_user()['username']}: {cleaned or 'none'}",
            level="WARN",
        )
        return jsonify({"success": True, "allowed_unc_roots": cleaned})

    # ==========================================================================
    # RUNTIME TIMEOUTS & LIMITS (YARA scan, Authenticode check, and every
    # per-tool collector subprocess timeout that scales with evidence size --
    # Volatility's own timeout stays on its dedicated endpoint above, next to
    # the Symbols manager it's paired with in the UI)
    # ==========================================================================

    # Keys handled here deliberately exclude "volatility_timeout_seconds",
    # which keeps its own dedicated endpoint/UI panel above.
    _OTHER_RUNTIME_TIMEOUT_KEYS = (
        "yara_scan_timeout_seconds",
        "authenticode_timeout_seconds",
        "autoruns_timeout_seconds",
        "ez_tool_parse_timeout_seconds",
        "regripper_timeout_seconds",
        "ram_acquisition_timeout_seconds",
        "collector_overall_timeout_seconds",
    )

    @app.route("/api/management/runtime-timeouts", methods=["GET"])
    def get_runtime_timeouts_route():
        from core.utils import get_runtime_timeout
        return jsonify({
            "success": True,
            "timeouts": {key: get_runtime_timeout(key) for key in _OTHER_RUNTIME_TIMEOUT_KEYS},
        })

    @app.route("/api/management/runtime-timeouts", methods=["POST"])
    def update_runtime_timeouts_route():
        from db.models import SystemSetting
        data = _json_dict()
        incoming = data.get("timeouts")
        if not isinstance(incoming, dict):
            return jsonify({"success": False, "error": "Expected a 'timeouts' object."}), 400

        validated = {}
        for key, raw_value in incoming.items():
            if key not in _OTHER_RUNTIME_TIMEOUT_KEYS:
                return jsonify({"success": False, "error": f"Unknown timeout key: {key!r}"}), 400
            try:
                value = int(raw_value)
                if value < 1:
                    return jsonify({"success": False, "error": f"{key} must be a positive integer (seconds)."}), 400
            except (TypeError, ValueError):
                return jsonify({"success": False, "error": f"{key} must be an integer."}), 400
            validated[key] = value

        now = datetime.now(timezone.utc).isoformat()
        with get_session() as session:
            for key, value in validated.items():
                row = session.get(SystemSetting, key)
                if row is None:
                    session.add(SystemSetting(key=key, value=str(value), updated_at=now))
                else:
                    row.value = str(value)
                    row.updated_at = now
        bridge.log_event(
            "MANAGEMENT",
            f"Runtime timeouts updated by {current_user()['username']}: {validated}",
            level="WARN",
        )
        from core.utils import get_runtime_timeout
        return jsonify({
            "success": True,
            "timeouts": {key: get_runtime_timeout(key) for key in _OTHER_RUNTIME_TIMEOUT_KEYS},
        })

    @app.route("/api/management/operations/maintenance", methods=["POST"])
    def toggle_maintenance_mode():
        data = _json_dict()
        enabled = bool(data.get("enabled", False))
        app.config["MAINTENANCE_MODE"] = enabled
        state_str = "ENABLED" if enabled else "DISABLED"
        bridge.log_event("MANAGEMENT", f"Maintenance mode {state_str} by {current_user()['username']}", level="WARN")
        return jsonify({"success": True, "maintenance_mode": enabled})

    @app.route("/api/management/operations/reset-pipeline", methods=["POST"])
    def force_reset_pipeline():
        bridge.save_snapshot(force=True)
        cancel_active_pipeline()
        bridge.set_pause_state(False, announce=False)
        bridge.reset_state()
        if hasattr(bridge, "cancel_event"):
            bridge.cancel_event.set()
        bridge.log_event("MANAGEMENT", f"Pipeline force-reset to IDLE by {current_user()['username']}", level="WARN")
        return jsonify({"success": True})

    @app.route("/api/management/operations/clear-uploads", methods=["POST"])
    def clear_temp_uploads():
        upload_dir = app.config.get("UPLOAD_FOLDER", os.path.join(PROJECT_ROOT, "uploads"))
        removed = 0
        if os.path.isdir(upload_dir):
            for entry in os.listdir(upload_dir):
                full = os.path.join(upload_dir, entry)
                try:
                    if os.path.isdir(full) and not os.path.islink(full):
                        shutil.rmtree(full)
                    else:
                        os.remove(full)
                    removed += 1
                except OSError:
                    pass
        bridge.log_event("MANAGEMENT", f"Cleared {removed} temporary upload item(s) by {current_user()['username']}", level="INFO")
        return jsonify({"success": True, "removed": removed})

    @app.route("/api/management/operations/backup-db", methods=["GET"])
    def download_db_backup():
        """Create a consistent SQLite online backup and stream it to the admin."""
        if not os.path.isfile(DB_PATH):
            return jsonify({"success": False, "error": "Database file not found"}), 404
        fd, tmp_path = tempfile.mkstemp(prefix="iai_backup_", suffix=".db")
        os.close(fd)
        try:
            src_conn = sqlite3.connect(DB_PATH, timeout=10.0)
            dst_conn = sqlite3.connect(tmp_path, timeout=10.0)
            try:
                src_conn.backup(dst_conn)
            finally:
                dst_conn.close()
                src_conn.close()
        except sqlite3.Error as e:
            try:
                os.remove(tmp_path)
            except OSError:
                pass
            return jsonify({"success": False, "error": f"Database backup failed: {e}"}), 500

        def _cleanup_backup():
            try:
                if os.path.isfile(tmp_path):
                    os.remove(tmp_path)
            except OSError:
                pass

        @after_this_request
        def _schedule_cleanup(response):
            response.call_on_close(_cleanup_backup)
            return response

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        bridge.log_event("MANAGEMENT", f"Database backup downloaded by {current_user()['username']}", level="INFO")
        return send_file(
            tmp_path,
            as_attachment=True,
            download_name=f"iai_backup_{stamp}.db",
            mimetype="application/octet-stream",
        )

    @app.route("/api/management/logs", methods=["GET"])
    def management_logs():
        level_filter = (request.args.get("level") or "").strip().upper()
        source_filter = (request.args.get("source") or "").strip().upper()
        query = (request.args.get("q") or "").strip().lower()
        try:
            limit = max(1, min(int(request.args.get("limit", 500)), 2000))
        except (TypeError, ValueError):
            limit = 500

        with bridge._lock:
            logs_snapshot = list(bridge.logs)
        sources = sorted({str(e.get("source", "")) for e in logs_snapshot if e.get("source")})
        filtered = []
        for entry in logs_snapshot:
            if level_filter and str(entry.get("level", "")).upper() != level_filter:
                continue
            if source_filter and str(entry.get("source", "")).upper() != source_filter:
                continue
            if query:
                hay = f"{entry.get('source', '')} {entry.get('level', '')} {entry.get('message', '')}".lower()
                if query not in hay:
                    continue
            filtered.append(entry)
        return jsonify({
            "logs": filtered[-limit:],
            "total": len(logs_snapshot),
            "filtered_total": len(filtered),
            "sources": sources,
        })

    @app.route("/api/management/logs/clear", methods=["POST"])
    def management_clear_logs():
        if hasattr(bridge, "clear_logs"):
            bridge.clear_logs()
        else:
            with bridge._lock:
                bridge.logs = []
        bridge.log_event("MANAGEMENT", f"Live log buffer cleared by {current_user()['username']}", level="WARN")
        return jsonify({"success": True})

    @app.route("/api/management/logs/download", methods=["GET"])
    def management_download_logs():
        with bridge._lock:
            logs_snapshot = list(bridge.logs)
        lines = [
            f"[{e.get('timestamp', '')}] [{e.get('level', 'INFO')}] [{e.get('source', 'SYSTEM')}] {e.get('message', '')}"
            for e in logs_snapshot
        ]
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        return Response(
            "\n".join(lines) + "\n",
            mimetype="text/plain; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=iai_server_logs_{stamp}.log"},
        )

    # ==========================================================================
    # EXCLUSION RULES
    # ==========================================================================

    @app.route("/api/management/exclusions", methods=["GET"])
    def list_exclusion_rules():
        with get_session() as session:
            rows = session.query(ExclusionRule).order_by(ExclusionRule.created_at.desc()).all()
            return jsonify({"rules": [_exclusion_rule_dict(r) for r in rows]})

    @app.route("/api/management/exclusions", methods=["POST"])
    def create_exclusion_rule():
        data = _json_dict()
        for opt_field in ("pattern_mode", "matching_action", "source_agent_filter", "min_severity_filter", "expiration_date"):
            if opt_field in data and data[opt_field] is not None and not isinstance(data[opt_field], str):
                return jsonify({"success": False, "error": f"{opt_field} must be a string or null"}), 400
        rule_type = _str_strip(data.get("rule_type"))
        pattern_value = _str_strip(data.get("pattern_value"))
        pattern_mode = _str_strip(data.get("pattern_mode"), "exact") or "exact"
        description_reason = _str_strip(data.get("description_reason"))
        if not rule_type or not pattern_value or not description_reason:
            return jsonify({"success": False, "error": "rule_type, pattern_value, and description_reason are required"}), 400
        if rule_type == "ip_cidr" or (rule_type == "ip" and pattern_mode == "cidr"):
            try:
                ipaddress.ip_network(pattern_value, strict=False)
            except ValueError:
                return jsonify({"success": False, "error": f"Invalid CIDR network: {pattern_value}"}), 400

        rule_id = exclusion_engine.new_rule_id()
        with get_session() as session:
            session.add(ExclusionRule(
                rule_id=rule_id,
                rule_type=rule_type,
                pattern_value=pattern_value,
                pattern_mode=pattern_mode,
                matching_action=_str_strip(data.get("matching_action"), "mark_excluded") or "mark_excluded",
                description_reason=description_reason,
                source_agent_filter=_str_strip(data.get("source_agent_filter")) or None,
                min_severity_filter=_str_strip(data.get("min_severity_filter")) or None,
                created_by=current_user()["username"],
                created_at=datetime.now(timezone.utc).isoformat(),
                expiration_date=_str_strip(data.get("expiration_date")) or None,
                is_active=True,
            ))
        exclusion_engine.invalidate()
        bridge.log_event("MANAGEMENT", f"Exclusion rule created ({rule_type}: {pattern_value}) by {current_user()['username']}", level="WARN")
        return jsonify({"success": True, "rule_id": rule_id})

    @app.route("/api/management/exclusions/<rule_id>", methods=["PATCH"])
    def update_exclusion_rule(rule_id):
        data = _json_dict()
        _REQUIRED_STR_FIELDS = ("rule_type", "pattern_value", "description_reason")
        for req_field in _REQUIRED_STR_FIELDS:
            if req_field in data:
                val = data[req_field]
                if not isinstance(val, str) or not val.strip():
                    return jsonify({"success": False, "error": f"{req_field} cannot be null or empty"}), 400
        for opt_field in ("pattern_mode", "matching_action", "source_agent_filter", "min_severity_filter", "expiration_date"):
            if opt_field in data and data[opt_field] is not None and not isinstance(data[opt_field], str):
                return jsonify({"success": False, "error": f"{opt_field} must be a string or null"}), 400
        if "is_active" in data:
            raw_active = data["is_active"]
            if isinstance(raw_active, bool):
                coerced_active = raw_active
            elif isinstance(raw_active, int) and raw_active in (0, 1):
                coerced_active = bool(raw_active)
            else:
                return jsonify({"success": False, "error": "is_active must be a boolean"}), 400

        with get_session() as session:
            row = session.get(ExclusionRule, rule_id)
            if not row:
                return jsonify({"success": False, "error": "Rule not found"}), 404
            eff_type = data["rule_type"].strip() if "rule_type" in data else row.rule_type
            eff_pattern = data["pattern_value"].strip() if "pattern_value" in data else row.pattern_value
            eff_mode = (data["pattern_mode"].strip() if isinstance(data.get("pattern_mode"), str) else row.pattern_mode) if "pattern_mode" in data else row.pattern_mode
            if eff_type == "ip_cidr" or (eff_type == "ip" and eff_mode == "cidr"):
                try:
                    ipaddress.ip_network(eff_pattern, strict=False)
                except ValueError:
                    return jsonify({"success": False, "error": f"Invalid CIDR network: {eff_pattern}"}), 400

            for field in ("rule_type", "pattern_value", "pattern_mode", "matching_action",
                          "description_reason", "source_agent_filter", "min_severity_filter",
                          "expiration_date", "is_active"):
                if field in data:
                    if field == "is_active":
                        setattr(row, field, coerced_active)
                    elif field in _REQUIRED_STR_FIELDS:
                        setattr(row, field, data[field].strip())
                    else:
                        setattr(row, field, data[field])
        exclusion_engine.invalidate()
        return jsonify({"success": True})

    @app.route("/api/management/exclusions/<rule_id>", methods=["DELETE"])
    def delete_exclusion_rule(rule_id):
        with get_session() as session:
            row = session.get(ExclusionRule, rule_id)
            if not row:
                return jsonify({"success": False, "error": "Rule not found"}), 404
            session.delete(row)
        exclusion_engine.invalidate()
        bridge.log_event("MANAGEMENT", f"Exclusion rule {rule_id} deleted by {current_user()['username']}", level="WARN")
        return jsonify({"success": True})

    @app.route("/api/management/exclusions/test", methods=["POST"])
    def test_exclusion_rule():
        data = _json_dict()
        try:
            result = exclusion_engine.test_rule(
                data.get("rule_type"), data.get("pattern_value", ""),
                data.get("pattern_mode", "exact"), data.get("sample_value", ""),
            )
        except Exception as e:
            return jsonify({"success": False, "error": str(e)}), 400
        return jsonify({"success": True, "matches": result})

    @app.route("/api/management/exclusions/impact", methods=["GET"])
    def exclusion_rules_impact():
        findings = bridge.get_all_findings(include_deleted=True, include_excluded=True)
        counts = {}
        for f in findings:
            if f.get("excluded") and f.get("excluded_by_rule_id"):
                counts[f["excluded_by_rule_id"]] = counts.get(f["excluded_by_rule_id"], 0) + 1
        return jsonify({"impact": counts, "total_suppressed": sum(counts.values())})

    _HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")

    def _get_baseline_domain_colors() -> dict:
        from db.models import SystemSetting
        try:
            with get_session() as session:
                row = session.get(SystemSetting, "baseline_domain_colors")
                if row and row.value:
                    parsed = json.loads(row.value)
                    if isinstance(parsed, dict):
                        return {str(k): str(v) for k, v in parsed.items() if _HEX_COLOR_RE.fullmatch(str(v))}
        except Exception:
            pass
        return {}

    def _save_baseline_domain_color(domain: str, color: str) -> dict:
        from db.models import SystemSetting
        d = (domain or "").strip()
        c = (color or "").strip()
        colors = _get_baseline_domain_colors()
        if d and _HEX_COLOR_RE.fullmatch(c):
            colors[d] = c
            now = datetime.now(timezone.utc).isoformat()
            with get_session() as session:
                row = session.get(SystemSetting, "baseline_domain_colors")
                if row is None:
                    session.add(SystemSetting(key="baseline_domain_colors", value=json.dumps(colors), updated_at=now))
                else:
                    row.value = json.dumps(colors)
                    row.updated_at = now
        return colors

    def _format_baseline_reason(domain: str, reason: str) -> str:
        d = (domain or "").strip().replace("]", "")
        r = (reason or "Golden-image baseline").strip()
        if d:
            return f"[Domain: {d}] {r}"
        return r

    @app.route("/api/management/baseline-domains", methods=["GET"])
    def get_baseline_domains():
        return jsonify({"success": True, "colors": _get_baseline_domain_colors()})

    @app.route("/api/management/baseline-domains/color", methods=["POST"])
    def update_baseline_domain_color():
        data = _json_dict()
        domain = _str_strip(data.get("domain"))
        color = _str_strip(data.get("color"))
        if not domain:
            return jsonify({"success": False, "error": "domain is required"}), 400
        if not _HEX_COLOR_RE.fullmatch(color):
            return jsonify({"success": False, "error": "color must be a #RRGGBB hex value"}), 400
        colors = _save_baseline_domain_color(domain, color)
        return jsonify({"success": True, "colors": colors})

    @app.route("/api/management/exclusions/import-baseline", methods=["POST"])
    def import_baseline_hashes():
        data = _json_dict()
        hashes = data.get("hashes")
        if not isinstance(hashes, list):
            return jsonify({"success": False, "error": "hashes must be a list"}), 400
        domain = _str_strip(data.get("domain"))
        domain_color = _str_strip(data.get("domain_color"))
        raw_reason = _str_strip(data.get("description_reason"), "Golden-image baseline import") or "Golden-image baseline import"
        reason = _format_baseline_reason(domain, raw_reason)
        if domain and domain_color:
            _save_baseline_domain_color(domain, domain_color)
        clean_hashes = sorted({h.strip() for h in hashes if isinstance(h, str) and h.strip()})
        if not clean_hashes:
            return jsonify({"success": False, "error": "No valid hashes provided"}), 400

        now = datetime.now(timezone.utc).isoformat()
        created = []
        with get_session() as session:
            for h in clean_hashes:
                rule_id = exclusion_engine.new_rule_id()
                session.add(ExclusionRule(
                    rule_id=rule_id, rule_type="file_hash", pattern_value=h, pattern_mode="exact",
                    matching_action="mark_excluded", description_reason=reason,
                    created_by=current_user()["username"], created_at=now, is_active=True,
                ))
                created.append(rule_id)
        exclusion_engine.invalidate()
        bridge.log_event("MANAGEMENT", f"Baseline import: {len(created)} hash exclusion rules created by {current_user()['username']}" + (f" (domain: {domain})" if domain else ""), level="WARN")
        return jsonify({"success": True, "created_count": len(created), "domain": domain})

    @app.route("/api/management/exclusions/upload-baseline", methods=["POST"])
    def upload_baseline_hashes_file():
        """Upload a .txt or .csv golden-image hash file (e.g. hash_manifest.csv)
        and bulk-create deduplicated file_hash exclusion rules."""
        if "file" not in request.files:
            return jsonify({"success": False, "error": "No file uploaded"}), 400
        up = request.files["file"]
        fname = (up.filename or "").lower()
        if not fname.endswith((".txt", ".csv")):
            return jsonify({"success": False, "error": "Only .txt or .csv hash files are supported"}), 400
        limit = 20 * 1024 * 1024
        raw = up.read(limit + 1)
        if len(raw) > limit:
            return jsonify({"success": False, "error": "Baseline file exceeds the 20 MB upload limit"}), 413
        text = raw.decode("utf-8", errors="replace")
        domain = (request.form.get("domain") or "").strip()
        domain_color = (request.form.get("domain_color") or "").strip()
        raw_reason = (request.form.get("description_reason") or f"Baseline upload ({secure_filename(up.filename or 'hashes')})").strip()
        reason = _format_baseline_reason(domain, raw_reason)
        if domain and domain_color:
            _save_baseline_domain_color(domain, domain_color)

        hash_re = re.compile(r"\b(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
        found = set()
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            for m in hash_re.findall(s):
                found.add(m.lower())

        if not found:
            return jsonify({"success": False, "error": "No valid MD5, SHA-1, or SHA-256 hashes found in file"}), 400

        now = datetime.now(timezone.utc).isoformat()
        actor = current_user()["username"]
        created = 0
        skipped = 0
        with get_session() as session:
            existing = {
                r.pattern_value.strip().lower()
                for r in session.query(ExclusionRule).filter(ExclusionRule.rule_type == "file_hash").all()
            }
            for h in sorted(found):
                if h in existing:
                    skipped += 1
                    continue
                session.add(ExclusionRule(
                    rule_id=exclusion_engine.new_rule_id(),
                    rule_type="file_hash",
                    pattern_value=h,
                    pattern_mode="exact",
                    matching_action="mark_excluded",
                    description_reason=reason,
                    created_by=actor,
                    created_at=now,
                    is_active=True,
                ))
                existing.add(h)
                created += 1
        exclusion_engine.invalidate()
        bridge.log_event("MANAGEMENT", f"Baseline file upload: {created} hashes added ({skipped} duplicates skipped) by {actor}", level="WARN")
        return jsonify({"success": True, "created_count": created, "skipped_count": skipped})

    # ==========================================================================
    # LLM PROVIDER CONFIG
    # ==========================================================================

    @app.route("/api/management/llm-config", methods=["GET"])
    def get_llm_config():
        with get_session() as session:
            row = session.get(LlmProviderConfig, 1)
            if row is None:
                row = LlmProviderConfig(id=1)
                session.add(row)
                session.flush()
            return jsonify({
                "provider_label": row.provider_label, "base_url": row.base_url,
                "api_key_set": _is_real_api_key(row.api_key), "model_name": row.model_name,
                "context_limit": row.context_limit,
                "verify_ssl": bool(row.verify_ssl if row.verify_ssl is not None else True),
                "updated_at": row.updated_at,
            })

    @app.route("/api/management/llm-config", methods=["POST"])
    def update_llm_config():
        data = _json_dict()
        for opt_field in ("provider_label", "model_name"):
            if opt_field in data and data[opt_field] is not None and not isinstance(data[opt_field], str):
                return jsonify({"success": False, "error": f"{opt_field} must be a string or null"}), 400
        if "base_url" in data:
            url_err = _validate_llm_url(data.get("base_url"))
            if url_err:
                return jsonify({"success": False, "error": url_err}), 400
        context_limit = None
        if "context_limit" in data:
            try:
                context_limit = int(data["context_limit"])
                if context_limit < 1000 or context_limit > 2_000_000:
                    return jsonify({"success": False, "error": "context_limit must be between 1,000 and 2,000,000"}), 400
            except (TypeError, ValueError):
                return jsonify({"success": False, "error": "context_limit must be an integer"}), 400
        with get_session() as session:
            row = session.get(LlmProviderConfig, 1)
            if row is None:
                row = LlmProviderConfig(id=1)
                session.add(row)
            raw_label = data.get("provider_label")
            if raw_label and isinstance(raw_label, str) and raw_label.strip():
                row.provider_label = raw_label.strip()
            elif not row.provider_label or "provider_label" in data:
                try:
                    _host = urlparse(_str_strip(data.get("base_url"), row.base_url or "")).hostname
                except Exception:
                    _host = None
                row.provider_label = f"Custom ({_host})" if _host else (row.provider_label or "Custom OpenAI-compatible")
            from core.llm_config import normalize_llm_base_url
            row.base_url = normalize_llm_base_url(_str_strip(data.get("base_url"), row.base_url or "") or (row.base_url or ""))
            if data.get("api_key") and isinstance(data["api_key"], str):
                row.api_key = data["api_key"]
            row.model_name = data.get("model_name", row.model_name)
            if context_limit is not None:
                row.context_limit = context_limit
            if "verify_ssl" in data and isinstance(data["verify_ssl"], bool):
                row.verify_ssl = data["verify_ssl"]
            row.updated_at = datetime.now(timezone.utc).isoformat()
        bridge.log_event("MANAGEMENT", f"LLM provider config updated by {current_user()['username']}", level="WARN")
        return jsonify({"success": True})

    @app.route("/api/management/llm-config/test", methods=["POST"])
    def test_llm_config():
        data = _json_dict()
        with get_session() as session:
            row = session.get(LlmProviderConfig, 1)
            saved_url = row.base_url if row else ""
            saved_key = row.api_key if row else ""
            saved_model = row.model_name if row else ""
            saved_verify_ssl = bool(row.verify_ssl if (row and row.verify_ssl is not None) else True)

        from core.llm_config import candidate_openai_base_urls, create_offline_openai_client, normalize_llm_base_url, _is_local_or_private_host

        candidate_url = normalize_llm_base_url(_str_strip(data.get("base_url")) or (saved_url or "").strip())
        url_err = _validate_llm_url(candidate_url)
        if url_err:
            return jsonify({"success": False, "error": url_err}), 400

        verify_ssl = data["verify_ssl"] if isinstance(data.get("verify_ssl"), bool) else saved_verify_ssl

        # Never forward the stored API key to a different (unsaved) base_url.
        # Local/LAN endpoints (Ollama/vLLM/LM Studio) may run with no API key at all.
        if data.get("api_key") and isinstance(data["api_key"], str):
            api_key = data["api_key"].strip()
        elif candidate_url == normalize_llm_base_url(saved_url or ""):
            api_key = saved_key
        elif _is_local_or_private_host(urlparse(candidate_url).hostname or ""):
            api_key = "not-required"
        else:
            return jsonify({
                "success": False,
                "error": "Provide an API key when testing a different Base URL (stored keys are never forwarded to unsaved endpoints).",
            }), 400

        model_name = data.get("model_name") or saved_model

        async def _probe():
            last_err = None
            for probe_url in candidate_openai_base_urls(candidate_url):
                try:
                    async with create_offline_openai_client(
                        probe_url, api_key, timeout=45.0, follow_redirects=False, verify_ssl=verify_ssl
                    ) as client:
                        response = await asyncio.wait_for(
                            client.chat.completions.create(
                                model=model_name,
                                messages=[{"role": "user", "content": "Reply with exactly one word: OK"}],
                                max_tokens=16,
                            ),
                            timeout=45,
                        )
                        msg = response.choices[0].message
                        return (msg.content or getattr(msg, "reasoning_content", None) or "OK"), probe_url
                except Exception as exc:
                    last_err = exc
                    if getattr(exc, "status_code", None) in (404, 405):
                        continue
                    raise
            if last_err is not None:
                raise last_err
            raise RuntimeError("No candidate URL available")

        start = time.time()
        try:
            reply, resolved_url = asyncio.run(_probe())
            return jsonify({
                "success": True,
                "reply": reply,
                "resolved_base_url": resolved_url,
                "elapsed_seconds": round(time.time() - start, 2),
            })
        except asyncio.TimeoutError:
            return jsonify({"success": False, "error": "Timed out after 45s -- endpoint unreachable or model still loading."}), 502
        except Exception as e:
            status_code = getattr(e, "status_code", None)
            detail = f"{type(e).__name__} (HTTP {status_code})" if status_code else type(e).__name__
            return jsonify({"success": False, "error": f"LLM probe failed: {detail}"}), 502

    @app.route("/api/management/llm-config/models", methods=["POST"])
    def fetch_llm_models():
        """Fetch available model IDs from an OpenAI-compatible endpoint using
        only Base URL and (optional for LAN) API key, auto-probing /v1, /api,
        and /api/v1 if the user pasted a bare host:port URL."""
        data = _json_dict()
        with get_session() as session:
            row = session.get(LlmProviderConfig, 1)
            saved_url = row.base_url if row else ""
            saved_key = row.api_key if row else ""
            saved_verify_ssl = bool(row.verify_ssl if (row and row.verify_ssl is not None) else True)

        from core.llm_config import candidate_openai_base_urls, create_offline_openai_client, normalize_llm_base_url, _is_local_or_private_host

        candidate_url = normalize_llm_base_url(_str_strip(data.get("base_url")) or (saved_url or "").strip())
        url_err = _validate_llm_url(candidate_url)
        if url_err:
            return jsonify({"success": False, "error": url_err}), 400

        verify_ssl = data["verify_ssl"] if isinstance(data.get("verify_ssl"), bool) else saved_verify_ssl

        if data.get("api_key") and isinstance(data["api_key"], str):
            api_key = data["api_key"].strip()
        elif candidate_url == normalize_llm_base_url(saved_url or ""):
            api_key = saved_key
        elif _is_local_or_private_host(urlparse(candidate_url).hostname or ""):
            api_key = "not-required"
        else:
            return jsonify({
                "success": False,
                "error": "Enter your API key to fetch models from this Base URL.",
            }), 400

        async def _list_models():
            last_err = None
            for probe_url in candidate_openai_base_urls(candidate_url):
                try:
                    async with create_offline_openai_client(
                        probe_url, api_key, timeout=20.0, follow_redirects=False, verify_ssl=verify_ssl
                    ) as client:
                        page = await asyncio.wait_for(client.models.list(), timeout=20)
                        ids = []
                        for item in getattr(page, "data", None) or []:
                            mid = getattr(item, "id", None)
                            if isinstance(mid, str) and mid.strip():
                                ids.append(mid.strip())
                        if ids or probe_url == candidate_url:
                            if ids:
                                return sorted(set(ids)), probe_url
                            # If bare URL returned empty list, still try /v1 /api before giving up
                            last_err = None
                            continue
                except Exception as exc:
                    last_err = exc
                    if getattr(exc, "status_code", None) in (404, 405):
                        continue
                    raise
            if last_err is not None:
                raise last_err
            return [], candidate_url

        try:
            models, resolved_url = asyncio.run(_list_models())
            return jsonify({
                "success": True,
                "models": models,
                "count": len(models),
                "resolved_base_url": resolved_url,
            })
        except asyncio.TimeoutError:
            return jsonify({"success": False, "error": "Timed out after 20s while fetching models."}), 502
        except Exception as e:
            status_code = getattr(e, "status_code", None)
            detail = f"{type(e).__name__} (HTTP {status_code})" if status_code else type(e).__name__
            return jsonify({"success": False, "error": f"Failed to fetch models: {detail}"}), 502

    # ==========================================================================
    # YARA RULES
    # ==========================================================================

    @app.route("/api/management/yara-rules", methods=["GET"])
    def list_yara_rules():
        with get_session() as session:
            rows = session.query(YaraRule).order_by(YaraRule.created_at.desc()).all()
            return jsonify({"rules": [
                {"rule_id": r.rule_id, "name": r.name, "rule_text": r.rule_text, "is_active": r.is_active,
                 "created_by": r.created_by, "created_at": r.created_at,
                 "last_match_count": r.last_match_count, "last_error": r.last_error}
                for r in rows
            ]})

    @app.route("/api/management/yara-rules", methods=["POST"])
    def create_yara_rule():
        data = _json_dict()
        name = _str_strip(data.get("name"))
        rule_text = data.get("rule_text") if isinstance(data.get("rule_text"), str) else ""
        if not name or not rule_text.strip():
            return jsonify({"success": False, "error": "name and rule_text are required"}), 400
        error = yara_engine.validate_rule_text(rule_text)
        if error:
            return jsonify({"success": False, "error": f"YARA compile error: {error}"}), 400

        rule_id = "yara-" + os.urandom(8).hex()
        with get_session() as session:
            session.add(YaraRule(
                rule_id=rule_id, name=name, rule_text=rule_text, is_active=True,
                created_by=current_user()["username"], created_at=datetime.now(timezone.utc).isoformat(),
            ))
        yara_engine.invalidate()
        return jsonify({"success": True, "rule_id": rule_id})

    @app.route("/api/management/yara-rules/<rule_id>", methods=["PATCH"])
    def update_yara_rule(rule_id):
        data = _json_dict()
        if "name" in data:
            if not isinstance(data["name"], str) or not data["name"].strip():
                return jsonify({"success": False, "error": "name cannot be null or empty"}), 400
        if "rule_text" in data:
            if not isinstance(data["rule_text"], str) or not data["rule_text"].strip():
                return jsonify({"success": False, "error": "rule_text cannot be null or empty"}), 400
        with get_session() as session:
            row = session.get(YaraRule, rule_id)
            if not row:
                return jsonify({"success": False, "error": "Rule not found"}), 404
            if "rule_text" in data:
                error = yara_engine.validate_rule_text(data["rule_text"])
                if error:
                    return jsonify({"success": False, "error": f"YARA compile error: {error}"}), 400
                row.rule_text = data["rule_text"]
                row.last_error = None
            if "name" in data:
                row.name = data["name"].strip()
            if "is_active" in data:
                row.is_active = bool(data["is_active"])
        yara_engine.invalidate()
        return jsonify({"success": True})

    @app.route("/api/management/yara-rules/<rule_id>", methods=["DELETE"])
    def delete_yara_rule(rule_id):
        with get_session() as session:
            row = session.get(YaraRule, rule_id)
            if not row:
                return jsonify({"success": False, "error": "Rule not found"}), 404
            session.delete(row)
        yara_engine.invalidate()
        return jsonify({"success": True})

    def _yara_packs_dir():
        d = os.path.join(PROJECT_ROOT, "tools", "yara_rules")
        os.makedirs(d, exist_ok=True)
        return d

    def _yara_pack_search_dirs():
        """Return deduplicated list of directories to scan for YARA packs:
        user-writable PROJECT_ROOT/tools/yara_rules first, followed by
        BUNDLE_ROOT/tools/yara_rules and repo root fallback so custom
        IAI_DATA_DIR never hides bundled packs."""
        bundle_root = app.config.get("BUNDLE_ROOT") or PROJECT_ROOT
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        candidates = [_yara_packs_dir()]
        if getattr(sys, "frozen", False):
            candidates.append(os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "tools", "yara_rules"))
        candidates.extend([
            os.path.join(bundle_root, "tools", "yara_rules"),
            os.path.join(repo_root, "tools", "yara_rules"),
        ])
        seen = set()
        dirs = []
        for d in candidates:
            norm = os.path.normcase(os.path.abspath(d))
            if norm not in seen and os.path.isdir(d):
                seen.add(norm)
                dirs.append(d)
        return dirs

    def _invalidate_all_yara():
        yara_engine.invalidate()
        try:
            from agents.file_analysis import yara_scanner
            yara_scanner.invalidate_dir_cache()
        except Exception:
            pass

    @app.route("/api/management/yara-packs", methods=["GET"])
    def list_yara_packs():
        import gzip
        packs_by_name = {}
        for packs_dir in _yara_pack_search_dirs():
            for entry in sorted(os.listdir(packs_dir)):
                low_e = entry.lower()
                if not low_e.endswith((".yar", ".yara", ".yar.gz", ".yara.gz")):
                    continue
                if entry in packs_by_name:
                    continue
                full = os.path.join(packs_dir, entry)
                if not os.path.isfile(full) or os.path.islink(full):
                    continue
                st = os.stat(full)
                try:
                    if low_e.endswith(".gz"):
                        with gzip.open(full, "rt", encoding="utf-8", errors="ignore") as f:
                            txt = f.read()
                    else:
                        with open(full, "r", encoding="utf-8", errors="ignore") as f:
                            txt = f.read()
                    rule_cnt = len(re.findall(r"^\s*rule\s+[A-Za-z0-9_]+", txt, re.M))
                except OSError:
                    rule_cnt = 0
                packs_by_name[entry] = {
                    "filename": entry,
                    "size_bytes": st.st_size,
                    "rule_count": rule_cnt,
                    "updated_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                }
        packs = [packs_by_name[k] for k in sorted(packs_by_name)]
        return jsonify({"packs": packs})

    @app.route("/api/management/yara-packs/<filename>", methods=["DELETE"])
    def delete_yara_pack(filename):
        safe = secure_filename(filename or "")
        if not safe or safe != filename or not safe.lower().endswith((".yar", ".yara", ".yar.gz", ".yara.gz")):
            return jsonify({"success": False, "error": "Invalid pack filename"}), 400
        full = os.path.join(_yara_packs_dir(), safe)
        if not os.path.isfile(full):
            return jsonify({"success": False, "error": "YARA pack not found"}), 404
        os.remove(full)
        _invalidate_all_yara()
        bridge.log_event("MANAGEMENT", f"YARA pack '{safe}' deleted by {current_user()['username']}", level="WARN")
        return jsonify({"success": True})

    @app.route("/api/management/yara-rules/upload", methods=["POST"])
    def upload_yara_rules():
        """Upload a .yar/.yara file or .zip of YARA files into tools/yara_rules/
        (target='pack', default) or into the DB yara_rules table (target='db')."""
        if "file" not in request.files:
            return jsonify({"success": False, "error": "No file uploaded"}), 400
        up = request.files["file"]
        orig = (up.filename or "").strip()
        target = (request.form.get("target") or "pack").strip().lower()
        if not orig.lower().endswith((".yar", ".yara", ".zip")):
            return jsonify({"success": False, "error": "Only .yar, .yara, or .zip files are supported"}), 400

        limit = 50 * 1024 * 1024
        raw = up.read(limit + 1)
        if len(raw) > limit:
            return jsonify({"success": False, "error": "YARA upload exceeds the 50 MB limit"}), 413
        items = []  # list of (safe_name, rule_text)
        if orig.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                    total_bytes = 0
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        if not info.filename.lower().endswith((".yar", ".yara")):
                            continue
                        if ".." in info.filename or info.filename.startswith(("/", "\\")):
                            return jsonify({"success": False, "error": "Unsafe path in ZIP archive"}), 400
                        with zf.open(info, "r") as fh:
                            chunk = fh.read(30 * 1024 * 1024 + 1)
                        total_bytes += len(chunk)
                        if total_bytes > 50 * 1024 * 1024:
                            return jsonify({"success": False, "error": "ZIP exceeds 50 MB YARA limit"}), 413
                        safe_name = secure_filename(os.path.basename(info.filename))
                        if safe_name and safe_name.lower().endswith((".yar", ".yara")):
                            items.append((safe_name, chunk.decode("utf-8", errors="replace")))
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error):
                return jsonify({"success": False, "error": "Invalid, encrypted, or corrupted ZIP archive"}), 400
        else:
            safe_name = secure_filename(orig)
            if not safe_name or not safe_name.lower().endswith((".yar", ".yara")):
                return jsonify({"success": False, "error": "Invalid YARA filename"}), 400
            items.append((safe_name, raw.decode("utf-8", errors="replace")))

        if not items:
            return jsonify({"success": False, "error": "No .yar/.yara files found in upload"}), 400

        try:
            import yara as _yara_mod
        except ImportError:
            return jsonify({"success": False, "error": "YARA engine (yara-python) is not installed on this server."}), 503

        externals = {"filename": "", "filepath": "", "extension": "", "filetype": ""}
        saved = []
        errors = []
        actor = current_user()["username"]
        now = datetime.now(timezone.utc).isoformat()
        packs_dir = _yara_packs_dir()

        for safe_name, text in items:
            if target == "db":
                err = yara_engine.validate_rule_text(text)
                if err:
                    errors.append(f"{safe_name}: {err}")
                    continue
                rule_id = "yara-" + os.urandom(8).hex()
                with get_session() as session:
                    session.add(YaraRule(
                        rule_id=rule_id, name=os.path.splitext(safe_name)[0],
                        rule_text=text, is_active=True, created_by=actor, created_at=now,
                    ))
                saved.append(safe_name)
            else:
                try:
                    _yara_mod.compile(source=text, externals=externals, includes=False)
                except Exception as e:
                    errors.append(f"{safe_name}: {e}")
                    continue
                out_path = os.path.join(packs_dir, safe_name)
                with open(out_path, "w", encoding="utf-8") as f:
                    f.write(text)
                saved.append(safe_name)

        if not saved:
            return jsonify({"success": False, "error": "All uploaded YARA files failed compilation.", "errors": errors}), 400
        _invalidate_all_yara()
        bridge.log_event("MANAGEMENT", f"Uploaded {len(saved)} YARA file(s) ({target}) by {actor}", level="INFO")
        return jsonify({"success": True, "saved": saved, "errors": errors})

    # ==========================================================================
    # SIGMA RULES
    # ==========================================================================

    @app.route("/api/management/sigma-rules", methods=["GET"])
    def list_sigma_rules():
        with get_session() as session:
            rows = session.query(SigmaRule).order_by(SigmaRule.created_at.desc()).all()
            return jsonify({"rules": [
                {"rule_id": r.rule_id, "name": r.name, "rule_yaml": r.rule_yaml,
                 "is_active": r.is_active, "created_by": r.created_by, "created_at": r.created_at}
                for r in rows
            ]})

    @app.route("/api/management/sigma-rules", methods=["POST"])
    def create_sigma_rule():
        data = _json_dict()
        name = _str_strip(data.get("name"))
        rule_yaml = data.get("rule_yaml") if isinstance(data.get("rule_yaml"), str) else ""
        if not name or not rule_yaml.strip():
            return jsonify({"success": False, "error": "name and rule_yaml are required"}), 400
        try:
            import yaml
            parsed = yaml.safe_load(rule_yaml)
        except Exception as e:
            return jsonify({"success": False, "error": f"Invalid YAML: {e}"}), 400
        if not isinstance(parsed, dict) or not isinstance(parsed.get("detection"), dict):
            return jsonify({"success": False, "error": "Rule YAML must have a top-level 'detection' block."}), 400

        rule_id = "sigma-" + os.urandom(8).hex()
        with get_session() as session:
            session.add(SigmaRule(
                rule_id=rule_id, name=name, rule_yaml=rule_yaml, is_active=True,
                created_by=current_user()["username"], created_at=datetime.now(timezone.utc).isoformat(),
            ))
        sigma_engine.invalidate()
        return jsonify({"success": True, "rule_id": rule_id})

    @app.route("/api/management/sigma-rules/<rule_id>", methods=["PATCH"])
    def update_sigma_rule(rule_id):
        data = _json_dict()
        if "name" in data:
            if not isinstance(data["name"], str) or not data["name"].strip():
                return jsonify({"success": False, "error": "name cannot be null or empty"}), 400
        if "rule_yaml" in data:
            if not isinstance(data["rule_yaml"], str) or not data["rule_yaml"].strip():
                return jsonify({"success": False, "error": "rule_yaml cannot be null or empty"}), 400
        with get_session() as session:
            row = session.get(SigmaRule, rule_id)
            if not row:
                return jsonify({"success": False, "error": "Rule not found"}), 404
            if "rule_yaml" in data:
                try:
                    import yaml
                    parsed = yaml.safe_load(data["rule_yaml"])
                except Exception as e:
                    return jsonify({"success": False, "error": f"Invalid YAML: {e}"}), 400
                if not isinstance(parsed, dict) or not isinstance(parsed.get("detection"), dict):
                    return jsonify({"success": False, "error": "Rule YAML must have a top-level 'detection' block."}), 400
                row.rule_yaml = data["rule_yaml"]
            if "is_active" in data:
                row.is_active = bool(data["is_active"])
            if "name" in data:
                row.name = data["name"].strip()
        sigma_engine.invalidate()
        return jsonify({"success": True})

    @app.route("/api/management/sigma-rules/<rule_id>", methods=["DELETE"])
    def delete_sigma_rule(rule_id):
        with get_session() as session:
            row = session.get(SigmaRule, rule_id)
            if not row:
                return jsonify({"success": False, "error": "Rule not found"}), 404
            session.delete(row)
        sigma_engine.invalidate()
        return jsonify({"success": True})

    @app.route("/api/management/sigma-rules/test", methods=["POST"])
    def test_sigma_rule():
        data = _json_dict()
        rule_yaml = data.get("rule_yaml") if isinstance(data.get("rule_yaml"), str) else ""
        sample_fields = data.get("sample_fields") if isinstance(data.get("sample_fields"), dict) else {}
        try:
            result = sigma_engine.test_rule(rule_yaml, sample_fields)
        except Exception as e:
            return jsonify({"success": False, "error": str(e)}), 400
        if result.get("error"):
            return jsonify({"success": False, "error": result["error"]}), 400
        return jsonify({"success": True, "matches": result["matches"]})

    def _import_sigma_yaml_documents(yaml_blobs, actor: str, overwrite: bool = False):
        import yaml as _yaml
        imported = 0
        updated = 0
        skipped = 0
        errors = []
        now = datetime.now(timezone.utc).isoformat()

        with get_session() as session:
            existing_by_name = {r.name: r for r in session.query(SigmaRule).all()}
            for label, raw_text in yaml_blobs:
                try:
                    docs = list(_yaml.safe_load_all(raw_text))
                except Exception as e:
                    errors.append(f"{label}: invalid YAML ({e})")
                    continue
                for idx, doc in enumerate(docs):
                    if not isinstance(doc, dict) or not isinstance(doc.get("detection"), dict):
                        continue
                    title = str(doc.get("title") or f"{label}_{idx}").strip()
                    try:
                        cr = sigma_engine.CompiledSigmaRule(
                            rule_id=str(doc.get("id") or title),
                            name=title,
                            detection=doc["detection"],
                        )
                        if cr._condition_ast is None:
                            errors.append(f"{title}: unsupported Sigma condition")
                            continue
                    except Exception as e:
                        errors.append(f"{title}: {e}")
                        continue
                    serialized = _yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
                    if title in existing_by_name:
                        if overwrite:
                            existing_by_name[title].rule_yaml = serialized
                            updated += 1
                        else:
                            skipped += 1
                        continue
                    row = SigmaRule(
                        rule_id="sigma-" + os.urandom(8).hex(),
                        name=title,
                        rule_yaml=serialized,
                        is_active=True,
                        created_by=actor,
                        created_at=now,
                    )
                    session.add(row)
                    existing_by_name[title] = row
                    imported += 1

        sigma_engine.invalidate()
        return {"imported": imported, "updated": updated, "skipped": skipped, "errors": errors[:20]}

    @app.route("/api/management/sigma-rules/upload", methods=["POST"])
    def upload_sigma_rules():
        """Upload a .yml/.yaml Sigma rule (single or multi-doc) or a .zip pack of Sigma rules."""
        if "file" not in request.files:
            return jsonify({"success": False, "error": "No file uploaded"}), 400
        up = request.files["file"]
        orig = (up.filename or "").strip()
        overwrite = (request.form.get("overwrite") or "false").lower() in ("1", "true", "yes", "on")
        if not orig.lower().endswith((".yml", ".yaml", ".zip")):
            return jsonify({"success": False, "error": "Only .yml, .yaml, or .zip files are supported"}), 400

        limit = 25 * 1024 * 1024
        raw = up.read(limit + 1)
        if len(raw) > limit:
            return jsonify({"success": False, "error": "Sigma upload exceeds the 25 MB limit"}), 413
        blobs = []
        if orig.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                    total = 0
                    for info in zf.infolist():
                        if info.is_dir() or not info.filename.lower().endswith((".yml", ".yaml")):
                            continue
                        if ".." in info.filename or info.filename.startswith(("/", "\\")):
                            return jsonify({"success": False, "error": "Unsafe path in ZIP archive"}), 400
                        with zf.open(info, "r") as fh:
                            data = fh.read(2 * 1024 * 1024 + 1)
                        total += len(data)
                        if total > 25 * 1024 * 1024:
                            return jsonify({"success": False, "error": "ZIP exceeds 25 MB Sigma limit"}), 413
                        blobs.append((os.path.basename(info.filename), data.decode("utf-8", errors="replace")))
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error):
                return jsonify({"success": False, "error": "Invalid, encrypted, or corrupted ZIP archive"}), 400
        else:
            blobs.append((orig, raw.decode("utf-8", errors="replace")))

        if not blobs:
            return jsonify({"success": False, "error": "No .yml/.yaml rules found in upload"}), 400

        actor = current_user()["username"]
        stats = _import_sigma_yaml_documents(blobs, actor, overwrite=overwrite)
        bridge.log_event("MANAGEMENT", f"Sigma upload by {actor}: {stats['imported']} imported, {stats['updated']} updated, {stats['skipped']} skipped", level="INFO")
        return jsonify({"success": True, **stats})

    @app.route("/api/management/sigma-rules/load-bundled", methods=["POST"])
    def load_bundled_sigma_pack():
        """One-click load of the bundled SigmaHQ Windows/Sysmon High/Critical pack."""
        bundle_root = app.config.get("BUNDLE_ROOT") or PROJECT_ROOT
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        candidates = [os.path.join(PROJECT_ROOT, "tools", "sigma_rules", "sigmahq_windows_core.yml")]
        if getattr(sys, "frozen", False):
            candidates.append(os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "tools", "sigma_rules", "sigmahq_windows_core.yml"))
        candidates.extend([
            os.path.join(bundle_root, "tools", "sigma_rules", "sigmahq_windows_core.yml"),
            os.path.join(repo_root, "tools", "sigma_rules", "sigmahq_windows_core.yml"),
        ])
        pack_path = next((p for p in candidates if os.path.isfile(p)), None)
        if not pack_path:
            return jsonify({"success": False, "error": "Bundled SigmaHQ pack not found."}), 404
        with open(pack_path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
        actor = current_user()["username"]
        stats = _import_sigma_yaml_documents([(os.path.basename(pack_path), text)], actor, overwrite=False)
        bridge.log_event("MANAGEMENT", f"Loaded bundled SigmaHQ pack by {actor}: {stats['imported']} imported, {stats['skipped']} skipped", level="INFO")
        return jsonify({"success": True, **stats})

    # ==========================================================================
    # IOC THREAT-INTEL FEEDS (Manual Add + File Upload + Bundled abuse.ch Pack)
    # ==========================================================================

    def _bulk_insert_iocs(records, actor: str):
        now = datetime.now(timezone.utc).isoformat()
        imported = 0
        skipped = 0
        with get_session() as session:
            existing = {
                (r.ioc_type.lower(), r.value.strip().lower())
                for r in session.query(LocalIOC).all()
            }
            for rec in records:
                if not isinstance(rec, dict):
                    continue
                raw_val = rec.get("value")
                val = raw_val.strip() if isinstance(raw_val, str) else ""
                if not val:
                    continue
                raw_itype = rec.get("ioc_type")
                itype = (
                    raw_itype.strip()
                    if isinstance(raw_itype, str) and raw_itype.strip()
                    else (finding_utils.classify_ioc_type(val) or "other")
                ).lower()
                raw_tlp = rec.get("tlp")
                tlp = raw_tlp.strip().lower() if isinstance(raw_tlp, str) and raw_tlp.strip() else "amber"
                if tlp not in ("white", "clear", "green", "amber", "red"):
                    tlp = "amber"
                raw_notes = rec.get("notes")
                notes = raw_notes.strip() if isinstance(raw_notes, str) and raw_notes.strip() else None
                key = (itype, val.lower())
                if key in existing:
                    skipped += 1
                    continue
                session.add(LocalIOC(
                    ioc_id="ioc-" + uuid.uuid4().hex[:16],
                    ioc_type=itype,
                    value=val,
                    source_finding_id=None,
                    case_staging_dir=None,
                    tlp=tlp,
                    added_by=actor,
                    added_at=now,
                    notes=notes,
                ))
                existing.add(key)
                imported += 1
        return {"imported": imported, "skipped": skipped}

    @app.route("/api/management/iocs/manual", methods=["POST"])
    def management_add_ioc_manual():
        data = _json_dict()
        value = _str_strip(data.get("value"))
        if not value:
            return jsonify({"success": False, "error": "IOC value is required"}), 400
        stats = _bulk_insert_iocs([{
            "value": value,
            "ioc_type": _str_strip(data.get("ioc_type")) or None,
            "tlp": _str_strip(data.get("tlp"), "amber") or "amber",
            "notes": _str_strip(data.get("notes")),
        }], current_user()["username"])
        if stats["imported"] == 0:
            return jsonify({"success": False, "error": "This IOC already exists in the library"}), 400
        return jsonify({"success": True, **stats})

    @app.route("/api/management/iocs/upload", methods=["POST"])
    def management_upload_iocs():
        """Upload IOC threat-intel pack (.csv, .txt, .json, or STIX 2.1 bundle)."""
        if "file" not in request.files:
            return jsonify({"success": False, "error": "No file uploaded"}), 400
        up = request.files["file"]
        orig = (up.filename or "").strip().lower()
        default_tlp = (request.form.get("tlp") or "amber").strip().lower()
        default_note = (request.form.get("notes") or f"Imported from {secure_filename(up.filename or 'feed')}").strip()
        if not orig.endswith((".csv", ".txt", ".json")):
            return jsonify({"success": False, "error": "Only .csv, .txt, or .json (including STIX 2.1) files are supported"}), 400

        limit = 20 * 1024 * 1024
        raw = up.read(limit + 1)
        if len(raw) > limit:
            return jsonify({"success": False, "error": "IOC upload exceeds the 20 MB limit"}), 413
        text = raw.decode("utf-8", errors="replace")
        records = []

        if orig.endswith(".json"):
            try:
                parsed = json.loads(text)
            except Exception as e:
                return jsonify({"success": False, "error": f"Invalid JSON: {e}"}), 400
            if isinstance(parsed, dict) and isinstance(parsed.get("iocs"), list):
                for item in parsed["iocs"]:
                    if isinstance(item, dict):
                        records.append(item)
                    elif isinstance(item, str) and item.strip():
                        records.append({"value": item.strip(), "tlp": default_tlp, "notes": default_note})
            elif isinstance(parsed, dict) and parsed.get("type") == "bundle" and isinstance(parsed.get("objects"), list):
                # STIX 2.1 bundle extraction
                pat_re = re.compile(r"=\s*'([^']+)'")
                for obj in parsed["objects"]:
                    if isinstance(obj, dict) and obj.get("type") == "indicator":
                        m = pat_re.search(str(obj.get("pattern") or ""))
                        if m:
                            records.append({
                                "value": m.group(1),
                                "tlp": default_tlp,
                                "notes": obj.get("description") or obj.get("name") or default_note,
                            })
            elif isinstance(parsed, list):
                for item in parsed:
                    if isinstance(item, str):
                        records.append({"value": item, "tlp": default_tlp, "notes": default_note})
                    elif isinstance(item, dict) and item.get("value"):
                        records.append(item)
        elif orig.endswith(".csv"):
            lines = [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
            if lines:
                reader = csv.DictReader(lines)
                if reader.fieldnames and any(f.lower() in ("value", "ioc", "indicator", "ip", "domain", "sha256", "hash", "dst_ip") for f in reader.fieldnames):
                    for row in reader:
                        low = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
                        val = (low.get("value") or low.get("ioc") or low.get("indicator")
                               or low.get("sha256") or low.get("hash") or low.get("ip")
                               or low.get("dst_ip") or low.get("domain") or "")
                        if val:
                            records.append({
                                "value": val,
                                "ioc_type": low.get("ioc_type") or low.get("type") or None,
                                "tlp": low.get("tlp") or default_tlp,
                                "notes": low.get("notes") or low.get("malware") or low.get("description") or default_note,
                            })
                else:
                    for row in csv.reader(lines):
                        if row and row[0].strip():
                            records.append({"value": row[0].strip(), "tlp": default_tlp, "notes": default_note})
        else:
            for line in text.splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                records.append({"value": s, "tlp": default_tlp, "notes": default_note})

        if not records:
            return jsonify({"success": False, "error": "No valid IOCs found in uploaded file"}), 400
        actor = current_user()["username"]
        stats = _bulk_insert_iocs(records, actor)
        bridge.log_event("MANAGEMENT", f"IOC pack uploaded by {actor}: {stats['imported']} imported, {stats['skipped']} skipped", level="INFO")
        return jsonify({"success": True, **stats})

    @app.route("/api/management/iocs/load-bundled", methods=["POST"])
    def management_load_bundled_iocs():
        bundle_root = app.config.get("BUNDLE_ROOT") or PROJECT_ROOT
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        candidates = [os.path.join(PROJECT_ROOT, "tools", "ioc_feeds", "abusech_threat_intel.json")]
        if getattr(sys, "frozen", False):
            candidates.append(os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "tools", "ioc_feeds", "abusech_threat_intel.json"))
        candidates.extend([
            os.path.join(bundle_root, "tools", "ioc_feeds", "abusech_threat_intel.json"),
            os.path.join(repo_root, "tools", "ioc_feeds", "abusech_threat_intel.json"),
        ])
        pack_path = next((p for p in candidates if os.path.isfile(p)), None)
        if not pack_path:
            return jsonify({"success": False, "error": "Bundled threat-intel IOC pack not found."}), 404
        with open(pack_path, "r", encoding="utf-8") as f:
            payload = json.load(f)
        actor = current_user()["username"]
        stats = _bulk_insert_iocs(payload.get("iocs") or [], actor)
        bridge.log_event("MANAGEMENT", f"Loaded bundled abuse.ch/DigitalSide IOC pack by {actor}: {stats['imported']} imported, {stats['skipped']} skipped", level="INFO")
        return jsonify({"success": True, **stats})

    @app.route("/api/management/iocs/clear", methods=["POST"])
    def management_clear_iocs():
        with get_session() as session:
            deleted = session.query(LocalIOC).delete()
        bridge.log_event("MANAGEMENT", f"Cleared {deleted} IOC(s) by {current_user()['username']}", level="WARN")
        return jsonify({"success": True, "deleted": deleted})

    # ==========================================================================
    # RETENTION
    # ==========================================================================

    @app.route("/api/management/retention/storage-summary", methods=["GET"])
    def retention_storage_summary():
        return jsonify(retention.scan_storage_summary(PROJECT_ROOT))

    @app.route("/api/management/retention/policies", methods=["GET"])
    def list_retention_policies():
        with get_session() as session:
            rows = {r.category: r for r in session.query(RetentionPolicy).all()}
            return jsonify({"policies": [
                {
                    "category": cat,
                    "max_age_days": rows[cat].max_age_days if cat in rows else None,
                    "max_total_gb": rows[cat].max_total_gb if cat in rows else None,
                    "auto_archive_enabled": rows[cat].auto_archive_enabled if cat in rows else False,
                }
                for cat in retention.CATEGORIES
            ]})

    @app.route("/api/management/retention/policies", methods=["POST"])
    def set_retention_policy():
        data = _json_dict()
        category = data.get("category")
        if category not in retention.CATEGORIES:
            return jsonify({"success": False, "error": "Invalid category"}), 400
        max_age = data.get("max_age_days")
        max_gb = data.get("max_total_gb")
        if max_age is not None:
            try:
                max_age = int(max_age)
                if max_age < 1:
                    return jsonify({"success": False, "error": "max_age_days must be >= 1"}), 400
            except (TypeError, ValueError):
                return jsonify({"success": False, "error": "max_age_days must be an integer"}), 400
        if max_gb is not None:
            try:
                max_gb = float(max_gb)
                if not math.isfinite(max_gb) or max_gb <= 0:
                    return jsonify({"success": False, "error": "max_total_gb must be a finite number > 0"}), 400
            except (TypeError, ValueError):
                return jsonify({"success": False, "error": "max_total_gb must be a number"}), 400

        with get_session() as session:
            row = session.get(RetentionPolicy, category) or RetentionPolicy(category=category)
            row.max_age_days = max_age
            row.max_total_gb = max_gb
            row.auto_archive_enabled = bool(data.get("auto_archive_enabled", False))
            row.updated_at = datetime.now(timezone.utc).isoformat()
            session.merge(row)
        return jsonify({"success": True})

    @app.route("/api/management/retention/sweep-preview", methods=["POST"])
    def retention_sweep_preview():
        data = _json_dict()
        category = data.get("category")
        if category not in retention.CATEGORIES:
            return jsonify({"success": False, "error": "Invalid category"}), 400
        with get_session() as session:
            policy = session.get(RetentionPolicy, category)
            max_age_days = policy.max_age_days if policy else None
            max_total_gb = policy.max_total_gb if policy else None
        candidates = retention.preview_sweep(PROJECT_ROOT, category, max_age_days, max_total_gb)
        return jsonify({"candidates": candidates, "total_bytes": sum(c["size_bytes"] for c in candidates)})

    @app.route("/api/management/retention/sweep-execute", methods=["POST"])
    def retention_sweep_execute():
        data = _json_dict()
        paths, err = _validate_str_list(data.get("paths"), "paths")
        if err or not paths:
            return jsonify({"success": False, "error": err or "No paths provided"}), 400
        result = retention.execute_sweep(PROJECT_ROOT, paths)
        bridge.log_event("MANAGEMENT", f"Retention sweep by {current_user()['username']}: "
                          f"{len(result['deleted'])} file(s) deleted, {len(result['errors'])} error(s)", level="WARN")
        return jsonify({"success": True, **result})

    # ==========================================================================
    # AUDIT LOG + USER ACCESS MANAGEMENT (Single-Admin + Approval Workflow)
    # ==========================================================================

    @app.route("/api/management/audit-log", methods=["GET"])
    def global_audit_log():
        try:
            limit = max(1, min(int(request.args.get("limit", 200)), 1000))
        except (TypeError, ValueError):
            limit = 200
        from db.models import SystemAuditLog
        with get_session() as session:
            finding_entries = [
                {"timestamp": r.timestamp, "iso_timestamp": r.timestamp, "actor": r.actor, "action": r.action,
                 "reason": r.reason, "source": "finding", "context": r.finding_id}
                for r in session.query(AuditLogEntry).order_by(AuditLogEntry.id.desc()).limit(limit).all()
            ]
            system_entries = [
                {"timestamp": r.timestamp, "iso_timestamp": r.timestamp, "actor": r.actor, "action": r.category,
                 "reason": r.detail, "source": "system", "context": None}
                for r in session.query(SystemAuditLog).order_by(SystemAuditLog.id.desc()).limit(limit).all()
            ]
        with bridge._lock:
            logs_snapshot = list(bridge.logs)[-limit:]
        pipeline_entries = [
            {"timestamp": e.get("timestamp", ""), "iso_timestamp": e.get("iso_timestamp") or e.get("timestamp") or "",
             "actor": e.get("source", ""), "action": e.get("level", ""), "reason": e.get("message", ""),
             "source": "pipeline", "context": None}
            for e in logs_snapshot
        ]
        combined = sorted(
            finding_entries + system_entries + pipeline_entries,
            key=lambda e: e.get("iso_timestamp") or e.get("timestamp") or "",
            reverse=True,
        )
        return jsonify({"entries": combined[:limit]})

    @app.route("/api/management/users", methods=["GET"])
    def list_users():
        with get_session() as session:
            rows = session.query(User).order_by(User.created_at.asc()).all()
            return jsonify({"users": [
                {
                    "id": r.id,
                    "username": r.username,
                    "role": r.role,
                    "approval_status": r.approval_status,
                    "created_at": r.created_at,
                    "approved_by": r.approved_by,
                    "approved_at": r.approved_at,
                    "last_login_at": r.last_login_at,
                    "must_change_password": r.must_change_password,
                }
                for r in rows
            ]})

    @app.route("/api/management/users", methods=["POST"])
    def create_user():
        data = _json_dict()
        username = _str_strip(data.get("username"))
        password = data.get("password")
        role = data.get("role", "analyst")
        # Single-ADMIN invariant: admin-created users can only be analyst or viewer.
        if role == "admin":
            return jsonify({"success": False, "error": "Only a single ADMIN account is permitted in this platform."}), 400
        if not _USERNAME_RE.fullmatch(username):
            return jsonify({"success": False, "error": "Username must be 3-32 characters using letters, numbers, '.', '_' or '-'."}), 400
        if not isinstance(password, str) or len(password) < 8 or role not in ("analyst", "viewer"):
            return jsonify({"success": False, "error": "username, an 8+ char password, and a valid role (analyst/viewer) are required"}), 400
        now = datetime.now(timezone.utc).isoformat()
        admin_name = current_user()["username"]
        try:
            with get_session() as session:
                if session.query(User).filter(User.username == username).first():
                    return jsonify({"success": False, "error": "Username already exists"}), 400
                session.add(User(
                    username=username,
                    password_hash=generate_password_hash(password),
                    role=role,
                    approval_status="approved",
                    session_version=1,
                    created_at=now,
                    approved_by=admin_name,
                    approved_at=now,
                    must_change_password=True,
                ))
        except IntegrityError:
            return jsonify({"success": False, "error": "Username already exists"}), 400
        bridge.log_event("AUTH", f"User '{username}' ({role}) created and approved by {admin_name}", level="INFO")
        return jsonify({"success": True})

    @app.route("/api/management/users/<int:user_id>/approve", methods=["POST"])
    def approve_user(user_id):
        data = _json_dict()
        role = data.get("role")
        if role is not None and role not in ("analyst", "viewer"):
            return jsonify({"success": False, "error": "Role must be 'analyst' or 'viewer'"}), 400
        admin_name = current_user()["username"]
        with get_session() as session:
            row = session.get(User, user_id)
            if not row:
                return jsonify({"success": False, "error": "User not found"}), 404
            row.approval_status = "approved"
            if role and row.role != "admin":
                row.role = role
            row.approved_by = admin_name
            row.approved_at = datetime.now(timezone.utc).isoformat()
            uname = row.username
        bridge.log_event("AUTH", f"User '{uname}' approved by {admin_name}", level="INFO")
        return jsonify({"success": True})

    @app.route("/api/management/users/<int:user_id>/reject", methods=["POST"])
    def reject_user(user_id):
        admin_name = current_user()["username"]
        with get_session() as session:
            row = session.get(User, user_id)
            if not row:
                return jsonify({"success": False, "error": "User not found"}), 404
            if row.role == "admin":
                return jsonify({"success": False, "error": "Cannot reject the administrator account"}), 400
            row.approval_status = "rejected"
            row.session_version = (row.session_version or 1) + 1
            uname = row.username
        bridge.log_event("AUTH", f"User registration '{uname}' rejected by {admin_name}", level="WARN")
        return jsonify({"success": True})

    @app.route("/api/management/users/<int:user_id>/disable", methods=["POST"])
    def disable_user(user_id):
        admin_name = current_user()["username"]
        with get_session() as session:
            row = session.get(User, user_id)
            if not row:
                return jsonify({"success": False, "error": "User not found"}), 404
            if row.role == "admin" or row.id == current_user()["id"]:
                return jsonify({"success": False, "error": "Cannot disable the administrator account"}), 400
            row.approval_status = "disabled"
            row.session_version = (row.session_version or 1) + 1
            uname = row.username
        bridge.log_event("AUTH", f"User '{uname}' disabled (access revoked) by {admin_name}", level="WARN")
        return jsonify({"success": True})

    @app.route("/api/management/users/<int:user_id>/enable", methods=["POST"])
    def enable_user(user_id):
        admin_name = current_user()["username"]
        with get_session() as session:
            row = session.get(User, user_id)
            if not row:
                return jsonify({"success": False, "error": "User not found"}), 404
            row.approval_status = "approved"
            row.approved_by = admin_name
            row.approved_at = datetime.now(timezone.utc).isoformat()
            uname = row.username
        bridge.log_event("AUTH", f"User '{uname}' re-enabled by {admin_name}", level="INFO")
        return jsonify({"success": True})

    @app.route("/api/management/users/<int:user_id>", methods=["PATCH"])
    def update_user(user_id):
        data = _json_dict()
        reset_password = data.get("reset_password")
        if reset_password and (not isinstance(reset_password, str) or len(reset_password) < 8):
            return jsonify({"success": False, "error": "Reset password must be at least 8 characters"}), 400
        with get_session() as session:
            row = session.get(User, user_id)
            if not row:
                return jsonify({"success": False, "error": "User not found"}), 404
            if "role" in data:
                new_role = data["role"]
                if row.role == "admin":
                    if new_role != "admin":
                        return jsonify({"success": False, "error": "Cannot demote the single administrator account"}), 400
                else:
                    if new_role == "admin":
                        return jsonify({"success": False, "error": "Only a single ADMIN account is permitted"}), 400
                    if new_role not in ("analyst", "viewer"):
                        return jsonify({"success": False, "error": "Role must be 'analyst' or 'viewer'"}), 400
                    row.role = new_role
            if reset_password:
                row.password_hash = generate_password_hash(reset_password)
                row.must_change_password = True
                row.session_version = (row.session_version or 1) + 1
            uname = row.username
        bridge.log_event("AUTH", f"User '{uname}' updated by {current_user()['username']}", level="WARN")
        return jsonify({"success": True})

    @app.route("/api/management/users/<int:user_id>", methods=["DELETE"])
    def delete_user(user_id):
        if user_id == current_user()["id"]:
            return jsonify({"success": False, "error": "Cannot delete your own account"}), 400
        with get_session() as session:
            row = session.get(User, user_id)
            if not row:
                return jsonify({"success": False, "error": "User not found"}), 404
            if row.role == "admin":
                return jsonify({"success": False, "error": "Cannot delete the administrator account"}), 400
            uname = row.username
            session.delete(row)
        bridge.log_event("AUTH", f"User '{uname}' deleted by {current_user()['username']}", level="WARN")
        return jsonify({"success": True})

    # ==========================================================================
    # VOLATILITY 3 SETTINGS (plugin timeout) + OFFLINE SYMBOLS MANAGER
    # ==========================================================================

    @app.route("/api/management/volatility-settings", methods=["GET"])
    def get_volatility_settings():
        from core.utils import get_volatility_timeout, DEFAULT_VOLATILITY_TIMEOUT_SECONDS
        return jsonify({
            "success": True,
            "volatility_timeout_seconds": get_volatility_timeout(),
            "default_volatility_timeout_seconds": DEFAULT_VOLATILITY_TIMEOUT_SECONDS,
        })

    @app.route("/api/management/volatility-settings", methods=["POST"])
    def update_volatility_settings():
        from db.models import SystemSetting
        data = _json_dict()
        try:
            timeout_s = int(data.get("volatility_timeout_seconds", 300))
            if timeout_s < 1:
                return jsonify({"success": False, "error": "volatility_timeout_seconds must be a positive integer (seconds)."}), 400
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "volatility_timeout_seconds must be an integer."}), 400

        now = datetime.now(timezone.utc).isoformat()
        with get_session() as session:
            row = session.get(SystemSetting, "volatility_timeout_seconds")
            if row is None:
                session.add(SystemSetting(key="volatility_timeout_seconds", value=str(timeout_s), updated_at=now))
            else:
                row.value = str(timeout_s)
                row.updated_at = now
        bridge.log_event(
            "MANAGEMENT",
            f"Volatility plugin timeout updated by {current_user()['username']}: {timeout_s}s",
            level="WARN",
        )
        return jsonify({"success": True, "volatility_timeout_seconds": timeout_s})

    @app.route("/api/management/vol-symbols", methods=["GET"])
    def get_vol_symbols():
        from core.vol_symbols import list_installed_symbols
        return jsonify({"success": True, **list_installed_symbols()})

    @app.route("/api/management/vol-symbols/upload", methods=["POST"])
    def upload_vol_symbols():
        from pathlib import Path as _Path
        from core.vol_symbols import install_symbol_file, list_installed_symbols

        if "file" not in request.files:
            return jsonify({"success": False, "error": "No symbol file provided."}), 400
        files = [f for f in request.files.getlist("file") if f and f.filename]
        if not files:
            return jsonify({"success": False, "error": "No symbol file selected."}), 400

        os_hint = (request.form.get("os_hint") or "auto").strip().lower()
        upload_root = app.config.get("UPLOAD_FOLDER", os.path.join(PROJECT_ROOT, "uploads"))
        os.makedirs(upload_root, exist_ok=True)

        results = []
        errors = []
        actor = current_user()["username"]
        for up in files:
            orig_name = (up.filename or "").strip()
            safe_tmp_name = f"volsym_{uuid.uuid4().hex}_{secure_filename(orig_name) or 'symbol.bin'}"
            tmp_path = _Path(upload_root) / safe_tmp_name
            try:
                up.save(str(tmp_path))
                res = install_symbol_file(tmp_path, orig_name, os_hint=os_hint)
                results.append({"filename": orig_name, **res})
                bridge.log_event(
                    "Volatility",
                    f"Offline symbol installed by {actor}: {res.get('message', orig_name)}",
                    level="INFO",
                )
            except Exception as exc:
                errors.append({"filename": orig_name, "error": str(exc)})
            finally:
                if tmp_path.is_file():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass

        status_code = 200 if results else 400
        return jsonify({
            "success": bool(results) and not errors,
            "partial": bool(results) and bool(errors),
            "results": results,
            "errors": errors,
            "error": errors[0]["error"] if (errors and not results) else None,
            **list_installed_symbols(),
        }), status_code

    @app.route("/api/management/vol-symbols/delete", methods=["POST"])
    def delete_vol_symbol():
        from core.vol_symbols import delete_custom_symbol, list_installed_symbols
        data = _json_dict()
        rel_path = _str_strip(data.get("rel_path"))
        if not rel_path:
            return jsonify({"success": False, "error": "rel_path is required."}), 400
        ok = delete_custom_symbol(rel_path)
        if not ok:
            return jsonify({"success": False, "error": "Symbol file not found or invalid path."}), 404
        bridge.log_event(
            "Volatility",
            f"Custom offline symbol deleted by {current_user()['username']}: {rel_path}",
            level="WARN",
        )
        return jsonify({"success": True, **list_installed_symbols()})

    @app.route("/api/management/vol-symbols/dismiss-missing", methods=["POST"])
    def dismiss_vol_missing():
        from core.vol_symbols import dismiss_missing_symbol, list_installed_symbols
        data = _json_dict()
        key = _str_strip(data.get("key"))
        if not key:
            return jsonify({"success": False, "error": "key is required."}), 400
        dismiss_missing_symbol(key)
        return jsonify({"success": True, **list_installed_symbols()})

    # ==========================================================================
    # GHIDRA MCP REVERSE ENGINEERING CONFIG (OPTIONAL EXTERNAL DECOMPILER)
    # ==========================================================================

    @app.route("/api/management/ghidra-config", methods=["GET"])
    def get_ghidra_config():
        from db.models import SystemSetting
        from agents.file_analysis import mcp_client
        from core.ghidra_mcp_server import find_ghidra_headless
        with get_session() as session:
            ru = session.get(SystemSetting, "ghidra_mcp_url")
            rc = session.get(SystemSetting, "ghidra_mcp_command")
            db_url = (ru.value or "").strip() if ru else ""
            db_cmd = (rc.value or "").strip() if rc else ""
        spec = mcp_client.get_ghidra_spec()
        is_custom = bool(db_url or db_cmd or os.getenv("GHIDRA_MCP_URL") or os.getenv("GHIDRA_MCP_COMMAND"))
        headless = find_ghidra_headless()
        return jsonify({
            "success": True,
            "ghidra_mcp_url": db_url,
            "ghidra_mcp_command": db_cmd,
            "configured": mcp_client.is_configured(spec),
            "mode": "custom_external" if is_custom else "auto_builtin_mcp",
            "ghidra_headless_detected": headless is not None,
            "ghidra_headless_path": str(headless) if headless else None,
            "active_transport": spec.transport,
        })

    @app.route("/api/management/ghidra-config", methods=["POST"])
    def save_ghidra_config():
        from db.models import SystemSetting
        from agents.file_analysis import mcp_client
        data = _json_dict()
        url = _str_strip(data.get("ghidra_mcp_url"))
        cmd = _str_strip(data.get("ghidra_mcp_command"))
        if url:
            err = _validate_llm_url(url)
            if err:
                return jsonify({"success": False, "error": f"Invalid Ghidra MCP URL: {err}"}), 400
        now = datetime.now(timezone.utc).isoformat()
        actor = current_user()["username"]
        with get_session() as session:
            for k, v in (("ghidra_mcp_url", url), ("ghidra_mcp_command", cmd)):
                row = session.get(SystemSetting, k)
                if row is None:
                    session.add(SystemSetting(key=k, value=v, updated_at=now))
                else:
                    row.value = v
                    row.updated_at = now
        spec = mcp_client.get_ghidra_spec()
        bridge.log_event("SYSTEM", f"Ghidra MCP configuration updated by {actor} (configured={mcp_client.is_configured(spec)})", level="INFO")
        return jsonify({
            "success": True,
            "ghidra_mcp_url": url,
            "ghidra_mcp_command": cmd,
            "configured": mcp_client.is_configured(spec),
        })

    @app.route("/api/management/ghidra-config/test", methods=["POST"])
    def test_ghidra_config():
        from agents.file_analysis import mcp_client
        spec = mcp_client.get_ghidra_spec()
        if not mcp_client.is_configured(spec):
            return jsonify({
                "success": False,
                "error": "No external Ghidra MCP URL or command is saved. IAI is currently using Built-in Offline PE Reverse Engineering (pefile + FLOSS + CAPA + XOR/Base64 + AI).",
            }), 400
        res = asyncio.run(mcp_client.test_mcp_connection(spec, timeout=15.0))
        if not res.get("ok"):
            return jsonify({"success": False, "error": res.get("error", "Ghidra MCP connection failed.")}), 502
        return jsonify({"success": True, **res})


def _exclusion_rule_dict(r):
    return {
        "rule_id": r.rule_id, "rule_type": r.rule_type, "pattern_value": r.pattern_value,
        "pattern_mode": r.pattern_mode, "matching_action": r.matching_action,
        "description_reason": r.description_reason, "source_agent_filter": r.source_agent_filter,
        "min_severity_filter": r.min_severity_filter, "created_by": r.created_by,
        "created_at": r.created_at, "expiration_date": r.expiration_date, "is_active": r.is_active,
    }
