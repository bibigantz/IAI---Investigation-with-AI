"""
Full-System Intelligence Context Builder for the IAI All-in-One AI Copilot.

Collects a live, read-only, secret-free snapshot of the ENTIRE IAI system so the
Copilot can accurately answer questions about:
  - Live server runtime (OS, Python, frozen/source, uptime, RAM, disk, DB size, maintenance)
  - All bundled forensic tools (PECmd, EvtxECmd, capa, floss, etc.), YARA packs,
    120+ Sigma rules, Volatility 3 symbols, Ghidra MCP status, LLM config (no API key)
  - Database state (pending/approved users, IOCs, exclusion rules, baselines,
    retention policies, upload limits, recent audit events)
  - Every staged investigation on disk + active investigation's 38 agents,
    reports, logs, findings, and comments
  - Relevant sections of the SOP and Help Center documentation
"""
import json
import os
import platform
import re
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

_DOCS_CACHE: Dict[str, Any] = {"sections": None}


def _load_all_doc_sections(bundle_root: str, project_root: str) -> List[Dict[str, str]]:
    """Load and cache plain-text sections from templates/sop.html and docs/*.md."""
    if _DOCS_CACHE["sections"] is not None:
        return _DOCS_CACHE["sections"]

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sections: List[Dict[str, str]] = []

    # 1. Hebrew SOP chapters from templates/sop.html
    for base in (bundle_root, project_root, repo_root):
        sop_p = os.path.join(base, "templates", "sop.html")
        if os.path.isfile(sop_p):
            try:
                html = open(sop_p, "r", encoding="utf-8", errors="replace").read()
                html = re.sub(r"<style[\s\S]*?</style>", " ", html, flags=re.I)
                html = re.sub(r"<svg[\s\S]*?</svg>", " ", html, flags=re.I)
                html = re.sub(r"\{%[\s\S]*?%\}|\{\{[\s\S]*?\}\}", " ", html)
                for m in re.finditer(r'<section\s+id="(ch\d+)"[^>]*>([\s\S]*?)</section>', html, flags=re.I):
                    ch_id = m.group(1)
                    txt = re.sub(r"<[^>]+>", " ", m.group(2))
                    txt = re.sub(r"\s+", " ", txt).strip()
                    sections.append({"source": f"SOP:{ch_id}", "text": txt[:2000]})
                break
            except OSError:
                pass

    # 2. Markdown docs in docs/ and docs/help-center/ (chunked by ## headings)
    for base in (bundle_root, project_root, repo_root):
        docs_dir = os.path.join(base, "docs")
        if os.path.isdir(docs_dir):
            for root_d, _dirs, fnames in os.walk(docs_dir):
                for fname in sorted(fnames):
                    if not fname.lower().endswith(".md"):
                        continue
                    fp = os.path.join(root_d, fname)
                    rel = os.path.relpath(fp, docs_dir).replace("\\", "/")
                    try:
                        txt = open(fp, "r", encoding="utf-8", errors="replace").read().strip()
                        if not txt:
                            continue
                        chunks = re.split(r"(?m)^(?=##\s+)", txt)
                        for c_idx, chunk in enumerate(chunks):
                            chunk = chunk.strip()
                            if not chunk:
                                continue
                            first_line = chunk.splitlines()[0].lstrip("#").strip()[:60]
                            label = f"docs/{rel}" if c_idx == 0 else f"docs/{rel}#{first_line}"
                            sections.append({"source": label, "text": chunk[:1800]})
                    except OSError:
                        pass
            break

    _DOCS_CACHE["sections"] = sections
    return sections


def _select_relevant_doc_excerpts(sections: List[Dict[str, str]], q_tokens: List[str], max_chars: int = 5500) -> str:
    if not sections:
        return ""
    scored = []
    for idx, sec in enumerate(sections):
        low = sec["text"].lower()
        hits = sum(1 for t in q_tokens if t in low) if q_tokens else 0
        # Give SOP chapters a slight baseline priority when query is general
        base_score = hits * 10 + (1 if sec["source"].startswith("SOP:") else 0)
        scored.append((base_score, idx, sec))
    scored.sort(key=lambda x: (-x[0], x[1]))

    out_parts = []
    used = 0
    for _sc, _idx, sec in scored:
        block = f"[{sec['source']}] {sec['text']}"
        if used + len(block) > max_chars and out_parts:
            break
        out_parts.append(block[: max(400, max_chars - used)])
        used += len(out_parts[-1])
        if used >= max_chars:
            break
    return "\n".join(out_parts)


def _collect_tools_and_engines_inventory() -> Dict[str, Any]:
    from core.utils import find_tool_binary, get_all_tools_dirs, get_upload_limits
    from core.llm_config import get_active_llm_config

    expected_bins = [
        "PECmd.exe", "EvtxECmd.exe", "AmcacheParser.exe", "AppCompatCacheParser.exe",
        "MFTECmd.exe", "JLECmd.exe", "LECmd.exe", "RBCmd.exe",
        "autorunsc.exe", "rip.exe", "capa.exe", "floss.exe",
    ]
    binaries = {}
    for bname in expected_bins:
        p = find_tool_binary(bname)
        binaries[bname] = f"OK ({round(p.stat().st_size / (1024 * 1024), 1)} MB)" if p else "missing"

    yara_packs = []
    for d in get_all_tools_dirs("yara_rules"):
        for f in sorted(d.rglob("*")):
            if f.is_file() and (f.suffix.lower() in (".yar", ".yara") or f.name.lower().endswith((".yar.gz", ".yara.gz"))):
                yara_packs.append(f"{f.name} ({round(f.stat().st_size / (1024 * 1024), 2)} MB)")

    sigma_total = 0
    try:
        from core import sigma_engine
        sigma_total = len(sigma_engine.get_compiled_rules())
    except Exception:
        pass

    vol_info: Dict[str, Any] = {}
    try:
        from core import vol_symbols
        vs = vol_symbols.list_installed_symbols()
        vol_info = {
            "bundled_packs": [f"{b['filename']} ({b['size_mb']} MB)" for b in vs.get("bundled", [])],
            "custom_symbols_count": len(vs.get("custom", [])),
            "custom_symbols": [c["rel_path"] for c in vs.get("custom", [])[:15]],
            "missing_symbol_alerts": vs.get("missing", []),
        }
    except Exception:
        pass

    ghidra_status = "Built-in Offline PE Reverse Engineering (optional Ghidra MCP not connected)"
    try:
        from agents.file_analysis import mcp_client
        gspec = mcp_client.get_ghidra_spec()
        if mcp_client.is_configured(gspec):
            ghidra_status = f"Ghidra MCP configured ({gspec.url or gspec.command})"
    except Exception:
        pass

    llm_cfg = get_active_llm_config()
    llm_safe = {
        "provider_label": llm_cfg.get("provider_label"),
        "base_url": llm_cfg.get("base_url"),
        "model_name": llm_cfg.get("model_name"),
        "context_limit": llm_cfg.get("context_limit"),
        "verify_ssl": llm_cfg.get("verify_ssl"),
        "api_key_configured": bool(str(llm_cfg.get("api_key") or "").strip() not in ("", "replace-with-your-openwebui-api-key")),
    }

    return {
        "forensic_binaries": binaries,
        "yara_on_disk_packs": yara_packs,
        "sigma_active_rules_total": sigma_total,
        "volatility3_symbols": vol_info,
        "reverse_engineering_mode": ghidra_status,
        "llm_provider": llm_safe,
        "upload_limits": get_upload_limits(),
    }


def _collect_db_and_security_summary() -> Dict[str, Any]:
    from db.database import get_session, DB_PATH
    from db.models import (
        User, ExclusionRule, YaraRule, SigmaRule, LocalIOC,
        RetentionPolicy, AuditLogEntry, EnrichmentJob,
    )

    out: Dict[str, Any] = {
        "db_size_kb": round(os.path.getsize(DB_PATH) / 1024, 1) if os.path.isfile(DB_PATH) else 0,
    }
    try:
        with get_session() as session:
            users = session.query(User).all()
            out["users"] = {
                "total": len(users),
                "approved": sum(1 for u in users if u.approval_status == "approved"),
                "pending_usernames": [u.username for u in users if u.approval_status == "pending"],
                "disabled": sum(1 for u in users if u.approval_status == "disabled"),
                "roles": {
                    "admin": sum(1 for u in users if u.role == "admin"),
                    "analyst": sum(1 for u in users if u.role == "analyst"),
                    "viewer": sum(1 for u in users if u.role == "viewer"),
                },
            }
            out["rules_and_intel"] = {
                "custom_db_yara_rules": session.query(YaraRule).count(),
                "custom_db_sigma_rules": session.query(SigmaRule).count(),
                "active_exclusion_rules": session.query(ExclusionRule).filter(ExclusionRule.is_active == True).count(),  # noqa: E712
                "local_iocs_count": session.query(LocalIOC).count(),
                "active_enrichment_jobs": session.query(EnrichmentJob).filter(EnrichmentJob.status.in_(["queued", "running"])).count(),
            }
            policies = session.query(RetentionPolicy).all()
            out["retention_policies"] = [
                {"category": p.category, "max_age_days": p.max_age_days, "max_total_gb": p.max_total_gb}
                for p in policies
            ]
            recent_audit = (
                session.query(AuditLogEntry)
                .order_by(AuditLogEntry.id.desc())
                .limit(8)
                .all()
            )
            out["recent_audit_events"] = [
                f"{(a.timestamp or '')[:19]} | {a.actor} | {a.action} | {a.reason or ''}"
                for a in recent_audit
            ]
    except Exception:
        pass
    return out


def _collect_server_runtime(app, project_root: str) -> Dict[str, Any]:
    start_time = app.config.get("SERVER_START_TIME", time.time())
    uptime_s = max(0, int(time.time() - start_time))
    disk = shutil.disk_usage(project_root)
    return {
        "app_version": app.config.get("APP_VERSION", "2.1.0-offline"),
        "os": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
        "frozen_exe_mode": bool(getattr(sys, "frozen", False)),
        "pid": os.getpid(),
        "uptime_seconds": uptime_s,
        "active_threads": threading.active_count(),
        "maintenance_mode": bool(app.config.get("MAINTENANCE_MODE", False)),
        "data_dir": project_root,
        "disk_free_gb": round(disk.free / (1024 ** 3), 2),
        "disk_total_gb": round(disk.total / (1024 ** 3), 2),
    }


def _collect_active_reports_summary(staging_abs: Optional[str]) -> Dict[str, Any]:
    if not staging_abs or not os.path.isdir(staging_abs):
        return {}
    out: Dict[str, Any] = {}
    for fname in (
        "host_zip_metadata.json",
        "Generic_Router_Manifest.json",
        "Master_Executive_Intelligence_Report.json",
        "File_Analysis_Master_Report.json",
        "Generic_Cyber_Expert_Report.json",
        "collection_progress.json",
    ):
        fp = os.path.join(staging_abs, fname)
        if not os.path.isfile(fp):
            continue
        try:
            data = json.loads(open(fp, "r", encoding="utf-8", errors="replace").read())
            if fname == "Master_Executive_Intelligence_Report.json" and isinstance(data, dict):
                out[fname] = {
                    "overall_verdict": data.get("overall_verdict"),
                    "total_anomalies_flagged": data.get("total_anomalies_flagged"),
                    "critical_findings_count": len(data.get("critical_findings") or []),
                    "father_agent_errors": data.get("father_agent_errors"),
                }
            elif fname == "Generic_Router_Manifest.json" and isinstance(data, dict):
                out[fname] = {
                    "non_standard_count": data.get("non_standard_count"),
                    "counts_by_target": data.get("counts_by_target"),
                    "routed_count": len(data.get("routed_files") or []),
                    "unknown_count": len(data.get("unknown_files") or []),
                }
            else:
                s = json.dumps(data, default=str)
                out[fname] = json.loads(s) if len(s) < 900 else (s[:900] + "...")
        except Exception:
            pass
    return out


def build_full_system_copilot_prompt(
    *,
    app,
    bridge,
    project_root: str,
    resolve_staging_dir,
    user_message: str,
) -> Dict[str, Any]:
    """Build the complete system prompt + context stats for the All-in-One IAI Copilot."""
    bundle_root = app.config.get("BUNDLE_ROOT") or project_root

    # Extract meaningful search tokens from user's question (English & Hebrew)
    raw_tokens = re.findall(r"[A-Za-z0-9_.\-]{3,}|[\u0590-\u05FF]{2,}", user_message or "")
    stop_words = {
        "what", "when", "where", "which", "about", "there", "these", "those", "with",
        "from", "have", "that", "this", "logs", "show", "tell", "explain", "how", "can",
        "the", "and", "for", "are", "you", "does", "not", "why",
    }
    q_tokens = [t.lower() for t in raw_tokens if t.lower() not in stop_words][:12]

    # 1. Live bridge state + logs
    with bridge._lock:
        logs_all = list(bridge.logs)
        pipeline_status = bridge.pipeline_status
        execution_mode = bridge.execution_mode
        active_inv = bridge.active_investigation_id
        is_paused = bridge.is_paused
        pending_hitl = list(bridge.pending_approvals.keys())
        nodes_vals = list(bridge.nodes.values())
        agent_states_copy = dict(bridge.agent_states)
        cur_col_step = getattr(bridge, "current_collection_step", "")

    state_buckets: Dict[str, List[str]] = {"GREEN": [], "YELLOW": [], "RED": [], "BLUE": [], "SKIPPED": []}
    for n in nodes_vals:
        st = n.get("state")
        if st in state_buckets:
            state_buckets[st].append(n.get("id") or n.get("label"))

    def _fmt_log(entry: dict) -> str:
        ts = str(entry.get("timestamp") or "")[-12:]
        lvl = str(entry.get("level") or "INFO").upper()
        src = str(entry.get("agent") or entry.get("source") or "SYSTEM")
        msg = str(entry.get("message") or "")
        return f"[{ts}] [{lvl}] [{src}] {msg}"

    selected_idx = set(range(max(0, len(logs_all) - 100), len(logs_all)))
    err_added = 0
    for i in range(len(logs_all) - 1, -1, -1):
        if str(logs_all[i].get("level") or "").upper() in ("ERROR", "WARN", "WARNING"):
            selected_idx.add(i)
            err_added += 1
            if err_added >= 50:
                break
    if q_tokens:
        kw_added = 0
        for i in range(len(logs_all) - 1, -1, -1):
            if i in selected_idx:
                continue
            hay = (str(logs_all[i].get("agent") or "") + " " + str(logs_all[i].get("message") or "")).lower()
            if any(tok in hay for tok in q_tokens):
                selected_idx.add(i)
                kw_added += 1
                if kw_added >= 40:
                    break

    ordered_logs = [_fmt_log(logs_all[i]) for i in sorted(selected_idx)]
    logs_text = "\n".join(ordered_logs) if ordered_logs else "(No logs recorded yet.)"
    if len(logs_text) > 14000:
        logs_text = "...(older lines truncated)...\n" + logs_text[-14000:]

    # 2. Findings + deep finding/agent lookup
    findings_all = bridge.get_all_findings(include_deleted=False, include_excluded=False)
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    top_findings = sorted(
        findings_all,
        key=lambda f: sev_order.get(str(f.get("severity") or "").upper(), 4),
    )[:20]
    findings_lines = [
        f"- [{f.get('severity')}] id={f.get('finding_id')} ({f.get('agent_label') or f.get('agent_id')}) "
        f"{f.get('anomaly_type')} | path: {f.get('filepath') or 'n/a'} | status: {f.get('status')}"
        for f in top_findings
    ]

    matched_findings = []
    if q_tokens and findings_all:
        for f in findings_all:
            hay = " ".join(str(x or "") for x in (
                f.get("finding_id"), f.get("anomaly_type"), f.get("filepath"),
                f.get("agent_id"), f.get("agent_label"), f.get("justification"),
                " ".join(f.get("tags") or []), " ".join(f.get("mitre_techniques") or []),
            )).lower()
            if any(tok in hay for tok in q_tokens):
                matched_findings.append({
                    "finding_id": f.get("finding_id"),
                    "severity": f.get("severity"),
                    "agent": f.get("agent_label") or f.get("agent_id"),
                    "anomaly_type": f.get("anomaly_type"),
                    "filepath": f.get("filepath"),
                    "status": f.get("status"),
                    "confidence": f.get("confidence"),
                    "tags": f.get("tags") or [],
                    "mitre_techniques": f.get("mitre_techniques") or [],
                    "justification": str(f.get("justification") or "")[:650],
                    "recommended_action": str(f.get("recommended_action") or "")[:400],
                })
                if len(matched_findings) >= 8:
                    break

    matched_agents = []
    if q_tokens:
        for aid, st_rec in agent_states_copy.items():
            if any(tok in aid.lower() for tok in q_tokens):
                ai_a = st_rec.get("ai_analysis") or {}
                matched_agents.append(
                    f"- {aid}: status={ai_a.get('status', 'n/a')} | summary={str(ai_a.get('summary') or '')[:350]}"
                )
                if len(matched_agents) >= 6:
                    break

    # 3. Full live system state (server, tools/engines, DB/users/rules, all staged cases, reports, docs)
    runtime_info = _collect_server_runtime(app, project_root)
    tools_info = _collect_tools_and_engines_inventory()
    db_info = _collect_db_and_security_summary()

    existing_cases = []
    try:
        for c in bridge.get_existing_investigations(search_root=project_root)[:15]:
            existing_cases.append({
                "name": c.get("name"),
                "files": c.get("file_count"),
                "has_report": c.get("has_report"),
                "modified": c.get("modified"),
            })
    except Exception:
        pass

    active_staging_abs = resolve_staging_dir(active_inv) if active_inv else None
    case_ctx = ""
    if active_staging_abs:
        ctx_file = os.path.join(active_staging_abs, "event_context.txt")
        if os.path.isfile(ctx_file):
            try:
                case_ctx = open(ctx_file, "r", encoding="utf-8", errors="replace").read(1200).strip()
            except OSError:
                pass
    active_reports = _collect_active_reports_summary(active_staging_abs)

    doc_sections = _load_all_doc_sections(bundle_root, project_root)
    doc_excerpt = _select_relevant_doc_excerpts(doc_sections, q_tokens, max_chars=5000)

    system_header = r"""You are the **All-in-One System & Investigation AI Copilot** built into **IAI (Investigate with AI) v2.1.0-offline**, an air-gapped Multi-Agent DFIR platform.
You have COMPLETE, LIVE knowledge of the ENTIRE IAI system:
- Live server runtime (OS, Python, frozen/source mode, uptime, disk, DB size, maintenance mode)
- Every bundled offline forensic tool, YARA pack (7.8 MB YARA-Forge Core), 120+ auto-loaded SigmaHQ rules, Volatility 3 offline symbols, Built-in Offline PE Reverse Engineering (RWX/TLS/Exports/API clusters + FLOSS + CAPA + optional Ghidra MCP), LLM provider config, and Upload & Archive Limits
- Users & pending approvals, Exclusion rules, IOCs, Retention policies, and Global Audit Log
- Every staged investigation folder on disk + the active investigation's 38 Swarm Agents (4 branches: Adaptive Evidence Router + Generic Cyber Expert, Memory/Volatility 3, Windows Forensics, File & Malware Analysis), all live logs, all findings, and generated reports
- Every web page, Management tab (all 10 tabs under `/management/*`), CLI flag (`IAI_Collector.exe` 3 modes: `--mode machine|full|memory`), Smart Search operator (`sev:`, `agent:`, `mitre:`, `ext:`, `conf>=`, `has:`, `-negation`, `OR`, fuzzy/DFIR synonyms), and the complete SOP/Help Guide

Guidelines:
- Answer concisely, accurately, and directly from the LIVE SYSTEM SNAPSHOT below.
- Never leak or invent secrets/passwords/API keys.
- When asked about system status, tools, users, rules, limits, a specific finding, an agent, or a log error, cite the EXACT live values from the snapshot below.
- When asked how to do something in the app or Management console, give exact UI paths and button names.
- Reply in the same language the user asks in (Hebrew or English)."""

    deep_blocks = ""
    if matched_findings:
        deep_blocks += "\n\n=== MATCHED FINDING FULL DETAILS ===\n" + json.dumps(matched_findings, indent=2)
    if matched_agents:
        deep_blocks += "\n\n=== MATCHED AGENT SUMMARIES ===\n" + "\n".join(matched_agents)
    if active_reports:
        deep_blocks += "\n\n=== ACTIVE CASE REPORTS & METADATA ===\n" + json.dumps(active_reports, indent=2)

    full_prompt = (
        system_header
        + "\n\n=== LIVE SERVER & RUNTIME ===\n" + json.dumps(runtime_info, indent=2)
        + "\n\n=== LIVE TOOLS, ENGINES & CONFIGURATION ===\n" + json.dumps(tools_info, indent=2)
        + "\n\n=== LIVE DATABASE, USERS, RULES & AUDIT ===\n" + json.dumps(db_info, indent=2)
        + "\n\n=== ALL STAGED INVESTIGATIONS ON SERVER ===\n" + json.dumps(existing_cases, indent=2)
        + (
            f"\n\n=== ACTIVE INVESTIGATION TELEMETRY ===\n"
            f"Active Investigation: {active_inv or 'None (IDLE)'}\n"
            f"Pipeline Status: {pipeline_status} (Paused: {is_paused}) | Mode: {execution_mode}\n"
            f"Collector Step: {cur_col_step or 'n/a'}\n"
            f"Total Registered Swarm Agents: {len(nodes_vals)}\n"
            f"Running (GREEN): {', '.join(state_buckets['GREEN']) or 'None'}\n"
            f"Pending HITL (YELLOW): {', '.join(pending_hitl) or 'None'}\n"
            f"Errored (RED): {', '.join(state_buckets['RED']) or 'None'}\n"
            f"Completed (BLUE): {len(state_buckets['BLUE'])} | Skipped: {len(state_buckets['SKIPPED'])}\n"
            f"Case Context Brief: {case_ctx or 'None'}\n\n"
            f"=== TOP FINDINGS ({len(findings_all)} total, showing top {len(findings_lines)}) ===\n"
            + ("\n".join(findings_lines) if findings_lines else "(No findings yet.)")
            + deep_blocks
            + f"\n\n=== LIVE INVESTIGATION LOG STREAM ({len(ordered_logs)} of {len(logs_all)} lines) ===\n"
            + logs_text
        )
        + (f"\n\n=== RELEVANT SOP & HELP DOCS ===\n{doc_excerpt}" if doc_excerpt else "")
    )

    return {
        "system_prompt": full_prompt,
        "context_stats": {
            "logs_total": len(logs_all),
            "logs_included": len(ordered_logs),
            "findings_total": len(findings_all),
            "cases_total": len(existing_cases),
        },
    }
