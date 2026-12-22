"""
Generic Evidence Router Agent (Adaptive Intake & AI Routing).

Runs at Stage 0 of MasterAnalystAgent before specialized Father Agents:
  1. Detects any uploaded files or folders inside the staging directory that do
     NOT match the standard IAI `<Category>/raw/` layout (e.g., KAPE/Velociraptor
     exports, loose artifacts, Linux logs, firewall/proxy/web-server logs,
     custom IR folders).
  2. Uses the configured LLM (with deterministic magic-byte/extension fallback)
     to classify each non-standard file/folder into either:
       - An existing specialized IAI agent's input category (Prefetch/raw,
         EVTX/raw, Registry/raw, Amcache/raw, MFT/raw, MemoryDumps/raw,
         ProgramDataList/raw), OR
       - UNKNOWN_CYBER_EXPERT (for evidence types no specialized agent covers).
  3. Safely copies matched files into the target `<Category>/raw/` directory so
     specialized agents analyze them automatically during the same run, and
     writes `Generic_Router_Manifest.json` listing all routed and unknown items
     for `Generic_Cyber_Expert_Agent`.
"""
import asyncio
import json
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.base_agent import BaseHITLAgent
from core.llm_config import create_offline_openai_client, get_active_llm_config
from core.utils import locate_staging_directory

AGENT_NAME = "Generic_Evidence_Router_Agent"
MANIFEST_FILENAME = "Generic_Router_Manifest.json"
MAX_ROUTER_FILES = 500
MAX_LLM_SAMPLE_ITEMS = 60

# Standard IAI staging category folders recognized by specialized agents
_STANDARD_CATEGORIES = {
    "prefetch", "evtx", "registry", "amcache", "shimcache", "mft", "timeline",
    "commonmalwarepaths", "downloadslist", "downloads", "tempfolderlist", "tempfolder",
    "programdatalist", "memorydumps", "extracted_files", "extractedcontainers",
    "scheduledtasks", "services", "drivers", "sysinternalsautoruns", "browserhistory",
    "startupfolders", "jumplists", "recyclebin", "powershellhistory", "hostsfile",
    "vss_shadows", "alternatedatastreams", "windowserrorreporting", "setupapilogs",
    "rdpcache", "thumbcache", "shortcuts", "appcompatcache", "usnjrnl", "network",
    "processes", "persistence", "logs",
}

# Standard root metadata / report files that are NOT evidence to route
_IGNORED_ROOT_FILES = {
    "hash_manifest.csv",
    "host_zip_metadata.json",
    "event_context.txt",
    "collection_progress.json",
    "dashboard_state.json",
    "stop_requested.flag",
    "file_intake_manifest.json",
    MANIFEST_FILENAME.lower(),
}

# Valid routing destinations mapping to existing specialized IAI agents
ROUTE_TARGETS: Dict[str, str] = {
    "Prefetch/raw": "Windows Forensics -> Prefetch Analyzer",
    "EVTX/raw": "Windows Forensics -> EVTX / Sysmon Correlator (Sigma)",
    "Registry/raw": "Windows Forensics -> Registry Persistence Miner",
    "Amcache/raw": "Windows Forensics -> Amcache Analyzer",
    "MFT/raw": "Windows Forensics -> Timeline / $MFT Anomaly Analyzer",
    "MemoryDumps/raw": "Memory Analysis Master -> Volatility 3",
    "ProgramDataList/raw": "File & Malware Analysis Master (Binary / Script / Doc / YARA)",
    "UNKNOWN_CYBER_EXPERT": "Generic Cyber Expert Agent (Unknown / Unstructured Evidence)",
}

_MALWARE_FILE_EXTS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".ocx", ".elf",
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta",
    ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptm", ".rtf", ".pdf",
    ".lnk", ".zip", ".rar", ".7z", ".iso", ".cab", ".jar",
}
_MEMORY_EXTS = {".raw", ".dmp", ".vmem", ".mem", ".lime"}
_REGISTRY_NAMES = {"system", "software", "sam", "security", "ntuser.dat", "usrclass.dat", "default"}

_ROUTER_SYSTEM_PROMPT = """You are the Adaptive Forensic Evidence Router for the IAI (Investigate with AI) DFIR platform.
A user uploaded files/folders that do NOT follow IAI's standard staging directory layout.
Your job is to inspect each non-standard item (relative path, filename, extension, magic bytes, and text preview) and assign it to the BEST destination from this exact list:

- "Prefetch/raw" : Windows Prefetch (.pf) files
- "EVTX/raw" : Windows Event Logs (.evtx, .evt)
- "Registry/raw" : Windows Registry hives (SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT, UsrClass.dat, .hiv, .reg)
- "Amcache/raw" : Windows Amcache.hve
- "MFT/raw" : NTFS $MFT, $J, $UsnJrnl, Plaso files
- "MemoryDumps/raw" : Volatile RAM / crash dumps (.raw, .dmp, .vmem, .mem, .lime)
- "ProgramDataList/raw" : Suspicious binaries, executables, scripts, Office/PDF docs, LNK shortcuts, or archives for File & Malware Analysis
- "UNKNOWN_CYBER_EXPERT" : Anything NO existing specialized agent handles — such as Linux logs (auth.log, syslog, bash_history, cron), firewall/proxy/VPN/web server logs (IIS, Apache, nginx, Palo Alto, Fortigate), SIEM/CSV/JSON exports, cloud audit logs (AWS/Azure/M365), config/database dumps, or custom application logs.

Return STRICT JSON ONLY with this exact schema:
{
  "routing": [
    {
      "relative_path": "<exact relative_path from input>",
      "target": "<one of the exact target keys above>",
      "reason": "<brief 1-sentence justification>"
    }
  ]
}
"""


def _deterministic_classify(rel_path: str, fname: str, magic: bytes, preview: str) -> Tuple[str, str]:
    low_name = fname.lower()
    ext = Path(fname).suffix.lower()

    if ext == ".pf" or magic.startswith((b"SCCA", b"MAM\x04")):
        return "Prefetch/raw", "Detected Windows Prefetch artifact by extension/magic."
    if ext in (".evtx", ".evt") or magic.startswith(b"ElfFile\x00"):
        return "EVTX/raw", "Detected Windows Event Log (.evtx) by extension/magic."
    if low_name == "amcache.hve":
        return "Amcache/raw", "Detected Windows Amcache hive."
    if low_name in _REGISTRY_NAMES or ext in (".hiv", ".reg") or magic.startswith(b"regf"):
        return "Registry/raw", "Detected Windows Registry hive (regf)."
    if low_name in ("$mft", "mft", "$j", "$usnjrnl") or ext == ".plaso":
        return "MFT/raw", "Detected NTFS $MFT / Timeline artifact."
    if ext in _MEMORY_EXTS or magic.startswith((b"PAGEDUMP", b"PAGEDU64", b"MDMP")):
        return "MemoryDumps/raw", "Detected volatile memory / crash dump."
    if ext in _MALWARE_FILE_EXTS or magic.startswith((b"MZ", b"\x7fELF", b"%PDF-", b"\xd0\xcf\x11\xe0")):
        return "ProgramDataList/raw", "Detected executable/script/document/archive for File & Malware Analysis."

    # Everything else (Linux logs, firewall/web/cloud logs, CSV/JSON/TXT/XML/YAML/CONF, unknown)
    return "UNKNOWN_CYBER_EXPERT", "Non-standard / unknown evidence format routed to Generic Cyber Expert Agent."


def _peek_file(path: Path) -> Tuple[bytes, str]:
    try:
        with open(path, "rb") as fh:
            head = fh.read(640)
    except OSError:
        return b"", ""
    magic = head[:16]
    # Produce a printable preview if mostly text
    printable = sum(1 for b in head if 32 <= b <= 126 or b in (9, 10, 13))
    if head and (printable / len(head)) >= 0.72:
        preview = head.decode("utf-8", errors="replace").strip()[:450]
    else:
        preview = f"<binary magic={magic[:8].hex()}>"
    return magic, preview


def _discover_non_standard_files(staging_root: Path) -> List[Path]:
    """Find files in staging_root that do not live inside a standard
    `<KnownCategory>/raw/...` (or metadata/parsed) layout."""
    non_standard: List[Path] = []
    real_root = staging_root.resolve()
    for root_str, dirs, files in os.walk(real_root):
        dirs[:] = [d for d in sorted(dirs) if not d.startswith(".") and not (Path(root_str) / d).is_symlink()]
        cur = Path(root_str)
        rel_dir = cur.relative_to(real_root)
        parts = rel_dir.parts

        # Skip files already inside a known standard category folder
        if parts and parts[0].lower() in _STANDARD_CATEGORIES:
            continue

        for fname in sorted(files):
            if fname.startswith("."):
                continue
            low_f = fname.lower()
            # Skip known root metadata & report JSONs
            if not parts and (low_f in _IGNORED_ROOT_FILES or low_f.endswith("_report.json")):
                continue
            fpath = cur / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            non_standard.append(fpath)
            if len(non_standard) >= MAX_ROUTER_FILES:
                return non_standard
    return non_standard


def _strip_json_fences(raw: str) -> str:
    txt = (raw or "").strip()
    txt = re.sub(r"<think>.*?</think>", "", txt, flags=re.DOTALL | re.IGNORECASE).strip()
    m = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", txt, flags=re.DOTALL | re.IGNORECASE)
    if m:
        return m.group(1)
    start = txt.find("{")
    end = txt.rfind("}")
    if start != -1 and end > start:
        return txt[start:end + 1]
    return txt


async def _classify_with_llm(items: List[Dict[str, Any]]) -> Dict[str, Tuple[str, str]]:
    """Ask the configured LLM to classify sampled non-standard items.
    Returns {relative_path: (target, reason)}. Never raises -- falls back cleanly."""
    if not items:
        return {}
    cfg = get_active_llm_config()
    base_url = str(cfg.get("base_url") or "").strip()
    model_name = str(cfg.get("model_name") or "").strip()
    if not base_url or not model_name:
        return {}

    payload = [
        {
            "relative_path": it["relative_path"],
            "filename": it["filename"],
            "extension": it["extension"],
            "size_bytes": it["size_bytes"],
            "magic_hex": it["magic_hex"],
            "preview": it["preview"],
        }
        for it in items[:MAX_LLM_SAMPLE_ITEMS]
    ]
    user_msg = (
        "Classify each non-standard uploaded evidence file into the best IAI agent target "
        "or UNKNOWN_CYBER_EXPERT:\n\n" + json.dumps(payload, indent=2)
    )
    try:
        async with create_offline_openai_client(
            base_url,
            cfg.get("api_key"),
            timeout=30.0,
            verify_ssl=cfg.get("verify_ssl"),
        ) as client:
            resp = await client.chat.completions.create(
                model=model_name,
                messages=[
                    {"role": "system", "content": _ROUTER_SYSTEM_PROMPT},
                    {"role": "user", "content": user_msg},
                ],
                temperature=0.1,
            )
        raw_content = (resp.choices[0].message.content or "").strip()
        parsed = json.loads(_strip_json_fences(raw_content))
        out: Dict[str, Tuple[str, str]] = {}
        for entry in parsed.get("routing", []):
            if not isinstance(entry, dict):
                continue
            rp = str(entry.get("relative_path") or "").strip()
            tgt = str(entry.get("target") or "").strip()
            rsn = str(entry.get("reason") or "Classified by AI Evidence Router.").strip()
            if rp and tgt in ROUTE_TARGETS:
                out[rp] = (tgt, rsn)
        return out
    except Exception:
        return {}


class GenericEvidenceRouterAgent(BaseHITLAgent):
    """Adaptive Stage-0 router: uses AI + heuristics to route non-standard uploaded
    files/folders to existing specialized agents or to Generic_Cyber_Expert_Agent."""

    def __init__(self):
        super().__init__(
            agent_name=AGENT_NAME,
            system_prompt=_ROUTER_SYSTEM_PROMPT,
            include_event_context=False,
        )

    async def process_task(self, staging_root: Path) -> Dict[str, Any]:
        staging_root = Path(staging_root).resolve()
        non_standard = _discover_non_standard_files(staging_root)

        manifest_path = staging_root / MANIFEST_FILENAME
        if not non_standard:
            empty_manifest = {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "non_standard_count": 0,
                "routed_files": [],
                "unknown_files": [],
            }
            try:
                manifest_path.write_text(json.dumps(empty_manifest, indent=2), encoding="utf-8")
            except OSError:
                pass
            return await self.submit_skipped(
                "Staging directory matches standard IAI layout -- no adaptive routing needed."
            )

        self._log(f"Detected {len(non_standard)} non-standard file(s) outside standard IAI folders -- running AI routing...", "INFO")

        # Gather metadata + previews
        inventory: List[Dict[str, Any]] = []
        for fpath in non_standard:
            rel = fpath.relative_to(staging_root).as_posix()
            magic, preview = _peek_file(fpath)
            det_target, det_reason = _deterministic_classify(rel, fpath.name, magic, preview)
            inventory.append({
                "abs_path": fpath,
                "relative_path": rel,
                "filename": fpath.name,
                "extension": fpath.suffix.lower(),
                "size_bytes": fpath.stat().st_size,
                "magic_hex": magic[:8].hex(),
                "preview": preview,
                "det_target": det_target,
                "det_reason": det_reason,
            })

        # Ask LLM to classify (falls back gracefully to deterministic if unavailable)
        llm_decisions = await _classify_with_llm(inventory)
        used_ai = bool(llm_decisions)

        routed_files: List[Dict[str, Any]] = []
        unknown_files: List[Dict[str, Any]] = []
        counts_by_target: Dict[str, int] = {}

        for idx, item in enumerate(inventory):
            rel = item["relative_path"]
            if rel in llm_decisions:
                target, reason = llm_decisions[rel]
                decided_by = "AI"
            else:
                target, reason = item["det_target"], item["det_reason"]
                decided_by = "heuristic"

            counts_by_target[target] = counts_by_target.get(target, 0) + 1

            if target == "UNKNOWN_CYBER_EXPERT":
                unknown_files.append({
                    "relative_path": rel,
                    "filename": item["filename"],
                    "size_bytes": item["size_bytes"],
                    "reason": reason,
                    "decided_by": decided_by,
                })
                continue

            # Route file safely into <staging_root>/<target>/<filename>
            dest_dir = staging_root / Path(*target.split("/"))
            dest_dir.mkdir(parents=True, exist_ok=True)
            safe_name = re.sub(r'[<>:"|?*\x00-\x1f/\\]', "_", item["filename"]) or f"routed_{idx}"
            dest_path = dest_dir / safe_name
            if dest_path.exists():
                dest_path = dest_dir / f"routed_{idx:03d}_{safe_name}"
            try:
                shutil.copy2(item["abs_path"], dest_path)
                routed_files.append({
                    "source_relative_path": rel,
                    "routed_to": dest_path.relative_to(staging_root).as_posix(),
                    "target_agent": ROUTE_TARGETS.get(target, target),
                    "reason": reason,
                    "decided_by": decided_by,
                })
            except OSError as exc:
                unknown_files.append({
                    "relative_path": rel,
                    "filename": item["filename"],
                    "size_bytes": item["size_bytes"],
                    "reason": f"Routing copy failed ({exc}) -- escalated to Generic Cyber Expert.",
                    "decided_by": "fallback",
                })

        manifest = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "used_ai_classification": used_ai,
            "non_standard_count": len(inventory),
            "counts_by_target": counts_by_target,
            "routed_files": routed_files,
            "unknown_files": unknown_files,
        }
        try:
            manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        except OSError:
            pass

        self._log(
            f"Adaptive routing complete ({'AI + heuristics' if used_ai else 'heuristics'}): "
            f"{len(routed_files)} file(s) routed to specialized agents, "
            f"{len(unknown_files)} unknown file(s) handed to Generic Cyber Expert Agent.",
            "INFO",
        )

        deterministic_summary = {
            "agent_name": self.agent_name,
            "status": "Clean",
            "anomalies_found": [],
            "summary": (
                f"Inspected {len(inventory)} non-standard file(s): routed {len(routed_files)} to specialized "
                f"IAI agents and assigned {len(unknown_files)} unknown/unstructured file(s) to "
                f"Generic_Cyber_Expert_Agent."
            ),
            "routing_breakdown": counts_by_target,
        }
        return await self.run_automated_with_hitl(
            parsed_tool_data=manifest,
            deterministic_analysis=deterministic_summary,
        )

    def _log(self, msg: str, level: str = "INFO") -> None:
        try:
            from bridge.hitl_bridge import bridge
            bridge.log_event(self.agent_name, msg, level=level)
        except Exception:
            print(f"[{self.agent_name}][{level}] {msg}")
