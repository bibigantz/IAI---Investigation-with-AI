"""
CAPA Capability Mapper -- Pure Automation (zero LLM tokens).

Child of the Binary Analysis Sub-Master; runs after PE/ELF Static Triage.
Answers "what can this binary DO?" and maps it straight onto MITRE ATT&CK
(Mandiant capa: https://github.com/mandiant/capa).

Three backends, tried in order per binary -- the first one that answers wins:

  1. Local capa CLI  (`capa -j <file>`). Resolved from CAPA_PATH, then PATH,
     then tools/capa(.exe). Optional CAPA_RULES / CAPA_SIGNATURES point at
     offline rule/signature folders; CAPA_TIMEOUT (default 300s). The
     standalone capa binary embeds its rules, so dropping capa.exe into
     tools/ is enough for a fully offline deployment.
  2. CAPA MCP server  (`analyze_capabilities` tool) -- only attempted if
     configured (CAPA_MCP_URL / CAPA_MCP_COMMAND), see mcp_client.py.
  3. Built-in heuristic -- maps the Static Triage agent's suspicious-import
     categories to their textbook ATT&CK techniques, marked
     source='import-heuristic' and confidence 'Low', so an offline box with
     neither (1) nor (2) still gets a coarse capability picture instead of
     silently reporting "0 capabilities".

capa JSON contract (capa/render/result_document.py): top-level {"meta",
"rules"}; rules[name] = {"meta": {"name", "namespace", "att&ck": [{"tactic",
"technique", "subtechnique", "id", "parts"}], "mbc", "lib",
"capa/subscope-rule", ...}, "source", "matches": [[address, match], ...]}
with address = {"type": "absolute", "value": int}. Older capa versions
used a dict for matches and "Tactic::Technique [Txxxx]" strings for ATT&CK;
both shapes are accepted.
"""
import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.base_agent import BaseHITLAgent
from core.models import FileIntakeRecord, MitreMapping, StaticAnalysisReport
from core.utils import locate_staging_directory
from . import file_common as fc
from . import mcp_client

AGENT_NAME = "CAPA_Capability_Mapper"
MAX_CAPA_BINARIES = 15
_PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Namespaces whose capabilities are strong malicious signals on their own.
_HIGH_NAMESPACES = (
    "host-interaction/process/inject", "anti-analysis", "persistence", "collection/keylog",
    "impact", "host-interaction/credentials", "collection/credential", "linking/runtime-linking",
    "communication/c2", "load-code/shellcode", "load-code/pe", "host-interaction/bootloader",
    "host-interaction/driver", "defense-evasion",
)
_HIGH_TACTICS = {"Defense Evasion", "Privilege Escalation", "Credential Access", "Persistence", "Impact", "Command and Control"}

_HEURISTIC_MAP: Dict[str, List[Tuple[str, str, str, str]]] = {
    # category -> [(capability label, technique id, technique name, tactic)]
    "process_injection": [("process injection APIs imported", "T1055", "Process Injection", "Defense Evasion")],
    "injection_support": [("hooking / section-mapping APIs imported", "T1055", "Process Injection", "Defense Evasion")],
    "anti_debug_evasion": [("anti-debugging APIs imported", "T1622", "Debugger Evasion", "Defense Evasion")],
    "persistence": [("registry/service modification APIs imported", "T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
                    ("service control APIs imported", "T1543.003", "Windows Service", "Persistence")],
    "code_execution": [("process creation APIs imported", "T1106", "Native API", "Execution")],
    "network_communication": [("HTTP/socket APIs imported", "T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control")],
    "keylogging_capture": [("keystroke / clipboard capture APIs imported", "T1056.001", "Input Capture: Keylogging", "Collection")],
    "dynamic_resolution": [("runtime API resolution", "T1027.007", "Dynamic API Resolution", "Defense Evasion")],
    "cryptography": [("Windows crypto APIs imported", None, "Cryptographic API use (ransomware/C2 encryption candidate)", None)],
}


# ---------------------------------------------------------------------------
# Backend 1: local capa CLI
# ---------------------------------------------------------------------------

def find_capa_cli() -> Optional[str]:
    explicit = os.getenv("CAPA_PATH")
    if explicit and Path(explicit).is_file():
        return explicit
    found = shutil.which("capa")
    if found:
        return found
    for candidate in (_PROJECT_ROOT / "tools" / "capa.exe", _PROJECT_ROOT / "tools" / "capa"):
        if candidate.is_file():
            return str(candidate)
    return None


def run_capa_cli(capa_path: str, target: Path) -> Optional[Dict[str, Any]]:
    cmd = [capa_path, "-j"]
    if os.getenv("CAPA_RULES"):
        cmd += ["-r", os.environ["CAPA_RULES"]]
    if os.getenv("CAPA_SIGNATURES"):
        cmd += ["-s", os.environ["CAPA_SIGNATURES"]]
    cmd.append(str(target))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="ignore",
                              timeout=float(os.getenv("CAPA_TIMEOUT", "300")))
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"_error": f"capa CLI failed: {e}"}
    out = proc.stdout.strip()
    if not out:
        return {"_error": f"capa exited {proc.returncode}: {proc.stderr.strip()[:400]}"}
    start = out.find("{")
    try:
        return json.loads(out[start:]) if start != -1 else {"_error": "capa produced no JSON"}
    except json.JSONDecodeError as e:
        return {"_error": f"capa JSON parse failed: {e}"}


def _address_to_hex(addr: Any) -> Optional[str]:
    if isinstance(addr, dict):
        value = addr.get("value")
        if isinstance(value, int):
            return hex(value)
        if isinstance(value, (list, tuple)) and value and isinstance(value[0], int):
            return hex(value[0])
        return None
    if isinstance(addr, int):
        return hex(addr)
    if isinstance(addr, str):
        return addr
    return None


_OLD_ATTACK_RE = re.compile(r"^(?P<tactic>[^:]+)::(?P<technique>.+?)\s*\[(?P<id>T\d{4}(?:\.\d{3})?)\]$")


def parse_capa_result(doc: Dict[str, Any], source: str = "capa-cli") -> List[MitreMapping]:
    mappings: List[MitreMapping] = []
    rules = doc.get("rules") if isinstance(doc, dict) else None
    if not isinstance(rules, dict):
        return mappings
    for rule_name, rule in rules.items():
        meta = (rule or {}).get("meta", {}) or {}
        namespace = meta.get("namespace") or ""
        if meta.get("lib") or meta.get("capa/subscope-rule") or namespace.startswith("internal"):
            continue
        name = meta.get("name") or rule_name
        matches = rule.get("matches", [])
        if isinstance(matches, dict):
            addresses = [str(k) for k in list(matches.keys())[:10]]
        else:
            addresses = [a for a in (_address_to_hex(m[0]) for m in matches[:10] if isinstance(m, (list, tuple)) and m) if a]
        attacks = meta.get("att&ck") or meta.get("attack") or []
        confidence = "High" if namespace.startswith(_HIGH_NAMESPACES) else "Medium"
        if not attacks:
            mappings.append(MitreMapping(capability=name, confidence=confidence, matched_addresses=addresses,
                                         source=source, namespace=namespace or None))
            continue
        for attack in attacks:
            if isinstance(attack, str):
                m = _OLD_ATTACK_RE.match(attack.strip())
                attack = {"tactic": m.group("tactic"), "technique": m.group("technique"), "id": m.group("id")} if m else {"technique": attack}
            technique = attack.get("technique")
            if attack.get("subtechnique"):
                technique = f"{technique}: {attack['subtechnique']}"
            tactic = attack.get("tactic")
            mappings.append(MitreMapping(
                capability=name, technique_id=attack.get("id"), technique_name=technique, tactic=tactic,
                confidence="High" if (confidence == "High" or tactic in _HIGH_TACTICS) else "Medium",
                matched_addresses=addresses, source=source, namespace=namespace or None,
            ))
    return mappings


# ---------------------------------------------------------------------------
# Backend 2: CAPA MCP (unchanged contract from the original Static Triage)
# ---------------------------------------------------------------------------

async def capa_via_mcp(target: Path) -> List[MitreMapping]:
    response = await mcp_client.call_tool(mcp_client.CAPA_MCP, "analyze_capabilities", {"path": str(target)})
    if isinstance(response, dict) and isinstance(response.get("rules"), dict):
        return parse_capa_result(response, source="capa-mcp")
    out = []
    for cap in (response.get("capabilities", []) if isinstance(response, dict) else []):
        if not isinstance(cap, dict):
            continue
        name = cap.get("rule") or cap.get("name") or cap.get("capability")
        if not name:
            continue
        attack = cap.get("attack") or {}
        if not isinstance(attack, dict):
            attack = {}
        try:  # server-dependent schema -- one malformed entry must not sink the whole stage
            out.append(MitreMapping(
                capability=str(name),
                technique_id=(lambda v: str(v) if v else None)(cap.get("technique_id") or attack.get("id")),
                technique_name=(lambda v: str(v) if v else None)(cap.get("technique_name") or attack.get("technique")),
                tactic=(lambda v: str(v) if v else None)(cap.get("tactic") or attack.get("tactic")),
                confidence=str(cap.get("confidence") or "Medium"),
                matched_addresses=[str(a) for a in (cap.get("matches") or cap.get("addresses") or [])][:10],
                source="capa-mcp",
            ))
        except Exception:
            continue
    return out


# ---------------------------------------------------------------------------
# Backend 3: import heuristic
# ---------------------------------------------------------------------------

def heuristic_capabilities(report: Optional[StaticAnalysisReport]) -> List[MitreMapping]:
    if report is None:
        return []
    out = []
    for category, apis in (report.suspicious_imports or {}).items():
        for label, tid, tname, tactic in _HEURISTIC_MAP.get(category, []):
            if category == "persistence" and tid == "T1543.003" and not any("service" in a.lower() for a in apis):
                continue
            if category == "persistence" and tid == "T1547.001" and not any("reg" in a.lower() for a in apis):
                continue
            out.append(MitreMapping(capability=f"{label} ({', '.join(a.split('.')[-1] for a in apis[:5])})",
                                    technique_id=tid, technique_name=tname, tactic=tactic, confidence="Low",
                                    source="import-heuristic"))
    if any(i.get("type") in ("packing_detected", "known_packer_section", "minimal_import_table") for i in report.indicators):
        out.append(MitreMapping(capability="packed / obfuscated image", technique_id="T1027.002",
                                technique_name="Obfuscated Files or Information: Software Packing",
                                tactic="Defense Evasion", confidence="Low", source="import-heuristic"))
    return out


def _severity_for(mapping: MitreMapping) -> str:
    if mapping.source == "import-heuristic":
        # Import presence alone is weak evidence (Notepad imports GetWindowText +
        # GetForegroundWindow + IsDebuggerPresent). Specific API *combinations*
        # are already scored High by Static Triage, so heuristics stay Low.
        return "Low"
    return "High" if mapping.confidence == "High" else ("Medium" if mapping.technique_id else "Low")


class CapabilityMapperAgent(BaseHITLAgent):
    """Pure automation -- never calls execute_llm_analysis()."""

    def __init__(self):
        super().__init__(
            agent_name=AGENT_NAME,
            system_prompt="Deterministic automation agent -- this system prompt is unused. See agents/file_analysis/capability_mapper.py.",
            include_event_context=False,
        )

    async def process_task(self, staging_root: Path, targets: Optional[List[FileIntakeRecord]] = None,
                           static_reports: Optional[Dict[str, StaticAnalysisReport]] = None):
        staging_root = Path(staging_root)
        if targets is None:
            targets = fc.targets_for(fc.ensure_intake_manifest(staging_root), route="binary")
        static_reports = static_reports or {}

        # Most suspicious first -- capa is slow (seconds to minutes per file),
        # so the per-run budget goes to the binaries that matter.
        rank = {"Critical": 2, "Suspicious": 1, "Clean": 0}
        targets = sorted(targets, key=lambda r: rank.get(getattr(static_reports.get(r.relative_path), "status", "Clean"), 0), reverse=True)
        if not targets:
            response = await self.submit_skipped("No PE/ELF binaries to map capabilities for.")
            response.ai_analysis["_capabilities_by_file"] = {}
            return response

        capa_cli = find_capa_cli()
        mcp_ok = mcp_client.is_configured(mcp_client.CAPA_MCP)
        by_file: Dict[str, List[MitreMapping]] = {}
        backend_used: Dict[str, str] = {}
        errors: Dict[str, str] = {}

        for idx, record in enumerate(targets):
            mappings: List[MitreMapping] = []
            if idx < MAX_CAPA_BINARIES and capa_cli:
                result = await asyncio.to_thread(run_capa_cli, capa_cli, Path(record.staged_path))
                if result and "_error" not in result:
                    mappings = parse_capa_result(result)
                    backend_used[record.relative_path] = "capa-cli"
                elif result:
                    errors[record.relative_path] = result["_error"]
            if not mappings and idx < MAX_CAPA_BINARIES and mcp_ok and record.relative_path not in backend_used:
                mappings = await capa_via_mcp(Path(record.staged_path))
                if mappings:
                    backend_used[record.relative_path] = "capa-mcp"
            if not mappings and record.relative_path not in backend_used:
                mappings = heuristic_capabilities(static_reports.get(record.relative_path))
                backend_used[record.relative_path] = "import-heuristic"
            by_file[record.relative_path] = mappings

        anomalies = []
        records = {r.relative_path: r for r in targets}
        for rel, mappings in by_file.items():
            for m in mappings:
                severity = _severity_for(m)
                if severity == "Low" and m.source != "import-heuristic":
                    continue
                technique = f"MITRE {m.technique_id} ({m.technique_name or m.tactic or 'uncategorized'})" if m.technique_id else "no ATT&CK mapping"
                anomalies.append(fc.make_anomaly(
                    rel, f"CAPA: {m.capability}" if m.source != "import-heuristic" else f"Heuristic capability: {m.capability}",
                    severity,
                    f"{technique}; tactic {m.tactic or '-'}; source {m.source}"
                    + (f"; matched at {', '.join(m.matched_addresses[:3])}" if m.matched_addresses else "")
                    + fc.describe(records[rel]),
                    "Feed the matched addresses to Reverse Engineering / Ghidra to confirm the behaviour.",
                ))

        high = sum(1 for a in anomalies if a["severity"] in ("High", "Critical"))
        # Low-severity import-heuristic findings are explicitly low-confidence
        # (import presence only) -- they stay in `anomalies` for the analyst
        # but must not by themselves push the batch to "Suspicious".
        substantive = sum(
            1
            for mappings in by_file.values()
            for m in mappings
            if m.source != "import-heuristic" and _severity_for(m) != "Low"
        )
        status = "Critical" if high >= 5 else ("Suspicious" if high or substantive >= 3 else "Clean")
        backends = sorted(set(backend_used.values()))
        note = "" if capa_cli or mcp_ok else " capa CLI/MCP not available -- coarse import heuristics only (drop capa.exe into tools/ for full rule coverage)."
        deterministic = {
            "agent_name": self.agent_name,
            "status": status,
            "anomalies_found": anomalies,
            "summary": (f"{sum(len(v) for v in by_file.values())} capabilities across {len(by_file)} binaries "
                        f"(backends: {', '.join(backends) or 'none'}).{note}"),
        }
        parsed = {
            "staging_root": str(staging_root),
            "capa_cli": capa_cli, "capa_mcp_configured": mcp_ok,
            "backend_by_file": backend_used, "errors": errors,
            "capabilities_by_file": {k: [m.dict() for m in v] for k, v in by_file.items()},
        }
        response = await self.run_automated_with_hitl(parsed_tool_data=parsed, deterministic_analysis=deterministic)
        response.ai_analysis["_capabilities_by_file"] = {k: [m.dict() for m in v] for k, v in by_file.items()}
        return response


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    root = locate_staging_directory(explicit_path=explicit_path)
    asyncio.run(CapabilityMapperAgent().process_task(root))
