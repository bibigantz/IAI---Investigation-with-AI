"""
Generic Cyber Expert Investigator Agent.

Handles any unknown / non-standard evidence folder or file that no specialized
IAI agent covers (e.g., Linux logs, firewall/proxy/VPN/web server logs, SIEM
CSV/JSON exports, cloud audit trails, custom app logs, configuration dumps).

Pipeline:
  1. Reads `unknown_files` from `Generic_Router_Manifest.json`.
  2. Performs fast deterministic DFIR signal & IOC extraction (IPv4s, URLs,
     domains, hashes, and high-signal security log lines such as auth failures,
     privilege escalation, web attacks, reverse shells, encoded commands).
  3. Sends the structured forensic dossier to the configured LLM under a
     Principal DFIR & Threat-Hunting Cyber Expert persona via BaseHITLAgent's
     execute_llm_analysis() (full HITL Approve/Revise + Findings integration).
  4. Saves `Generic_Cyber_Expert_Report.json` into the staging folder.
"""
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from core.base_agent import BaseHITLAgent
from .evidence_router import MANIFEST_FILENAME

AGENT_NAME = "Generic_Cyber_Expert_Agent"
REPORT_FILENAME = "Generic_Cyber_Expert_Report.json"
MAX_UNKNOWN_FILES = 40
MAX_READ_BYTES_PER_FILE = 512 * 1024  # 512 KB streaming cap per file
MAX_EXCERPT_CHARS_PER_FILE = 2200
MAX_TOTAL_DOSSIER_CHARS = 24000

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_URL_RE = re.compile(r"https?://[^\s'\"<>]{4,180}", re.IGNORECASE)
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_HIGH_SIGNAL_RE = re.compile(
    r"(failed password|invalid user|accepted publickey|sudo:|su\[|root|mimikatz|"
    r"powershell|-enc\b|encodedcommand|invoke-expression|iex\b|wget\s+http|curl\s+http|"
    r"chmod\s+\+x|/dev/tcp/|nc\s+-e|bash\s+-i|python\s+-c|union\s+select|\.\./\.\./|"
    r"cmd\.exe|whoami|net\s+user|psexec|cobalt|beacon|ransom|shadow|vssadmin|"
    r"unauthorized|forbidden|401|403|500|drop|deny|blocked|alert|critical|malware|trojan|exploit)",
    re.IGNORECASE,
)

_CYBER_EXPERT_SYSTEM_PROMPT = """You are a Principal DFIR (Digital Forensics & Incident Response) and Cyber Threat-Hunting Expert.
You have been assigned an UNKNOWN / NON-STANDARD evidence folder that did not match any specialized Windows/Memory/Malware agent (for example: Linux logs, firewall/proxy/VPN/web server logs, SIEM CSV/JSON exports, cloud audit trails, or custom application artifacts).

Analyze the provided file inventory, extracted IOCs, and high-signal log/content excerpts carefully:
1. Identify what kind of system/evidence this folder represents (e.g., Linux SSH auth logs, nginx access logs, Palo Alto firewall export, AWS CloudTrail, custom app logs).
2. Hunt for concrete security anomalies: brute-force/credential stuffing, unauthorized access, privilege escalation, lateral movement, web exploitation (SQLi/RCE/LFI/webshell), C2 beaconing, data exfiltration, persistence, or tampering.
3. Never invent filepaths or evidence not present in the input. Cite exact `filepath` (relative path) and concrete evidence lines/IPs/users in every finding's `justification`.
4. Map findings to MITRE ATT&CK technique IDs where applicable and give actionable remediation steps.

Return STRICT JSON matching the standard IAI anomaly schema:
{
  "status": "Critical" | "Suspicious" | "Clean",
  "evidence_type_identified": "<brief description of what these unknown files are>",
  "summary": "<executive forensic summary of what was found>",
  "anomalies_found": [
    {
      "filepath": "<exact relative_path from input>",
      "anomaly_type": "<concise finding title>",
      "severity": "Critical" | "High" | "Medium" | "Low",
      "justification": "<exact evidence observed (IPs, commands, timestamps, log lines)>",
      "recommended_action": "<concrete containment/remediation action>",
      "mitre_techniques": ["T1110"]
    }
  ]
}
"""


def _extract_file_dossier(staging_root: Path, rel_path: str) -> Dict[str, Any]:
    fpath = (staging_root / Path(*rel_path.split("/"))).resolve()
    try:
        fpath.relative_to(staging_root.resolve())
    except ValueError:
        return {"relative_path": rel_path, "error": "path outside staging root"}
    if not fpath.is_file() or fpath.is_symlink():
        return {"relative_path": rel_path, "error": "file missing or symlink"}

    size = fpath.stat().st_size
    try:
        with open(fpath, "rb") as fh:
            raw = fh.read(MAX_READ_BYTES_PER_FILE)
    except OSError as exc:
        return {"relative_path": rel_path, "size_bytes": size, "error": str(exc)}

    printable = sum(1 for b in raw[:2048] if 32 <= b <= 126 or b in (9, 10, 13))
    is_text = bool(raw) and (printable / max(1, len(raw[:2048]))) >= 0.70

    if not is_text:
        # Extract printable ASCII strings from unknown binary
        ascii_strings = re.findall(rb"[\x20-\x7e]{6,120}", raw)
        decoded_lines = [s.decode("ascii", errors="ignore") for s in ascii_strings[:200]]
    else:
        decoded_lines = raw.decode("utf-8", errors="replace").splitlines()

    ips = sorted(set(_IPV4_RE.findall("\n".join(decoded_lines[:1500]))))[:25]
    urls = sorted(set(_URL_RE.findall("\n".join(decoded_lines[:1500]))))[:15]
    hashes = sorted(set(_SHA256_RE.findall("\n".join(decoded_lines[:1500]))))[:15]

    high_signal_lines: List[str] = []
    for idx, line in enumerate(decoded_lines, 1):
        if _HIGH_SIGNAL_RE.search(line):
            high_signal_lines.append(f"L{idx}: {line.strip()[:220]}")
            if len(high_signal_lines) >= 25:
                break

    head_lines = [f"L{i}: {l.strip()[:180]}" for i, l in enumerate(decoded_lines[:12], 1) if l.strip()]
    excerpt_parts = []
    if high_signal_lines:
        excerpt_parts.append("--- HIGH-SIGNAL LINES ---\n" + "\n".join(high_signal_lines))
    if head_lines:
        excerpt_parts.append("--- FILE HEADER / SAMPLE ---\n" + "\n".join(head_lines))
    excerpt = "\n".join(excerpt_parts)[:MAX_EXCERPT_CHARS_PER_FILE]

    return {
        "relative_path": rel_path,
        "size_bytes": size,
        "is_text": is_text,
        "line_count_sampled": len(decoded_lines),
        "extracted_ips": ips,
        "extracted_urls": urls,
        "extracted_sha256": hashes,
        "high_signal_hit_count": len(high_signal_lines),
        "excerpt": excerpt,
    }


class GenericCyberExpertAgent(BaseHITLAgent):
    """Generic DFIR Cyber Expert that investigates any unknown/non-standard
    evidence folder that no specialized IAI agent handles."""

    def __init__(self):
        super().__init__(
            agent_name=AGENT_NAME,
            system_prompt=_CYBER_EXPERT_SYSTEM_PROMPT,
            include_event_context=True,
        )

    async def execute_investigation(self, staging_dir: str = None, search_root: str = ".") -> Dict[str, Any]:
        staging_root = Path(staging_dir).resolve()
        return await self.process_task(staging_root)

    async def process_task(self, staging_root: Path) -> Dict[str, Any]:
        staging_root = Path(staging_root).resolve()
        manifest_path = staging_root / MANIFEST_FILENAME
        unknown_entries: List[Dict[str, Any]] = []
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                unknown_entries = manifest.get("unknown_files") or []
            except Exception:
                unknown_entries = []

        if not unknown_entries:
            return await self.submit_skipped(
                "No unknown or unstructured evidence folders to investigate."
            )

        self._log(
            f"Investigating {len(unknown_entries)} unknown/non-standard evidence file(s) with Generic Cyber Expert AI...",
            "INFO",
        )

        dossiers: List[Dict[str, Any]] = []
        total_chars = 0
        for entry in unknown_entries[:MAX_UNKNOWN_FILES]:
            rp = entry.get("relative_path")
            if not rp:
                continue
            d = _extract_file_dossier(staging_root, rp)
            d["router_note"] = entry.get("reason", "")
            d_json = json.dumps(d)
            if total_chars + len(d_json) > MAX_TOTAL_DOSSIER_CHARS and dossiers:
                break
            dossiers.append(d)
            total_chars += len(d_json)

        parsed_tool_data = {
            "agent": self.agent_name,
            "unknown_file_count": len(unknown_entries),
            "analyzed_file_count": len(dossiers),
            "files": dossiers,
        }

        resp = await self.run_with_hitl(parsed_tool_data=parsed_tool_data)
        result = resp.model_dump() if hasattr(resp, "model_dump") else (resp if isinstance(resp, dict) else {})
        ai = result.get("ai_analysis") if isinstance(result.get("ai_analysis"), dict) else {}
        anoms = ai.get("anomalies_found")
        if not isinstance(anoms, list):
            alt = ai.get("findings") or ai.get("anomalies") or []
            ai["anomalies_found"] = alt if isinstance(alt, list) else []
            result["ai_analysis"] = ai
        result.setdefault("agent_name", self.agent_name)
        result.setdefault("timestamp", datetime.now(timezone.utc).isoformat())

        report_path = staging_root / REPORT_FILENAME
        try:
            report_path.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
        except OSError:
            pass

        return result

    def _log(self, msg: str, level: str = "INFO") -> None:
        try:
            from bridge.hitl_bridge import bridge
            bridge.log_event(self.agent_name, msg, level=level)
        except Exception:
            print(f"[{self.agent_name}][{level}] {msg}")
