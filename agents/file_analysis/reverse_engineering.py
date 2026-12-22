"""
Reverse Engineering & String Analyzer -- Automation -> LLM Agent.

Child of the Binary Analysis Sub-Master. Only runs on binaries the Static
Triage / CAPA stages did NOT clear (the sub-master's conditional gate), most
suspicious first, capped at MAX_RE_BINARIES per run -- this is the one
token-expensive binary step, so it gets the files that matter.

Automation step, per binary (every piece optional / degrading):
  1. Ghidra MCP headless auto-analysis (`analyze_binary`) -> per-function
     decompiled pseudocode + complexity, filtered to functions worth an
     LLM's attention (_is_high_priority(): complexity >= 8 and not a CRT /
     compiler-generated name). Skipped quietly when no Ghidra MCP is
     configured (mcp_client.is_configured()).
  2. FLOSS (Mandiant flare-floss, `floss -j`), if on PATH / FLOSS_PATH /
     tools/: stack strings, tight strings and emulator-decoded strings that
     a plain `strings` pass can never see.
  3. Built-in string pass (always): ASCII + UTF-16LE extraction, IOC
     extraction (file_common.extract_iocs), single-byte-XOR brute force and
     base64 decoding of candidate blobs (find_xor_encoded_strings(),
     decode_base64_candidates()).

LLM step: exactly one call per run, over ONLY the filtered functions + the
curated string evidence + the static/CAPA summary of each binary. When no
decompilation is available the LLM still gets a high-quality string-and-
import picture and is asked for a file-level intent assessment instead.
"""
import asyncio
import base64
import binascii
import json
import math
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.base_agent import BaseHITLAgent
from core.models import (
    DecodedStringArtifact, DecompiledFunctionFinding, FileIntakeRecord, MitreMapping,
    ReverseEngineeringModel, StaticAnalysisReport,
)
from core.utils import find_tool_binary, get_tools_dir, locate_staging_directory
from . import file_common as fc
from . import mcp_client

AGENT_NAME = "Ghidra_Reverse_Engineering_Agent"
MAX_RE_BINARIES = 5

_ENTROPY_THRESHOLD = 2.5
_REPETITION_THRESHOLD = 0.6
_MIN_COMPLEXITY_FOR_LLM_REVIEW = 8
_MAX_FUNCTIONS_FOR_LLM_REVIEW = 15
_MAX_INTERESTING_STRINGS = 120
_XOR_TABLES = [bytes(i ^ key for i in range(256)) for key in range(256)]

_STOP_PHRASES = {
    "rem ", "remark", "note:", "network indicators", "obfuscated strings", "registry persistence",
    "file paths and artifacts", "debug metadata", "suspicious patterns", "system artifacts",
    "additional suspicious", "high entropy data", "command execution", "cryptocurrency addresses",
}

# Compiler-generated / CRT-init function names that show up in every binary
# regardless of what it actually does -- excluded from LLM review even if
# Ghidra reports high complexity for them.
_STDLIB_NAME_PATTERNS = re.compile(
    r"^(_+|std::|__scrt_|__security_|__report_|_RTC_|__CxxFrameHandler|"
    r"_guard_|memcpy|memset|memmove|strlen|malloc|free)", re.IGNORECASE
)

# Strings worth showing the LLM even without an IOC regex hit.
_INTERESTING_STRING_RE = re.compile(
    r"(cmd(\.exe)?\s*/c|powershell|\\\\\.\\pipe\\|Global\\|Local\\|mutex|User-Agent|Mozilla/|"
    r"\.onion|bitcoin|ransom|decrypt|encrypt|\.locked|vssadmin|bcdedit|schtasks|\\CurrentVersion\\Run|"
    r"SELECT \* FROM|Win32_|password|passwd|credential|token|cookie|wallet|keylog|screenshot|"
    r"sandbox|vmware|vbox|virtualbox|qemu|wireshark|procmon|ollydbg|x64dbg|ida(q|w)?\.exe|"
    r"POST |GET |Content-Type|/gate\.php|/panel/|\.php\?|api\.telegram|discord(app)?\.com/api/webhooks|pastebin)",
    re.IGNORECASE,
)

REVERSE_ENGINEERING_SYSTEM_PROMPT = (
    "You are a Senior Malware Reverse Engineer. For each binary you receive: its static-triage summary "
    "(imports, packing, PE metadata), CAPA/heuristic capabilities mapped to MITRE ATT&CK, curated strings "
    "(IOC-bearing, behaviour-bearing), automatically-decoded strings (single-byte XOR, base64, FLOSS stack/"
    "tight/decoded strings) and -- when Ghidra decompilation was available -- a PRE-FILTERED list of "
    "high-complexity, non-library functions with their pseudo-code.\n\n"
    "For every function: explain its programmatic intent precisely; name any cryptographic algorithm "
    "specifically (AES, RC4, ChaCha20, a custom XOR loop -- not just 'encryption'); if it builds/parses a "
    "C2 configuration, describe the fields in order; suggest a descriptive replacement name. Add exactly "
    "one anomalies_found entry per function whose 'filepath' is copied VERBATIM from the function's "
    "identifier (e.g. 'Downloads\\raw\\a.exe::sub_401000@0x401000'), with crypto/C2/rename as labelled sentences in "
    "'justification' (e.g. 'Crypto: RC4. C2 config: {host:cstr, port:u16}. Suggested rename: "
    "decrypt_c2_config'). Report benign-looking functions with severity 'Low' rather than omitting them.\n\n"
    "For every binary (with or without functions), add one file-level anomalies_found entry whose "
    "'filepath' is the binary's 'filepath' value VERBATIM, anomaly_type 'Assessed Intent: <family or "
    "behaviour class>' (e.g. 'Assessed Intent: infostealer', 'Assessed Intent: benign installer'), "
    "summarising what the evidence says it does, which strings/capabilities support that, likely malware "
    "family only if the evidence is specific, and the single most valuable next RE step. Ground every claim "
    "in the provided data; never invent strings, addresses or functions that are not in the input."
)

def _calculate_entropy(s: str) -> float:
    if not s:
        return 0.0
    entropy = 0.0
    for c in set(s):
        p = s.count(c) / len(s)
        if p > 0:
            entropy -= p * math.log2(p)
    return entropy


def _is_repetitive(s: str) -> bool:
    if len(s) < 8:
        return False
    for c in set(s):
        if c.isalnum() and s.count(c) / len(s) > _REPETITION_THRESHOLD:
            return True
    return False


_OBFUSCATED_PATTERN = re.compile(r"([A-Za-z0-9+/]{40,}={0,2}|0x[0-9a-fA-F]{16,}|[a-fA-F0-9]{40,})")


def categorize_extracted_strings(strings_list: List[str]) -> Dict[str, List[str]]:
    """Cheap regex bucketing -- kept minimal here since the Static Triage
    module already owns the full IOC-pattern categorizer; this module only
    needs the 'obfuscated' bucket to feed into base64 decoding."""
    categorized: Dict[str, List[str]] = {"obfuscated": [], "other": []}
    seen = set()
    for s in strings_list:
        s_clean = s.strip()
        if not s_clean or s_clean in seen or s_clean.lower() in _STOP_PHRASES:
            continue
        seen.add(s_clean)
        if _calculate_entropy(s_clean) < _ENTROPY_THRESHOLD or _is_repetitive(s_clean):
            continue
        if _OBFUSCATED_PATTERN.search(s_clean):
            categorized["obfuscated"].append(s_clean)
        else:
            categorized["other"].append(s_clean)
    return categorized


_CONFIG_BLOB_KEYWORD = re.compile(r"\b(C2|CONFIG|HOST|PORT|MUTEX|CAMPAIGN|BUILDID)\b", re.IGNORECASE)
# '=' only, deliberately not ':' -- "http:" would otherwise match a
# key-value pair on the scheme separator of any plain URL.
_KEY_VALUE_PAIR = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*\S+")


def _classify_decoded_text(text: str) -> Optional[str]:
    lowered = text.lower()
    if text.startswith("MZ") and "program" in text.lower():  # require the DOS-stub text, not just two bytes
        return "embedded PE header"
    # Checked before the plain URL/IP checks below: a structured blob
    # (host=.../port=.../key=...) is more informative to report as
    # 'config-blob' than as merely 'IP address' just because one field
    # happens to be an IP.
    if _CONFIG_BLOB_KEYWORD.search(text) and len(_KEY_VALUE_PAIR.findall(text)) >= 1:
        return "config-blob"
    if "http://" in lowered or "https://" in lowered:
        return "URL"
    for m in fc._IPV4_RE.finditer(text):
        if fc._plausible_ip(m.group(0)):
            return "IP address"
    if any(k in lowered for k in ("cmd.exe", "powershell", "\\windows\\", "/bin/")):
        return "command/path"
    return None


def _trim_padding_runs(text: str) -> tuple:
    """A raw byte-class regex match can bridge straight from a run of
    repeated padding bytes (0x00 * N, 0xFF * N, alignment filler...) into a
    real string, since XORing one repeated byte with a printable-range key
    is itself printable and looks like 'plain contiguous ASCII' to the
    regex. Strips leading/trailing runs of 4+ repeated identical characters
    before quality-checking the result. Returns (trimmed_text, chars_trimmed_
    from_start)."""
    start = 0
    end = len(text)
    while start < end - 3 and text[start] * 4 == text[start:start + 4]:
        run_char = text[start]
        while start < end and text[start] == run_char:
            start += 1
    while end > start + 3 and text[end - 4:end] == text[end - 1] * 4:
        run_char = text[end - 1]
        while end > start and text[end - 1] == run_char:
            end -= 1
    return text[start:end], start


def find_xor_encoded_strings(
    data: bytes, min_len: int = 6, max_candidates: int = 25, scan_window: int = 256_000
) -> List[DecodedStringArtifact]:
    """Scans raw bytes (bounded to the first `scan_window` bytes -- this is
    O(256 * window) in pure Python, so unbounded would be far too slow for a
    multi-MB binary) for byte runs that, under some single-byte XOR key,
    decode to a run of printable ASCII >= min_len containing at least one
    recognizable marker. This is the classic 'XOR string' obfuscation
    malware uses specifically to defeat a plain `strings` pass."""
    results: List[DecodedStringArtifact] = []
    scan_data = data[:scan_window]
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    ip_hits = 0
    max_ip_hits = min(5, max(1, max_candidates // 3))
    for key in range(1, 256):
        translated = scan_data.translate(_XOR_TABLES[key])  # C-speed; was a per-byte generator
        for match in pattern.finditer(translated):
            raw_text = match.group(0).decode("ascii")
            text, trimmed_from_start = _trim_padding_runs(raw_text)
            if len(text) < min_len:
                continue
            looks_like = _classify_decoded_text(text)
            if not looks_like:
                continue
            if looks_like == "IP address":
                if ip_hits >= max_ip_hits:
                    continue
            match_start = match.start() + trimmed_from_start
            match_end = match_start + len(text)
            original = scan_data[match_start:match_end]
            if sum(1 for b in original if 0x20 <= b <= 0x7e) > 0.8 * len(original):
                continue  # already-readable plaintext (e.g. key 0x20 just flips letter case) -- not an encoded string
            if looks_like == "IP address":
                ip_hits += 1
            results.append(DecodedStringArtifact(
                encoded=scan_data[match_start:match_end].hex(),
                decoded=text,
                encoding=f"single-byte-xor:0x{key:02x}",
                offset=hex(match_start),
                looks_like=looks_like,
            ))
            if len(results) >= max_candidates:
                return results
    return results


def decode_base64_candidates(candidates: List[str], max_results: int = 25) -> List[DecodedStringArtifact]:
    """Attempts base64 decode on every string the categorizer already
    isolated as base64-shaped; keeps only decodes that produce printable
    text or a recognizable embedded-file magic header."""
    results = []
    for s in candidates[:200]:
        try:
            decoded_bytes = base64.b64decode(s, validate=True)
        except (binascii.Error, ValueError):
            continue
        looks_like = None
        if decoded_bytes.startswith(b"MZ"):
            text, looks_like = "<binary PE payload>", "embedded PE header"
        else:
            try:
                text = decoded_bytes.decode("utf-8")
                if not text.isprintable():
                    continue
            except UnicodeDecodeError:
                continue
            looks_like = _classify_decoded_text(text)
            if not looks_like:
                continue
        results.append(DecodedStringArtifact(encoded=s, decoded=text, encoding="base64", looks_like=looks_like))
        if len(results) >= max_results:
            break
    return results



def _is_high_priority(func: Dict[str, Any]) -> bool:
    name = str(func.get("name", ""))
    complexity = int(func.get("complexity") or func.get("cyclomatic_complexity") or 0)
    return complexity >= _MIN_COMPLEXITY_FOR_LLM_REVIEW and not _STDLIB_NAME_PATTERNS.match(name)


def _function_key(name: str, address: str) -> str:
    return f"{name}@{address}"


# ---------------------------------------------------------------------------
# FLOSS (optional)
# ---------------------------------------------------------------------------

def find_floss_cli() -> Optional[str]:
    explicit = os.getenv("FLOSS_PATH")
    if explicit and Path(explicit).is_file():
        return explicit
    found = shutil.which("floss")
    if found:
        return found
    found_bin = find_tool_binary("floss.exe", "floss")
    if found_bin:
        return str(found_bin)
    return None


def run_floss(floss_path: str, target: Path) -> Dict[str, Any]:
    try:
        proc = subprocess.run([floss_path, "-j", "-q", str(target)], capture_output=True, text=True,
                              encoding="utf-8", errors="ignore", timeout=float(os.getenv("FLOSS_TIMEOUT", "300")))
        out = proc.stdout
        start = out.find("{")
        return json.loads(out[start:]) if start != -1 else {}
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return {}


def floss_to_artifacts(doc: Dict[str, Any], cap: int = 60) -> List[DecodedStringArtifact]:
    """FLOSS ResultDocument -> DecodedStringArtifact. Only the categories a
    plain strings pass cannot produce (stack / tight / decoded)."""
    strings = doc.get("strings", {}) if isinstance(doc, dict) else {}
    out: List[DecodedStringArtifact] = []
    for key, label in (("decoded_strings", "floss-decoded"), ("stack_strings", "floss-stack"), ("tight_strings", "floss-tight")):
        for item in strings.get(key, []) or []:
            if not isinstance(item, dict) or not item.get("string"):
                continue
            where = item.get("decoding_routine") or item.get("function") or item.get("address")
            out.append(DecodedStringArtifact(
                encoded="", decoded=str(item["string"])[:500], encoding=label,
                offset=hex(where) if isinstance(where, int) else (str(where) if where else None),
                looks_like=_classify_decoded_text(str(item["string"])),
            ))
            if len(out) >= cap:
                return out
    return out


_IOC_QUICK = (fc._URL_RE, fc._IPV4_RE, fc._DOMAIN_RE, fc._REG_RE, fc._WINPATH_RE, fc._WALLET_RE)


def _curate_strings(all_strings: List[str]) -> List[str]:
    picked, seen = [], set()
    for s in all_strings:
        s = s.strip()
        if len(s) < 6 or s in seen:
            continue
        if any(p.search(s) for p in _IOC_QUICK) or _INTERESTING_STRING_RE.search(s):
            seen.add(s)
            picked.append(s[:300])
            if len(picked) >= _MAX_INTERESTING_STRINGS:
                break
    return picked


def analyze_binary_strings(data: bytes, floss_doc: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Pure function: everything the string half of this agent produces for
    one binary (also unit-testable without any agent/LLM)."""
    ascii_strings = fc.extract_ascii_strings(data, min_len=6)
    unicode_strings = fc.extract_unicode_strings(data)
    static_from_floss = [s.get("string", "") for s in ((floss_doc or {}).get("strings", {}).get("static_strings") or [])[:20000]
                         if isinstance(s, dict)]
    pool = ascii_strings + unicode_strings + static_from_floss
    categorized = categorize_extracted_strings(pool)
    decoded = find_xor_encoded_strings(data) + decode_base64_candidates(categorized.get("obfuscated", []))
    if floss_doc:
        decoded += floss_to_artifacts(floss_doc)
    iocs = fc.extract_iocs(pool + [d.decoded for d in decoded])
    return {
        "string_count": len(pool),
        "interesting_strings": _curate_strings(pool),
        "decoded_strings": decoded,
        "iocs": iocs,
    }


def extract_builtin_pe_re_summary(data: bytes) -> Dict[str, Any]:
    """Built-in 100% offline PE structural reverse-engineering summary using
    pefile so Reverse Engineering still extracts entry-point anomalies, TLS
    callbacks, exported functions, and suspicious API clusters even when an
    external Ghidra MCP server is not connected."""
    out: Dict[str, Any] = {
        "engine": "builtin_pe_re",
        "entry_point_rva": None,
        "entry_point_section": None,
        "exports": [],
        "tls_callbacks": [],
        "rwx_sections": [],
        "api_clusters": {},
    }
    if not data or not data.startswith(b"MZ"):
        return out
    try:
        import pefile  # type: ignore
        pe = pefile.PE(data=data, fast_load=False)
    except Exception:
        return out

    try:
        ep = getattr(pe.OPTIONAL_HEADER, "AddressOfEntryPoint", 0) or 0
        out["entry_point_rva"] = hex(ep)
        for sec in getattr(pe, "sections", []) or []:
            sname = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace")
            va = sec.VirtualAddress
            vsize = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if va <= ep < va + vsize:
                out["entry_point_section"] = sname
            chars = sec.Characteristics
            # IMAGE_SCN_MEM_EXECUTE (0x20000000) | IMAGE_SCN_MEM_WRITE (0x80000000)
            if (chars & 0x20000000) and (chars & 0x80000000):
                out["rwx_sections"].append(sname)

        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
            for exp in (pe.DIRECTORY_ENTRY_EXPORT.symbols or [])[:40]:
                name = exp.name.decode("ascii", errors="replace") if exp.name else f"ord_{exp.ordinal}"
                out["exports"].append({"name": name, "rva": hex(exp.address)})

        if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
            tls_struct = getattr(pe.DIRECTORY_ENTRY_TLS, "struct", None)
            cb_va = getattr(tls_struct, "AddressOfCallBacks", 0) if tls_struct else 0
            if cb_va:
                out["tls_callbacks"].append(hex(cb_va))

        api_groups = {
            "injection": ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "ResumeThread"),
            "crypto": ("CryptEncrypt", "CryptDecrypt", "BCryptEncrypt", "BCryptDecrypt", "CryptAcquireContext"),
            "network_c2": ("InternetOpen", "InternetConnect", "HttpOpenRequest", "HttpSendRequest", "URLDownloadToFile", "WSAStartup", "connect", "WinHttpOpen"),
            "anti_debug": ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugString"),
            "persistence": ("RegSetValueEx", "CreateService", "OpenSCManager", "StartService"),
            "execution": ("CreateProcess", "ShellExecute", "WinExec", "LoadLibrary", "GetProcAddress"),
        }
        clusters: Dict[str, List[str]] = {}
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and pe.DIRECTORY_ENTRY_IMPORT:
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                for imp in (entry.imports or []):
                    if not imp.name:
                        continue
                    iname = imp.name.decode("ascii", errors="replace")
                    for grp, needles in api_groups.items():
                        if any(iname.startswith(n) for n in needles):
                            clusters.setdefault(grp, [])
                            if iname not in clusters[grp]:
                                clusters[grp].append(iname)
        out["api_clusters"] = clusters
    finally:
        try:
            pe.close()
        except Exception:
            pass
    return out


class ReverseEngineeringAndStringAnalyzerAgent(BaseHITLAgent):
    def __init__(self):
        super().__init__(agent_name=AGENT_NAME, system_prompt=REVERSE_ENGINEERING_SYSTEM_PROMPT)

    async def process_task(self, staging_root: Path,
                           targets: Optional[List[FileIntakeRecord]] = None,
                           static_reports: Optional[Dict[str, StaticAnalysisReport]] = None,
                           capabilities: Optional[Dict[str, List[MitreMapping]]] = None):
        staging_root = Path(staging_root)
        if targets is None:
            targets = fc.targets_for(fc.ensure_intake_manifest(staging_root), route="binary")
        static_reports = static_reports or {}
        capabilities = capabilities or {}
        targets = targets[:MAX_RE_BINARIES]
        if not targets:
            response = await self.submit_skipped("No binaries passed the triage gate for reverse engineering.")
            response.ai_analysis.update({"_function_findings": [], "_re_models": [], "_iocs_by_file": {}})
            return response

        ghidra_spec = mcp_client.get_ghidra_spec()
        ghidra_ok = mcp_client.is_configured(ghidra_spec)
        floss_cli = find_floss_cli()
        per_binary, function_index, models, iocs_by_file = [], {}, {}, {}

        for record in targets:
            data = fc.read_target_bytes(record)
            ghidra_result = await mcp_client.call_tool(ghidra_spec, "analyze_binary", {"path": record.staged_path}) if ghidra_ok else {}
            functions = ghidra_result.get("functions", []) if isinstance(ghidra_result, dict) else []
            high_priority = [f for f in functions if _is_high_priority(f)][:_MAX_FUNCTIONS_FOR_LLM_REVIEW]
            builtin_pe_re = await asyncio.to_thread(extract_builtin_pe_re_summary, data)
            floss_doc = await asyncio.to_thread(run_floss, floss_cli, Path(record.staged_path)) if floss_cli else None
            strings = await asyncio.to_thread(analyze_binary_strings, data, floss_doc)
            iocs_by_file[record.relative_path] = strings["iocs"].dict()

            review_functions = []
            for func in high_priority:
                # File-qualified: Ghidra default names (FUN_00401000) collide across variants.
                key = f"{record.relative_path}::" + _function_key(str(func.get("name", "?")), str(func.get("address", "?")))
                function_index[key] = {"relative_path": record.relative_path, "staged_path": record.staged_path, "function": func}
                review_functions.append({
                    "identifier": key,
                    "complexity": func.get("complexity") or func.get("cyclomatic_complexity"),
                    "decompiled_pseudocode": str(func.get("decompiled") or func.get("pseudocode") or "")[:6000],
                })

            static = static_reports.get(record.relative_path)
            caps = capabilities.get(record.relative_path, [])
            per_binary.append({
                "filepath": record.relative_path,
                "original_path": record.original_path,
                "detected_type": record.detected_type,
                "sha256": record.hashes.sha256,
                "static_status": static.status if static else None,
                "static_indicators": [f"{i.get('severity')}: {i.get('type')} - {i.get('detail')}" for i in (static.indicators if static else [])][:25],
                "suspicious_imports": static.suspicious_imports if static else {},
                "pe_metadata": {k: (static.pe_metadata or {}).get(k) for k in ("compile_time_utc", "subsystem", "is_dotnet", "version_info", "signature", "overlay")} if static else {},
                "capabilities": [f"{c.capability} [{c.technique_id or '-'}] ({c.source})" for c in caps][:40],
                "interesting_strings": strings["interesting_strings"],
                "decoded_strings": [d.dict() for d in strings["decoded_strings"][:40]],
                "iocs": strings["iocs"].dict(),
                "ghidra_project": ghidra_result.get("project") if isinstance(ghidra_result, dict) else None,
                "builtin_pe_re": builtin_pe_re,
                "functions_total": len(functions),
                "review_functions": review_functions,
            })
            models[record.relative_path] = ReverseEngineeringModel(
                filepath=record.relative_path,
                ghidra_project=ghidra_result.get("project") if isinstance(ghidra_result, dict) else None,
                functions_total=len(functions),
                decoded_strings=strings["decoded_strings"][:60],
                status="Clean", summary="",
            )

        deterministic_anomalies = []
        for entry in per_binary:
            pe_re = entry.get("builtin_pe_re") or {}
            if pe_re.get("tls_callbacks"):
                deterministic_anomalies.append(fc.make_anomaly(
                    entry["filepath"], "PE TLS Callback Detected", "Medium",
                    f"Binary defines TLS callback(s) at {', '.join(pe_re['tls_callbacks'])} -- executes before main() entry point (common anti-debug/packer technique).",
                    "Inspect the TLS callback routine before trusting standard entry-point analysis.",
                ))
            if pe_re.get("rwx_sections"):
                deterministic_anomalies.append(fc.make_anomaly(
                    entry["filepath"], "Writable + Executable (RWX) PE Section", "High",
                    f"PE section(s) {', '.join(pe_re['rwx_sections'])} have both WRITE and EXECUTE flags (self-modifying/packed code indicator).",
                    "Treat as packed or self-decrypting binary; review FLOSS decoded strings and CAPA capabilities.",
                ))
            interesting_decodes = [d for d in entry["decoded_strings"] if d.get("looks_like") in ("config-blob", "URL", "IP address", "embedded PE header")]
            for d in interesting_decodes[:10]:
                deterministic_anomalies.append(fc.make_anomaly(
                    entry["filepath"], f"Decoded String ({d['looks_like']})",
                    "High" if d["looks_like"] in ("config-blob", "embedded PE header") else ("Low" if d["looks_like"] == "IP address" else "Medium"),  # random bytes XOR to IP-like text easily
                    f"{d['encoding']} at {d.get('offset') or '?'} decodes to: {d['decoded'][:200]}",
                    "Deterministic decode -- treat as a confirmed hidden string; pivot on any host/IP it contains.",
                ))
        re_engine_note = (
            f"{len(function_index)} function(s) decompiled via Ghidra MCP"
            if ghidra_ok else
            "Built-in Offline PE Reverse Engineering active (optional Ghidra MCP not connected)"
        )
        deterministic = {
            "agent_name": self.agent_name,
            "status": "Suspicious" if deterministic_anomalies else "Clean",
            "anomalies_found": deterministic_anomalies,
            "summary": (f"{len(per_binary)} binar{'y' if len(per_binary) == 1 else 'ies'} reversed; "
                        f"{re_engine_note}; FLOSS {'on' if floss_cli else 'not installed'}."),
        }
        payload = self._truncate_payload(json.dumps({
            "deterministic_findings": deterministic_anomalies,
            "binaries": per_binary,
        }, default=str))
        response = await self.run_hybrid_with_hitl(
            parsed_tool_data={"staging_root": str(staging_root), "binaries": per_binary},
            deterministic_analysis=deterministic, llm_payload=payload,
        )

        findings: List[DecompiledFunctionFinding] = []
        rename_targets: List[tuple] = []
        file_key_map: Dict[str, str] = {}
        for anomaly in response.ai_analysis.get("anomalies_found", []):
            if not isinstance(anomaly, dict):
                continue
            key = str(anomaly.get("filepath", ""))
            indexed = function_index.get(key)
            if not indexed and key:
                norm_key = key.replace("\\", "/").lower()
                for fk, fval in function_index.items():
                    if fk.replace("\\", "/").lower() == norm_key:
                        indexed = fval
                        break
            if not indexed and "::" not in key:
                # LLM dropped the file prefix -- accept only if unambiguous.
                matches = [k for k in function_index if k.endswith("::" + key)]
                indexed = function_index[matches[0]] if len(matches) == 1 else None
            if not indexed:
                continue
            file_key_map[key] = indexed["relative_path"]
            func = indexed["function"]
            justification = str(anomaly.get("justification") or "")
            crypto_match = re.search(r"\b(AES(?:-\d{3})?(?:-[A-Z]{3})?|RC4|ChaCha20|Salsa20|DES|3DES|Blowfish|RSA|Custom XOR|XOR)\b", justification, re.IGNORECASE)
            rename_match = re.search(r"[Ss]uggested rename:\s*([A-Za-z0-9_]+)", justification)
            finding = DecompiledFunctionFinding(
                function_name=str(func.get("name", "?")),
                address=str(func.get("address", "?")),
                cyclomatic_complexity=int(func.get("complexity") or func.get("cyclomatic_complexity") or 0),
                is_high_priority=True,
                priority_reason="Complexity >= threshold and not a recognized stdlib/CRT name",
                intent_summary=justification,
                crypto_algorithm_identified=crypto_match.group(1) if crypto_match else None,
                suggested_rename=rename_match.group(1) if rename_match else None,
                anti_analysis_technique=anomaly.get("anomaly_type") if "anti" in str(anomaly.get("anomaly_type", "")).lower() else None,
            )
            findings.append(finding)
            rename_targets.append((finding, indexed))
            model = models.get(indexed["relative_path"])
            if model is not None:
                model.high_priority_functions.append(finding)

        for rel, model in models.items():
            model.functions_analyzed_by_llm = len(model.high_priority_functions)
            file_anoms = [a for a in response.ai_analysis.get("anomalies_found", [])
                          if isinstance(a, dict) and (a.get("filepath") == rel or file_key_map.get(a.get("filepath")) == rel)]
            sevs = [a.get("severity") for a in file_anoms]
            model.status = "Critical" if "Critical" in sevs else ("Suspicious" if any(s in ("High", "Medium") for s in sevs) else "Clean")
            intent = next((a for a in file_anoms if "assessed intent" in str(a.get("anomaly_type", "")).lower()), None)
            model.summary = str(intent.get("justification") or "") if intent else ""

        response.ai_analysis["_function_findings"] = [f.dict() for f in findings]
        response.ai_analysis["_re_models"] = [m.dict() for m in models.values()]
        response.ai_analysis["_iocs_by_file"] = iocs_by_file
        response.ai_analysis["_file_key_map"] = file_key_map
        if ghidra_ok and os.environ.get("IAI_GHIDRA_AUTO_RENAME") == "1":
            await self._submit_renames_to_ghidra(rename_targets)
        return response

    async def _submit_renames_to_ghidra(self, rename_targets: List[tuple]) -> None:
        """Pushes each LLM-suggested rename back into the live Ghidra project
        (MCP 'rename_function') -- only after HITL approval, only when a
        Ghidra MCP server is configured. Degrades to a logged WARN."""
        try:
            from bridge.hitl_bridge import bridge
        except Exception:
            bridge = None
        for f, indexed in rename_targets:
            if not f.suggested_rename:
                continue
            result = await mcp_client.call_tool(mcp_client.get_ghidra_spec(), "rename_function", {
                "path": indexed["staged_path"], "address": f.address,
                "old_name": f.function_name, "new_name": f.suggested_rename,
            })
            if result == {}:
                # mcp_client.call_tool returns {} on ANY failure, and each call
                # spawns a fresh Ghidra MCP process with no memory of the
                # previously analysed binary -- surface this instead of
                # letting the rename fail invisibly.
                warning = (f"Ghidra MCP rename may have failed silently (no persistent session) "
                           f"-- functionName: {f.function_name}@{f.address} -> {f.suggested_rename}")
                if bridge is not None:
                    bridge.log_event(AGENT_NAME, warning, level="WARN")
                else:
                    print(f"[{AGENT_NAME}][WARN] {warning}")
            if bridge is not None:
                bridge.log_event(
                    AGENT_NAME,
                    (f"Renamed {f.function_name}@{f.address} -> {f.suggested_rename} in the live Ghidra project." if result else
                     f"Rename {f.function_name}@{f.address} -> {f.suggested_rename} NOT applied (no 'rename_function' tool) -- apply manually."),
                    level="INFO" if result else "WARN",
                )


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    root = locate_staging_directory(explicit_path=explicit_path)
    asyncio.run(ReverseEngineeringAndStringAnalyzerAgent().process_task(root))
