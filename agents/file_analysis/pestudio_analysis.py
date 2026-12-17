"""
PE/ELF Static Triage -- Pure Automation (zero LLM tokens).

Child of the Binary Analysis Sub-Master. Consumes the File Intake
Classifier's `binary` route (PE/ELF identified by magic bytes, deduplicated)
and produces one fully-typed StaticAnalysisReport per binary. It is "PeStudio
in code": the same questions an analyst answers in the first five minutes
with PeStudio / Detect-It-Easy / pefile, answered deterministically:

  * Hashes: md5/sha1/sha256, ssdeep/TLSH (optional), imphash (from our own
    import-table walk -- no pefile dependency), Rich-header hash, ELF typehash
  * Sections: per-section entropy, packer section names, RWX sections
  * Entry point: which section, writable EP, EP in last section, EP outside
    any section (classic packer/loader tells)
  * Imports: suspicious-API categories, the full remote-injection triad,
    minimal-import-table + dynamic resolution (packed/loader)
  * Rich header: decoded toolchain entries + checksum validation (a forged
    Rich header -- the Olympic Destroyer false-flag trick -- fails it)
  * Overlay: size/entropy/embedded PE or archive after the last section,
    excluding the Authenticode blob
  * TLS callbacks (code that runs before the entry point -- anti-debug)
  * Resources: embedded PE / high-entropy blobs; VERSIONINFO strings
    (OriginalFilename vs on-disk name, "Microsoft" claims vs. signature)
  * .NET (CLR header), native drivers, ASLR/DEP flags
  * Authenticode status via PowerShell Get-AuthenticodeSignature (bounded)

Capability mapping (CAPA) and YARA are separate agents now
(capability_mapper.py, yara_scanner.py) so each can fail/skip independently.

pefile is used opportunistically (if installed) only to cross-check the
imphash/Rich hash and validate the optional-header checksum; every check
above works without it.
"""
import asyncio
import hashlib
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.base_agent import BaseHITLAgent
from core.models import FileHashSet, FileIntakeRecord, StaticAnalysisReport
from core.utils import locate_staging_directory
from agents.windows_forensics.execution_artifacts_common import KNOWN_SYSTEM_BINARIES
from . import file_common as fc

AGENT_NAME = "PeStudio_Static_Triage_Analyzer"
MAX_BINARIES = 60
MAX_SIGNATURE_CHECKS = 25

_DATA_DIRECTORY_NAMES = [
    "export", "import", "resource", "exception", "security", "basereloc", "debug", "architecture",
    "globalptr", "tls", "load_config", "bound_import", "iat", "delay_import", "clr", "reserved",
]
_SUBSYSTEMS = {1: "Native (driver)", 2: "Windows GUI", 3: "Windows CUI", 9: "Windows CE GUI", 10: "EFI application",
               11: "EFI boot driver", 12: "EFI runtime driver", 14: "Xbox", 16: "Boot application"}
_MACHINES = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0xAA64: "ARM64", 0x200: "IA64"}
_DUAL_USE_ORIGINAL_NAMES = {
    "psexec.exe", "psexesvc.exe", "procdump.exe", "procdump64.exe", "mimikatz.exe", "nc.exe", "ncat.exe",
    "rclone.exe", "plink.exe", "adfind.exe", "7za.exe", "anydesk.exe", "nircmd.exe", "advanced_ip_scanner.exe",
    "netscan.exe", "megasync.exe", "ngrok.exe", "chisel.exe", "wmiexec.exe", "rubeus.exe", "sharphound.exe",
}

_SUSPICIOUS_API_CATEGORIES = {
    "process_injection": [
        "VirtualAllocEx", "VirtualProtectEx", "WriteProcessMemory",
        "ReadProcessMemory", "CreateRemoteThread", "OpenProcess",
        "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext",
        "ResumeThread", "NtCreateThreadEx", "RtlCreateUserThread",
    ],
    "anti_debug_evasion": [
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess", "NtSetInformationThread",
        "OutputDebugString", "GetTickCount", "QueryPerformanceCounter",
        "ZwQuerySystemInformation", "NtClose", "NtRaiseHardError",
        "SetUnhandledExceptionFilter", "RaiseException",
    ],
    "persistence": [
        "RegSetValueEx", "RegCreateKeyEx", "RegOpenKeyEx",
        "SHGetSpecialFolderLocation", "SHGetFolderPath", "SHSetValue",
        "CreateService", "StartService", "OpenSCManager",
        "ChangeServiceConfig", "DeleteService",
    ],
    "code_execution": [
        "WinExec", "CreateProcess", "CreateProcessAsUser",
        "ShellExecute", "ShellExecuteEx", "NtCreateProcess",
        "system", "popen", "_wsystem",
    ],
    "network_communication": [
        "socket", "connect", "send", "recv", "WSASocket",
        "WSASocket", "WSAConnect", "WSASend", "WSARecv",
        "gethostbyname", "getaddrinfo", "WSAStartup",
        "InternetOpen", "InternetConnect", "HttpOpenRequest",
        "HttpSendRequest", "InternetReadFile", "InternetWriteFile",
        "URLDownloadToFile", "URLDownloadToCacheFile",
        "WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest",
        "WinHttpSendRequest", "WinHttpReceiveResponse", "WinHttpReadData",
        "FtpGetFile", "FtpPutFile",
    ],
    "cryptography": [
        "CryptEncrypt", "CryptDecrypt", "CryptGenKey", "CryptDeriveKey",
        "CryptAcquireContext", "CryptReleaseContext", "CryptDestroyKey",
        "BCryptEncrypt", "BCryptDecrypt", "BCryptGenerateSymmetricKey",
        "BCryptOpenAlgorithmProvider", "BCryptCloseAlgorithmProvider",
        "BCryptSetProperty", "BCryptImportKey",
    ],
    "keylogging_capture": [
        "GetAsyncKeyState", "GetKeyState", "GetForegroundWindow",
        "GetWindowText", "GetWindowTextLength", "GetClipboardData",
        "SetClipboardData", "RegisterClipboardFormat",
    ],
    "dynamic_resolution": [
        "GetProcAddress", "LoadLibraryA", "LoadLibraryW",
        "LoadLibraryExA", "LoadLibraryExW", "LdrLoadDll",
        "LdrGetProcedureAddress", "GetModuleHandleA", "GetModuleHandleW",
    ],
    "injection_support": [
        "SetWindowsHookEx", "SetWinEventHook",
        "ZwWriteVirtualMemory", "ZwReadVirtualMemory",
        "ZwProtectVirtualMemory", "ZwAllocateVirtualMemory",
        "MapViewOfFile", "CreateFileMapping",
    ],
}

_SUSPICIOUS_SECTION_NAMES = {
    "UPX0", "UPX1", "UPX2", ".upx", ".packed",
    ".aspack", ".adata", ".MPR1", ".MPR2",
    ".petext", ".nsp0", ".nsp1", ".nsp2",
    ".pec0", ".pec1", ".pec2",
    ".boot", ".themida", ".vmp0", ".vmp1", ".vmp2",
    ".enigma", ".confused", ".ccg",
}

_RARE_SECTION_NAMES = {
    ".explik", ".txt", ".data2", ".mackt",
    ".ops", ".orpc", ".PEGABO0", ".PEGABO1", ".PEGABO2",
    ".prtext", ".rtext", ".s1", ".s2", ".s7",
    ".tsr", ".texti", ".udata", ".vmp",
    ".winap", ".y0", ".y1", ".y2", ".y3", ".y4",
    ".y5", ".y6", ".y7", ".y8", ".y9",
}

_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_READ = 0x40000000
_IMAGE_SCN_MEM_WRITE = 0x80000000


def _read_u16(data: bytes, offset: int) -> int:
    return struct.unpack("<H", data[offset:offset+2])[0]

def _read_u32(data: bytes, offset: int) -> int:
    return struct.unpack("<I", data[offset:offset+4])[0]

def _read_u64(data: bytes, offset: int) -> int:
    return struct.unpack("<Q", data[offset:offset+8])[0]

def _read_null_terminated_string(data: bytes, offset: int, max_len: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = offset
    while end < len(data) and end - offset < max_len and data[end] != 0:
        end += 1
    return data[offset:end].decode("utf-8", errors="replace")

def _rva_to_offset(rva: int, sections: List[Dict]) -> Optional[int]:
    for sec in sections:
        sec_va = sec["virtual_address"]
        sec_size = sec["virtual_size"]
        sec_raw = sec["pointer_to_raw_data"]
        if sec_va <= rva < sec_va + sec_size:
            return rva - sec_va + sec_raw
    return None

def _calculate_shannon_entropy(chunk: bytes) -> float:
    # Single-pass Counter-based implementation (was 256 full scans per section).
    return fc.shannon_entropy(chunk)

def _parse_pe(data: bytes) -> Optional[Dict]:
    if len(data) < 64:
        return None
    if data[0:2] != b"MZ":
        return None
    pe_offset = _read_u32(data, 0x3C)
    if pe_offset + 4 > len(data):
        return None
    if data[pe_offset:pe_offset+4] != b"PE\x00\x00":
        return None
    result: Dict[str, Any] = {}
    nh_offset = pe_offset + 4
    if nh_offset + 20 > len(data):
        return None
    result["machine"] = _read_u16(data, nh_offset)
    result["number_of_sections"] = _read_u16(data, nh_offset + 2)
    result["time_date_stamp"] = _read_u32(data, nh_offset + 4)
    result["size_of_optional_header"] = _read_u16(data, nh_offset + 16)
    result["characteristics"] = _read_u16(data, nh_offset + 18)
    num_sections = result["number_of_sections"]
    opt_header_size = result["size_of_optional_header"]
    oh_offset = nh_offset + 20
    if oh_offset + 2 > len(data):
        return None
    magic = _read_u16(data, oh_offset)
    result["pe_type"] = "PE32" if magic == 0x10B else "PE32+" if magic == 0x20B else "UNKNOWN"
    result["pe_offset"] = pe_offset
    if oh_offset + 72 <= len(data):
        result["address_of_entry_point"] = _read_u32(data, oh_offset + 16)
        result["image_base"] = _read_u32(data, oh_offset + 28) if magic == 0x10B else _read_u64(data, oh_offset + 24)
        result["checksum"] = _read_u32(data, oh_offset + 64)
        result["subsystem"] = _read_u16(data, oh_offset + 68)
        result["dll_characteristics"] = _read_u16(data, oh_offset + 70)
    dd_offset = oh_offset + (96 if magic == 0x10B else 112)
    result["data_directories"] = {}
    for idx, dd_name in enumerate(_DATA_DIRECTORY_NAMES):
        off = dd_offset + idx * 8
        if off + 8 > len(data) or off + 8 > oh_offset + opt_header_size:
            break
        result["data_directories"][dd_name] = {"rva": _read_u32(data, off), "size": _read_u32(data, off + 4)}
    sec_table_offset = oh_offset + opt_header_size
    sections = []
    seen_entropy_ranges: Dict[Tuple[int, int], float] = {}
    entropy_bytes_left = 50_000_000
    for i in range(min(num_sections, 96)):
        sec_off = sec_table_offset + i * 40
        if sec_off + 40 > len(data):
            break
        raw_name = data[sec_off:sec_off+8]
        sec_name = raw_name.rstrip(b"\x00").decode("utf-8", errors="replace")
        section = {
            "index": i,
            "name": sec_name if sec_name else f"[unnamed_{i}]",
            "virtual_size": _read_u32(data, sec_off + 8),
            "virtual_address": _read_u32(data, sec_off + 12),
            "size_of_raw_data": _read_u32(data, sec_off + 16),
            "pointer_to_raw_data": _read_u32(data, sec_off + 20),
            "characteristics": _read_u32(data, sec_off + 36),
        }
        raw_off = section["pointer_to_raw_data"]
        raw_size = section["size_of_raw_data"]
        if raw_off > 0 and raw_size > 0 and raw_off + raw_size <= len(data):
            rng = (raw_off, raw_size)
            if rng in seen_entropy_ranges:
                section["entropy"] = seen_entropy_ranges[rng]
            elif entropy_bytes_left > 0:
                scan_len = min(raw_size, 10_000_000, entropy_bytes_left)
                ent = _calculate_shannon_entropy(data[raw_off:raw_off + scan_len])
                entropy_bytes_left -= scan_len
                seen_entropy_ranges[rng] = ent
                section["entropy"] = ent
            else:
                section["entropy"] = 0.0
        else:
            section["entropy"] = 0.0
        sections.append(section)
    result["sections"] = sections
    imports = []
    imp_dir = result["data_directories"].get("import", {})
    imp_rva = imp_dir.get("rva", 0)
    imp_size = imp_dir.get("size", 0)
    if imp_rva and imp_size and sections:
        imp_offset = _rva_to_offset(imp_rva, sections)
        if imp_offset is not None and imp_offset >= 0:
            descriptor_size = 20
            desc_offset = imp_offset
            desc_count = 0
            while desc_count < 256 and desc_offset + descriptor_size <= len(data):
                desc_count += 1
                original_first_thunk = _read_u32(data, desc_offset)
                time_date_stamp = _read_u32(data, desc_offset + 4)
                forwarder_chain = _read_u32(data, desc_offset + 8)
                name_rva = _read_u32(data, desc_offset + 12)
                first_thunk = _read_u32(data, desc_offset + 16)
                if original_first_thunk == 0 and name_rva == 0:
                    break
                orig_offset = _rva_to_offset(original_first_thunk, sections) if original_first_thunk else _rva_to_offset(first_thunk, sections)
                name_offset = _rva_to_offset(name_rva, sections) if name_rva else None
                dll_name = _read_null_terminated_string(data, name_offset) if name_offset is not None else "UNKNOWN"
                imports_apis = []
                if orig_offset is not None and orig_offset >= 0:
                    is_64bit = result["pe_type"] == "PE32+"
                    thunk_size = 8 if is_64bit else 4
                    thunk_offset = orig_offset
                    thunk_count = 0
                    while thunk_count < 4096 and thunk_offset + thunk_size <= len(data):
                        thunk_count += 1
                        if is_64bit:
                            thunk_val = _read_u64(data, thunk_offset)
                            thunk_offset += 8
                        else:
                            thunk_val = _read_u32(data, thunk_offset)
                            thunk_offset += 4
                        if thunk_val == 0:
                            break
                        if thunk_val & (1 << 63 if is_64bit else 1 << 31):
                            ordinal = thunk_val & 0xFFFF  # PE spec: ordinal is the low 16 bits (PE32 and PE32+)
                            imports_apis.append(f"ORDINAL_{ordinal}")
                        else:
                            import_name_offset = _rva_to_offset(thunk_val, sections)
                            if import_name_offset is not None and import_name_offset + 2 <= len(data):
                                hint = _read_u16(data, import_name_offset)
                                api_name = _read_null_terminated_string(data, import_name_offset + 2)
                                imports_apis.append(api_name)
                dll_norm = dll_name.lower()
                for ext in (".dll", ".sys", ".ocx"):
                    if dll_norm.endswith(ext):
                        dll_norm = dll_norm[:-len(ext)]
                        break
                imports.append({
                    "dll_name": dll_norm,
                    "imports": imports_apis,
                    "count": len(imports_apis),
                })
                desc_offset += descriptor_size
    result["imports"] = imports
    exports = []
    exp_dir = result["data_directories"].get("export", {})
    exp_rva = exp_dir.get("rva", 0)
    exp_size = exp_dir.get("size", 0)
    if exp_rva and exp_size and sections:
        exp_offset = _rva_to_offset(exp_rva, sections)
        if exp_offset is not None and exp_offset >= 0 and exp_offset + 40 <= len(data):
            export_base = _read_u32(data, exp_offset + 16)
            num_functions = _read_u32(data, exp_offset + 20)
            num_names = _read_u32(data, exp_offset + 24)
            addr_of_funcs = _read_u32(data, exp_offset + 28)
            addr_of_names = _read_u32(data, exp_offset + 32)
            addr_of_ordinals = _read_u32(data, exp_offset + 36)
            names_offset = _rva_to_offset(addr_of_names, sections)
            ordinals_offset = _rva_to_offset(addr_of_ordinals, sections)
            funcs_offset = _rva_to_offset(addr_of_funcs, sections)
            if (names_offset is not None and names_offset >= 0
                    and ordinals_offset is not None and ordinals_offset >= 0
                    and funcs_offset is not None and funcs_offset >= 0):
                for i in range(min(num_names, 256)):
                    if names_offset + i * 4 + 4 > len(data) or ordinals_offset + i * 2 + 2 > len(data):
                        break
                    name_rva = _read_u32(data, names_offset + i * 4)
                    ordinal = _read_u16(data, ordinals_offset + i * 2)
                    name_off = _rva_to_offset(name_rva, sections)
                    if name_off is not None and name_off < len(data):
                        func_name = _read_null_terminated_string(data, name_off)
                        exports.append({"name": func_name, "ordinal": ordinal + export_base})
    result["exports"] = exports
    return result

def _analyze_timestamp(timestamp: int) -> Dict:
    import datetime
    if timestamp == 0:
        return {"suspicious": True, "reason": "Timestamp is zero (not set / deliberately cleared)"}
    if timestamp == 0xFFFFFFFF:
        return {"suspicious": True, "reason": "Timestamp is 0xFFFFFFFF (deliberately invalid)"}
    try:
        dt = datetime.datetime.utcfromtimestamp(timestamp)
        now = datetime.datetime.utcnow()
        if dt > now:
            return {"suspicious": True, "reason": f"Timestamp is in the future: {dt.isoformat()}"}
        if dt.year < 2000:
            return {"suspicious": True, "reason": f"Timestamp is unusually old: {dt.isoformat()}"}
        return {"suspicious": False, "reason": f"Normal compilation timestamp: {dt.isoformat()}"}
    except Exception:
        return {"suspicious": False, "reason": "Could not parse timestamp"}

def _base_api(name: str) -> str:
    """'kernel32.CreateProcessW' -> 'createprocess'. Strips the ANSI/Wide
    suffix only when it is a real suffix (CamelCase 'A'/'W' after a
    lowercase letter), so 'GetForegroundWindow' keeps its trailing 'w'."""
    api = name.split(".")[-1]
    if len(api) > 2 and api[-1] in "AW" and api[-2].islower():
        api = api[:-1]
    return api.lower()


_API_CATEGORY_INDEX: Dict[str, List[str]] = {}
for _cat, _apis in _SUSPICIOUS_API_CATEGORIES.items():
    for _api in _apis:
        _API_CATEGORY_INDEX.setdefault(_base_api(_api), [])
        if _cat not in _API_CATEGORY_INDEX[_base_api(_api)]:
            _API_CATEGORY_INDEX[_base_api(_api)].append(_cat)


def _categorize_api(api_name: str) -> List[str]:
    # Matches CreateProcess, CreateProcessA and CreateProcessW alike (the old
    # exact-name comparison silently missed every A/W-suffixed import).
    return list(_API_CATEGORY_INDEX.get(_base_api(api_name), []))

def _analyze_sections(sections: List[Dict]) -> List[Dict]:
    findings = []
    for sec in sections:
        name = sec["name"]
        if name.lower() in {s.lower() for s in _SUSPICIOUS_SECTION_NAMES}:
            findings.append({"section": name, "type": "known_packer_section", "severity": "High",
                             "detail": f"Section name '{name}' matches known packer/crypter pattern."})
        elif name.lower() in {s.lower() for s in _RARE_SECTION_NAMES}:
            findings.append({"section": name, "type": "rare_section_name", "severity": "Medium",
                             "detail": f"Section name '{name}' is rarely seen in legitimate software."})
        chars = sec.get("characteristics", 0)
        is_exec = bool(chars & _IMAGE_SCN_MEM_EXECUTE)
        is_write = bool(chars & _IMAGE_SCN_MEM_WRITE)
        if is_exec and is_write:
            findings.append({"section": name, "type": "writable_executable_section", "severity": "High",
                             "detail": f"Section '{name}' is both writable and executable (flags: 0x{chars:08X})."})
        entropy = sec.get("entropy", 0)
        if name.lower() == ".rsrc" and entropy > 7.0:
            findings.append({"section": name, "type": "compressed_resources", "severity": "Low",
                             "detail": f"Resource section entropy {entropy:.2f} (often just compressed icons/images)."})
        elif entropy > 7.5:
            findings.append({"section": name, "type": "high_entropy_section", "severity": "High",
                             "detail": f"Section '{name}' has entropy {entropy:.2f} (packed/encrypted)."})
        elif entropy > 7.0:
            findings.append({"section": name, "type": "elevated_entropy_section", "severity": "Medium",
                             "detail": f"Section '{name}' has entropy {entropy:.2f} (possibly compressed/obfuscated)."})
        if sec.get("virtual_size", 0) == 0:
            findings.append({"section": name, "type": "zero_virtual_size", "severity": "Low",
                             "detail": f"Section '{name}' has virtual size of 0 bytes."})
    return findings

def _analyze_imports(imports: List[Dict]) -> Dict:
    categorized: Dict[str, List[Dict]] = {}
    total_suspicious = 0
    dll_list = []
    for imp in imports:
        dll_name = imp["dll_name"]
        if dll_name not in dll_list:
            dll_list.append(dll_name)
        for api in imp["imports"]:
            cats = _categorize_api(api)
            if cats:
                total_suspicious += 1
                for cat in cats:
                    if cat not in categorized:
                        categorized[cat] = []
                    categorized[cat].append(f"{dll_name}.{api}")
    return {
        "dlls_count": len(dll_list),
        "dlls": sorted(dll_list),
        "import_count": sum(imp["count"] for imp in imports),
        "total_suspicious_apis": total_suspicious,
        "suspicious_by_category": categorized,
        "notable_dlls": {
            "has_ws2_32": "ws2_32" in dll_list or "wsock32" in dll_list,
            "has_winhttp": "winhttp" in dll_list,
            "has_wininet": "wininet" in dll_list,
            "has_crypt32": "crypt32" in dll_list or "bcrypt" in dll_list,
            "has_urlmon": "urlmon" in dll_list,
        },
    }

def _analyze_exports(exports: List[Dict]) -> Dict:
    return {"export_count": len(exports), "sample": [e["name"] for e in exports[:20]], "truncated": len(exports) > 20}

def _generate_indicators(pe_data: Dict, section_findings: List[Dict], import_analysis: Dict) -> List[Dict]:
    indicators = []
    indicator_set = set()

    def add_indicator(ind_type: str, severity: str, detail: str):
        key = f"{ind_type}:{detail}"
        if key not in indicator_set:
            indicator_set.add(key)
            indicators.append({"type": ind_type, "severity": severity, "detail": detail})

    for f in section_findings:
        add_indicator(f["type"], f["severity"], f["detail"])

    # Generic API counts are weak evidence (plenty of legitimate software
    # imports CreateProcess/RegSetValueEx/GetProcAddress), so they stay Low/
    # Medium; only specific high-signal API *combinations* rate High.
    by_cat = import_analysis["suspicious_by_category"]
    injection = {_base_api(a) for a in by_cat.get("process_injection", [])}
    if {"virtualallocex", "writeprocessmemory"} <= injection and injection & {
            "createremotethread", "ntcreatethreadex", "queueuserapc", "setthreadcontext", "rtlcreateuserthread"}:
        add_indicator("process_injection_api_set", "High",
                      "Imports the remote-injection triad (allocate + write + execute in another process) -- T1055.")
    if {"ntunmapviewofsection", "setthreadcontext", "resumethread"} <= injection:
        add_indicator("process_hollowing_api_set", "High",
                      "Imports NtUnmapViewOfSection + SetThreadContext + ResumeThread -- process hollowing pattern (T1055.012).")
    keylog = {_base_api(a) for a in by_cat.get("keylogging_capture", [])}
    if ("getasynckeystate" in keylog or any("setwindowshookex" in a.lower() for a in by_cat.get("injection_support", []))) and \
            keylog & {"getforegroundwindow", "getwindowtext"}:
        add_indicator("keylogger_api_set", "Medium",
                      "Key-state/hook APIs combined with foreground-window title capture -- keylogger pattern (T1056.001).")
    high_signal = [c for c in ("process_injection", "keylogging_capture", "anti_debug_evasion", "injection_support") if c in by_cat]
    if import_analysis["total_suspicious_apis"] >= 15 and len(high_signal) >= 2:
        add_indicator("heavy_suspicious_imports", "Low",
                      f"Binary imports {import_analysis['total_suspicious_apis']} suspicious APIs across high-signal categories: {', '.join(high_signal)}.")
    elif import_analysis["total_suspicious_apis"] > 0:
        add_indicator("suspicious_imports", "Low",
                      f"Binary imports {import_analysis['total_suspicious_apis']} sensitive APIs in: {', '.join(by_cat.keys())}.")

    notable = import_analysis.get("notable_dlls", {})
    if notable.get("has_ws2_32") and notable.get("has_winhttp"):
        add_indicator("network_capable", "Low",
                       "Binary imports both socket (ws2_32) and HTTP (winhttp/WinINet) libraries.")
    if notable.get("has_crypt32"):
        add_indicator("crypto_capable", "Low",
                       "Binary imports cryptography libraries (crypt32/BCrypt).")

    rwx_sections = [f for f in section_findings if f["type"] == "writable_executable_section"]
    if rwx_sections:
        add_indicator("rwx_sections_present", "Critical",
                       f"Binary has {len(rwx_sections)} RWX sections -- shellcode injection or packed code.")

    high_entropy = [f for f in section_findings if f["type"] == "high_entropy_section"]
    if high_entropy:
        add_indicator("packing_detected", "High",
                       f"Binary has {len(high_entropy)} high-entropy sections -- packed or encrypted.")

    ts = pe_data.get("time_date_stamp", 0)
    ts_analysis = _analyze_timestamp(ts)
    if ts_analysis.get("suspicious"):
        add_indicator("suspicious_timestamp", "Low", ts_analysis["reason"] + " (reproducible builds use hashed timestamps -- weak signal on its own)")

    return indicators

def compute_imphash(imports: List[Dict]) -> Optional[str]:
    """PE import hash: md5 of 'dllname.apiname,dllname.apiname,...' (DLL
    names lowercased with extension stripped, ordinal imports as 'ordN'),
    in declared order -- the same algorithm pefile/VirusTotal's imphash uses,
    computed here directly from the import table _parse_pe() already walked
    (no pefile dependency needed)."""
    if not imports:
        return None
    parts = []
    for imp in imports:
        # Lowercase *before* stripping the extension (pefile strips
        # .dll/.sys/.ocx case-insensitively; _parse_pe's .replace(".dll")
        # misses "KERNEL32.DLL").
        dll = imp.get("dll_name", "").lower()
        stem, dot, ext = dll.rpartition(".")
        if dot and ext in ("dll", "sys", "ocx"):
            dll = stem
        for api in imp.get("imports", []):
            if api.startswith("ORDINAL_"):
                parts.append(f"{dll}.ord{api.split('_', 1)[1]}")
            else:
                parts.append(f"{dll}.{api.lower()}")
    if not parts:
        return None
    return hashlib.md5(",".join(parts).encode("utf-8")).hexdigest()


def compute_ssdeep(fpath: Path) -> Optional[str]:
    """Fuzzy hash for near-duplicate/variant matching against known-malware
    corpora. Best-effort: the `ssdeep` package needs the native libfuzzy
    library, which isn't available in every environment -- absence degrades
    to None rather than failing the whole triage."""
    try:
        import ssdeep
        return ssdeep.hash_from_file(str(fpath))
    except Exception:
        return None


_ELF_CLASS = {1: 32, 2: 64}
_ELF_MACHINE = {0x03: "x86", 0x28: "ARM", 0x3E: "x86-64", 0xB7: "AArch64"}


def _parse_elf(data: bytes) -> Optional[Dict]:
    """Lightweight ELF parser: header, section table, and the dynamic symbol
    table (.dynsym/.dynstr) for the "shape of imports" typehash and a basic
    import/needed-library listing. Deliberately not a full relocation/PLT
    resolver -- this is triage depth, matching the PE path's ambition level,
    not a disassembler."""
    if len(data) < 64 or data[0:4] != b"\x7fELF":
        return None
    ei_class = data[4]
    ei_data = data[5]  # 1 = little-endian, 2 = big-endian
    if ei_class not in _ELF_CLASS or ei_data != 1:
        return None
    is64 = ei_class == 2
    endian = "<"

    def u16(off): return struct.unpack(endian + "H", data[off:off + 2])[0]
    def u32(off): return struct.unpack(endian + "I", data[off:off + 4])[0]
    def u64(off): return struct.unpack(endian + "Q", data[off:off + 8])[0]
    def addr(off): return u64(off) if is64 else u32(off)

    e_type = u16(16)
    e_machine = u16(18)
    e_shoff = addr(0x28) if is64 else addr(0x20)
    e_shentsize = u16(0x3A if is64 else 0x2E)
    e_shnum = u16(0x3C if is64 else 0x30)
    e_shstrndx = u16(0x3E if is64 else 0x32)

    result: Dict[str, Any] = {
        "elf_class": _ELF_CLASS[ei_class], "machine": _ELF_MACHINE.get(e_machine, hex(e_machine)),
        "elf_type": {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}.get(e_type, str(e_type)),
    }

    sections = []
    min_shentsize = 64 if is64 else 40
    if e_shentsize >= min_shentsize:
        for i in range(min(e_shnum, 96)):
            off = e_shoff + i * e_shentsize
            if off + min_shentsize > len(data):
                break
            if is64:
                sh_name = u32(off)
                sh_type = u32(off + 4)
                sh_offset = u64(off + 24)
                sh_size = u64(off + 32)
                sh_link = u32(off + 40)
            else:
                sh_name = u32(off)
                sh_type = u32(off + 4)
                sh_offset = u32(off + 16)
                sh_size = u32(off + 20)
                sh_link = u32(off + 24)
            sections.append({"name_off": sh_name, "type": sh_type, "offset": sh_offset, "size": sh_size, "link": sh_link})

    def _read_strtab(strtab_off: int, strtab_size: int, name_off: int) -> str:
        base = strtab_off + name_off
        if base >= strtab_off + strtab_size or base >= len(data):
            return ""
        return _read_null_terminated_string(data, base)

    shstrtab = sections[e_shstrndx] if 0 <= e_shstrndx < len(sections) else None
    named_sections = []
    seen_elf_ranges: Dict[Tuple[int, int], float] = {}
    elf_entropy_bytes_left = 50_000_000
    if shstrtab and shstrtab["offset"] + shstrtab["size"] <= len(data):
        for sec in sections:
            name = _read_strtab(shstrtab["offset"], shstrtab["size"], sec["name_off"])
            ent = 0.0
            if sec["type"] != 8 and sec["size"] > 0 and sec["offset"] < len(data):  # type 8 = NOBITS
                rng = (sec["offset"], sec["size"])
                if rng in seen_elf_ranges:
                    ent = seen_elf_ranges[rng]
                elif elf_entropy_bytes_left > 0:
                    scan_len = min(sec["size"], 10_000_000, elf_entropy_bytes_left, len(data) - sec["offset"])
                    if scan_len > 0:
                        ent = _calculate_shannon_entropy(data[sec["offset"]:sec["offset"] + scan_len])
                        elf_entropy_bytes_left -= scan_len
                        seen_elf_ranges[rng] = ent
            named_sections.append({
                "name": name or "[unnamed]", "size": sec["size"], "type": sec["type"],
                "entropy": ent,
            })
    result["sections"] = named_sections

    # Dynamic symbol table -> imported (undefined) symbol names, the ELF
    # analog of a PE import table for typehash purposes.
    dynsym = next((s for s in sections if s["type"] == 11), None)  # SHT_DYNSYM
    dynstr_idx = dynsym["link"] if dynsym else None
    dynstr = sections[dynstr_idx] if dynsym and dynstr_idx is not None and dynstr_idx < len(sections) else None
    imported_symbols = []
    if dynsym and dynstr:
        sym_entry_size = 24 if is64 else 16
        sym_count = dynsym["size"] // sym_entry_size if sym_entry_size else 0
        for i in range(min(sym_count, 2000)):
            sym_off = dynsym["offset"] + i * sym_entry_size
            if sym_off + sym_entry_size > len(data):
                break
            name_idx = u32(sym_off)
            shndx = u16(sym_off + (6 if is64 else 14))
            if name_idx == 0 or shndx != 0:  # SHN_UNDEF (0) == imported/external symbol
                continue
            name = _read_strtab(dynstr["offset"], dynstr["size"], name_idx)
            if name:
                imported_symbols.append(name)
    result["imported_symbols"] = sorted(set(imported_symbols))
    return result


def compute_typehash(imported_symbols: List[str]) -> Optional[str]:
    """ELF analog of imphash: md5 of the sorted, deduplicated list of
    imported (undefined) dynamic symbol names -- the "shape of imports"
    signature used to cluster ELF variants sharing a linkage profile."""
    if not imported_symbols:
        return None
    return hashlib.md5(",".join(sorted(set(imported_symbols))).encode("utf-8")).hexdigest()


def _analyze_elf_indicators(elf_data: Dict) -> List[Dict]:
    indicators = []
    for sec in elf_data.get("sections", []):
        entropy = sec.get("entropy", 0)
        if entropy > 7.5:
            indicators.append({"type": "high_entropy_section", "severity": "High",
                               "detail": f"ELF section '{sec['name']}' has entropy {entropy:.2f} (packed/encrypted)."})
        elif entropy > 7.0:
            indicators.append({"type": "elevated_entropy_section", "severity": "Medium",
                               "detail": f"ELF section '{sec['name']}' has entropy {entropy:.2f}."})
    suspicious_elf_symbols = {"ptrace", "dlopen", "dlsym", "mprotect", "memfd_create", "execve", "fork", "socket", "connect"}
    hits = sorted(s for s in elf_data.get("imported_symbols", []) if s in suspicious_elf_symbols)
    if hits:
        indicators.append({"type": "suspicious_imports", "severity": "Medium",
                           "detail": f"ELF imports sensitive libc/syscall wrappers: {', '.join(hits)}."})
    return indicators



# ---------------------------------------------------------------------------
# Extended PE checks (added on top of the original parser above)
# ---------------------------------------------------------------------------

def _rol32(value: int, shift: int) -> int:
    shift &= 31
    value &= 0xFFFFFFFF
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def parse_rich_header(data: bytes, pe_offset: int) -> Optional[Dict[str, Any]]:
    """Decodes the undocumented MSVC 'Rich' header between the DOS stub and
    the PE header: XOR key, (product id, build, count) toolchain entries,
    md5 of the decoded block (same input pefile's get_rich_header_hash()
    uses), and whether the stored checksum (the XOR key) matches the one
    recomputed from the DOS header + entries. A mismatch means the header
    was edited/transplanted -- e.g. the Olympic Destroyer false flag."""
    if pe_offset <= 0x80 or pe_offset > 65536 or pe_offset > len(data):
        return None
    region = data[:pe_offset]
    rich_at = region.find(b"Rich", 0x80)
    if rich_at == -1 or rich_at + 8 > len(region):
        return None
    key = struct.unpack_from("<I", region, rich_at + 4)[0]
    dans_at = None
    for off in range(rich_at - 4, 0x3F, -4):
        if struct.unpack_from("<I", region, off)[0] ^ key == 0x536E6144:  # 'DanS'
            dans_at = off
            break
    if dans_at is None:
        return None
    clear = bytearray()
    for off in range(dans_at, rich_at, 4):
        clear += struct.pack("<I", struct.unpack_from("<I", region, off)[0] ^ key)
    entries = []
    for i in range(16, len(clear) - 7, 8):
        comp_id, count = struct.unpack_from("<II", clear, i)
        entries.append({"product_id": comp_id >> 16, "build": comp_id & 0xFFFF, "count": count})
    checksum = dans_at
    for i in range(dans_at):
        if 0x3C <= i < 0x40:
            continue
        checksum = (checksum + _rol32(data[i], i)) & 0xFFFFFFFF
    for e in entries:
        comp_id = (e["product_id"] << 16) | e["build"]
        checksum = (checksum + _rol32(comp_id, e["count"])) & 0xFFFFFFFF
    return {
        "xor_key": f"0x{key:08x}",
        "entries": entries[:40],
        "entry_count": len(entries),
        "checksum_valid": checksum == key,
        "hash": hashlib.md5(bytes(clear)).hexdigest(),
    }


def _section_for_rva(rva: int, sections: List[Dict]) -> Optional[Dict]:
    for sec in sections:
        size = max(sec["virtual_size"], sec["size_of_raw_data"])
        if sec["virtual_address"] <= rva < sec["virtual_address"] + size:
            return sec
    return None


def _overlay(data: bytes, pe: Dict) -> Dict[str, Any]:
    sections = pe.get("sections", [])
    end = max((s["pointer_to_raw_data"] + s["size_of_raw_data"] for s in sections if s["size_of_raw_data"]), default=0)
    if not end or end >= len(data):
        return {"size": 0}
    sec_dir = pe["data_directories"].get("security", {})
    cert_off, cert_size = sec_dir.get("rva", 0), sec_dir.get("size", 0)  # security dir 'rva' is a FILE offset
    if cert_size and cert_off >= end:
        blob = data[end:cert_off] + data[cert_off + cert_size:]
    else:
        blob = data[end:]
    blob_stripped = blob.rstrip(b"\x00")
    if not blob_stripped:
        return {"size": 0, "certificate_only": bool(cert_size)}
    kind = None
    if blob_stripped.startswith(b"MZ"):
        kind = "embedded PE"
    elif blob_stripped.startswith(b"PK\x03\x04"):
        kind = "ZIP archive (SFX installer?)"
    elif blob_stripped.startswith((b"7z\xbc\xaf", b"Rar!")):
        kind = "7z/RAR archive (SFX installer?)"
    elif b"Nullsoft" in blob_stripped[:64] or b"Inno Setup" in blob_stripped[:64]:
        kind = "installer payload"
    return {"size": len(blob_stripped), "offset": end, "entropy": fc.shannon_entropy(blob_stripped[:2_000_000]), "kind": kind}


def _tls_callbacks(data: bytes, pe: Dict) -> int:
    tls = pe["data_directories"].get("tls", {})
    if not tls.get("rva"):
        return 0
    off = _rva_to_offset(tls["rva"], pe["sections"])
    is64 = pe.get("pe_type") == "PE32+"
    if off is None or off + (32 if is64 else 16) > len(data):
        return 0
    callbacks_va = _read_u64(data, off + 24) if is64 else _read_u32(data, off + 12)
    if not callbacks_va:
        return 0
    cb_off = _rva_to_offset(callbacks_va - pe.get("image_base", 0), pe["sections"])
    if cb_off is None:
        return 1  # pointer set but unresolvable -- still worth reporting
    count, step = 0, (8 if is64 else 4)
    while count < 32 and cb_off + step <= len(data):
        ptr = _read_u64(data, cb_off) if is64 else _read_u32(data, cb_off)
        if not ptr:
            break
        count += 1
        cb_off += step
    return count


def _walk_resources(data: bytes, pe: Dict, max_leaves: int = 400) -> List[Dict[str, Any]]:
    res = pe["data_directories"].get("resource", {})
    if not res.get("rva"):
        return []
    base = _rva_to_offset(res["rva"], pe["sections"])
    if base is None:
        return []
    leaves: List[Dict[str, Any]] = []
    visited = set()

    def walk(dir_off: int, level: int, type_id: int):
        if level > 2 or dir_off in visited or dir_off + 16 > len(data) or len(leaves) >= max_leaves:
            return
        visited.add(dir_off)
        count = _read_u16(data, dir_off + 12) + _read_u16(data, dir_off + 14)
        for i in range(min(count, 256)):
            entry = dir_off + 16 + i * 8
            if entry + 8 > len(data):
                return
            name_or_id, target = _read_u32(data, entry), _read_u32(data, entry + 4)
            tid = type_id if level else (-1 if name_or_id & 0x80000000 else name_or_id)
            if target & 0x80000000:
                walk(base + (target & 0x7FFFFFFF), level + 1, tid)
            else:
                leaf = base + target
                if leaf + 8 > len(data):
                    continue
                data_rva, size = _read_u32(data, leaf), _read_u32(data, leaf + 4)
                off = _rva_to_offset(data_rva, pe["sections"])
                if off is not None and size:
                    leaves.append({"type_id": tid, "size": size, "offset": off})

    walk(base, 0, -1)
    return leaves


_VERSION_KEYS = ("CompanyName", "FileDescription", "OriginalFilename", "InternalName", "ProductName", "FileVersion", "LegalCopyright")


def _version_info(data: bytes, leaves: List[Dict]) -> Dict[str, str]:
    leaf = next((l for l in leaves if l["type_id"] == 16), None)  # RT_VERSION
    if not leaf:
        return {}
    blob = data[leaf["offset"]:leaf["offset"] + min(leaf["size"], 64 * 1024)]
    tokens = [t.strip() for t in blob.decode("utf-16le", errors="ignore").split("\x00")]
    tokens = [t for t in tokens if t]
    info = {}
    for i, tok in enumerate(tokens[:-1]):
        if tok in _VERSION_KEYS and tok not in info:
            nxt = tokens[i + 1]
            if nxt not in _VERSION_KEYS:
                info[tok] = nxt[:200]
    return info


def _pefile_crosscheck(fpath: Path) -> Dict[str, Any]:
    try:
        import pefile  # type: ignore
    except Exception:
        return {}
    pe = None
    try:
        pe = pefile.PE(str(fpath), fast_load=False)
        out = {"imphash": pe.get_imphash() or None}
        try:
            out["rich_header_hash"] = pe.get_rich_header_hash() or None
        except Exception:
            pass
        stored = pe.OPTIONAL_HEADER.CheckSum
        if stored:
            out["checksum_valid"] = pe.verify_checksum()
        return out
    except Exception:
        return {}
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass


def _extended_pe_indicators(fpath: Path, data: bytes, pe: Dict, import_analysis: Dict,
                            record: FileIntakeRecord) -> Tuple[List[Dict], Dict[str, Any], Optional[str]]:
    """Returns (indicators, pe_metadata, rich_hash)."""
    ind: List[Dict] = []

    def add(t, sev, detail):
        ind.append({"type": t, "severity": sev, "detail": detail})

    sections = pe.get("sections", [])
    dd = pe.get("data_directories", {})
    is_dll = bool(pe.get("characteristics", 0) & 0x2000)
    subsystem = pe.get("subsystem", 0)
    is_driver = subsystem == 1
    is_dotnet = bool(dd.get("clr", {}).get("size"))
    dll_char = pe.get("dll_characteristics", 0)

    # Entry point
    ep = pe.get("address_of_entry_point", 0)
    ep_section = _section_for_rva(ep, sections) if ep else None
    if ep and ep_section is None:
        add("entry_point_outside_sections", "High", f"Entry point 0x{ep:x} lies outside every section -- loader/packer trick.")
    elif ep_section is not None:
        chars = ep_section.get("characteristics", 0)
        if chars & _IMAGE_SCN_MEM_WRITE:
            add("writable_entry_point_section", "High", f"Entry point is in writable section '{ep_section['name']}' (self-modifying/unpacking stub).")
        if len(sections) > 1 and ep_section is sections[-1]:
            add("entry_point_in_last_section", "Medium", f"Entry point is in the last section '{ep_section['name']}' -- typical of appended packer stubs.")
        if ep_section["name"].lower() not in (".text", "code", ".code", "init", ".textbss", "page", ".itext") and not is_dotnet:
            add("unusual_entry_point_section", "Low", f"Entry point section '{ep_section['name']}' is not a standard code section.")
    elif not ep and not is_dll and not is_driver:
        add("zero_entry_point", "Medium", "EXE with AddressOfEntryPoint = 0.")

    # Import-table shape
    import_count = import_analysis.get("import_count", 0)
    dyn = {a.split(".")[-1].lower() for a in import_analysis.get("suspicious_by_category", {}).get("dynamic_resolution", [])}
    if not is_dotnet and import_count <= 10 and dyn & {"getprocaddress", "loadlibrarya", "loadlibraryw", "ldrgetprocedureaddress"}:
        add("minimal_import_table", "Medium", f"Only {import_count} imports, including dynamic API resolution -- packed or a loader resolving its real imports at runtime (T1027.007).")
    if not is_dotnet and import_count == 0 and not is_driver:
        add("no_imports", "Medium", "No import table at all -- APIs resolved manually (shellcode-style) or the binary is packed.")

    # Rich header
    rich = parse_rich_header(data, pe.get("pe_offset", 0))
    if rich and not rich["checksum_valid"]:
        add("rich_header_checksum_mismatch", "Medium", "Rich header checksum does not match its contents -- the header was edited or transplanted (false-flag tooling).")

    # Overlay
    overlay = _overlay(data, pe)
    if overlay.get("size", 0) > 1024:
        if overlay.get("kind") == "embedded PE":
            add("overlay_embedded_pe", "High", f"{overlay['size']} byte overlay begins with an MZ header -- dropper carrying a second binary (T1027.009).")
        elif overlay.get("kind"):
            add("overlay_archive", "Low", f"{overlay['size']} byte overlay: {overlay['kind']}.")
        elif overlay.get("entropy", 0) > 7.2 and overlay["size"] > 4096:
            add("high_entropy_overlay", "Medium", f"{overlay['size']} byte overlay with entropy {overlay['entropy']:.2f} -- encrypted payload or config appended after the image.")

    # TLS
    tls_count = _tls_callbacks(data, pe)
    if tls_count:
        add("tls_callbacks", "Medium", f"{tls_count} TLS callback(s) run before the entry point -- frequently used for anti-debugging (T1622).")

    # Resources
    leaves = _walk_resources(data, pe)
    embedded = [l for l in leaves if data[l["offset"]:l["offset"] + 2] == b"MZ"]
    if embedded:
        add("resource_embedded_pe", "High", f"{len(embedded)} resource(s) contain an MZ/PE image -- embedded payload (T1027.009).")
    blobs = [l for l in leaves if l["size"] > 50_000 and l["type_id"] not in (3, 14, 16, 24)
             and fc.shannon_entropy(data[l["offset"]:l["offset"] + min(l["size"], 1_000_000)]) > 7.6]
    if blobs:
        add("high_entropy_resource", "Medium", f"{len(blobs)} large high-entropy resource blob(s) -- possible encrypted stage-2.")
    version = _version_info(data, leaves)

    # Version-info masquerading
    orig = (version.get("OriginalFilename") or "").lower().removesuffix(".mui")
    disk_name = record.filename.lower()
    if orig and orig != disk_name and Path(orig).stem != Path(disk_name).stem:
        if orig in _DUAL_USE_ORIGINAL_NAMES:
            add("renamed_dual_use_tool", "High", f"VERSIONINFO OriginalFilename '{orig}' (known dual-use/attacker tool) renamed on disk to '{record.filename}' (T1036.003).")
        elif disk_name in KNOWN_SYSTEM_BINARIES:
            add("system_binary_name_mismatch", "High", f"Named '{record.filename}' (a Windows system binary) but VERSIONINFO says '{orig}' (T1036.005).")
        else:
            add("original_filename_mismatch", "Low", f"VERSIONINFO OriginalFilename '{orig}' differs from on-disk name '{record.filename}'.")
    if disk_name in KNOWN_SYSTEM_BINARIES and record.original_path:
        lowered = record.original_path.lower()
        if not any(d in lowered for d in KNOWN_SYSTEM_BINARIES[disk_name]):
            add("system_binary_wrong_location", "High", f"'{record.filename}' is a Windows system binary name found outside its expected directory ({record.original_path}).")

    # Mitigations / format notes
    if not is_dotnet and not is_driver:
        if not dll_char & 0x40:
            add("no_aslr", "Low", "DYNAMIC_BASE (ASLR) not set.")
        if not dll_char & 0x100:
            add("no_dep", "Low", "NX_COMPAT (DEP) not set.")

    pefile_info = _pefile_crosscheck(fpath)
    if pefile_info.get("checksum_valid") is False:
        add("invalid_pe_checksum", "Medium" if is_driver else "Low",
            "Optional-header checksum is set but wrong" + (" -- Windows refuses to load drivers with a bad checksum unless patched/test-signed." if is_driver else "."))

    # Imphash cross-check: our own import-table walk vs pefile's.
    own_imphash = compute_imphash(pe.get("imports", []))
    pefile_imphash = pefile_info.get("imphash")
    if own_imphash and pefile_imphash and own_imphash.lower() != pefile_imphash.lower():
        # pefile resolves ws2_32/wsock32/oleaut32 ordinals to names via its
        # ordlookup table; we emit 'ordN', so a mismatch there is expected.
        ordlookup_dlls = {"ws2_32", "wsock32", "oleaut32"}
        expected_divergence = any(
            imp.get("dll_name", "").lower().rsplit(".", 1)[0] in ordlookup_dlls
            and any(a.startswith("ORDINAL_") for a in imp.get("imports", []))
            for imp in pe.get("imports", [])
        )
        if not expected_divergence:
            add("imphash_crosscheck_mismatch", "Low",
                f"Self-computed imphash {own_imphash} disagrees with pefile's {pefile_imphash} -- "
                "possible parser bug or malformed/tampered import table (parser-confusion evasion).")

    ts = pe.get("time_date_stamp", 0)
    compile_time = None
    if ts and ts != 0xFFFFFFFF:
        try:
            compile_time = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            pass

    metadata = {
        "machine": _MACHINES.get(pe.get("machine"), hex(pe.get("machine", 0))),
        "pe_type": pe.get("pe_type"),
        "compile_time_utc": compile_time,
        "subsystem": _SUBSYSTEMS.get(subsystem, str(subsystem)),
        "is_dll": is_dll, "is_driver": is_driver, "is_dotnet": is_dotnet,
        "entry_point": {"rva": hex(ep), "section": ep_section["name"] if ep_section else None},
        "aslr": bool(dll_char & 0x40), "dep": bool(dll_char & 0x100),
        "tls_callbacks": tls_count,
        "overlay": overlay,
        "rich_header": {k: v for k, v in (rich or {}).items() if k != "entries"} if rich else None,
        "rich_toolchain_sample": (rich or {}).get("entries", [])[:10],
        "has_authenticode_blob": bool(dd.get("security", {}).get("size")),
        "version_info": version,
        "resource_count": len(leaves),
        "import_dlls": import_analysis.get("dlls", [])[:40],
        "import_count": import_count,
    }
    rich_hash = pefile_info.get("rich_header_hash") or (rich or {}).get("hash")
    return ind, metadata, rich_hash


def _signature_indicators(sig: Dict[str, Optional[str]], metadata: Dict[str, Any]) -> List[Dict]:
    ind = []
    status = sig.get("signature_status")
    company = (metadata.get("version_info") or {}).get("CompanyName", "")
    if status == "NotChecked":
        ind.append({"type": "signature_check_skipped", "severity": "Low",
                    "detail": f"Authenticode signature NOT verified -- batch budget of {MAX_SIGNATURE_CHECKS} signature checks exhausted; "
                              "verify manually (signature-dependent indicators such as unsigned driver / fake Microsoft metadata were not evaluated)."})
    if status == "Signed-Invalid":
        ind.append({"type": "invalid_signature", "severity": "High",
                    "detail": "Authenticode signature present but INVALID (hash mismatch / untrusted chain) -- tampered or forged (T1036.001)."})
    if metadata.get("is_driver") and status in ("Unsigned", "Signed-Invalid"):
        ind.append({"type": "unsigned_kernel_driver", "severity": "High",
                    "detail": "Kernel driver without a valid signature -- rootkit or test-signed/BYOVD loader (T1014)."})
    if "microsoft" in company.lower() and status in ("Unsigned", "Signed-Invalid"):
        ind.append({"type": "fake_microsoft_metadata", "severity": "High",
                    "detail": f"VERSIONINFO claims CompanyName '{company}' but the file is not validly signed (T1036)."})
    return ind


def _score_status(indicators: List[Dict]) -> str:
    if any(i.get("severity") == "Critical" for i in indicators):
        return "Critical"
    # signature_check_skipped is a coverage note (budget artefact, depends on
    # batch order), not evidence -- it must not move the verdict.
    score = sum(fc.SEVERITY_POINTS.get(i.get("severity"), 0) for i in indicators
                if i.get("type") != "signature_check_skipped")
    if score >= 60:
        return "Critical"
    if score >= 15:
        return "Suspicious"
    return "Clean"


def build_static_report(record: FileIntakeRecord, signature_checker: Optional[Callable[[Path], Dict]] = None) -> Optional[StaticAnalysisReport]:
    """Pure automation for one intake record. Returns None if the file isn't
    actually parseable as PE/ELF (corrupt header etc.)."""
    fpath = Path(record.staged_path)
    data = fc.read_target_bytes(record)
    if not data:
        return None
    try:
        pe_data = _parse_pe(data) if record.type_family == "pe" else None
        elf_data = _parse_elf(data) if pe_data is None and record.type_family == "elf" else None
    except (struct.error, IndexError, ValueError) as e:
        return StaticAnalysisReport(
            filepath=record.relative_path, file_type="Unknown", hashes=record.hashes, status="Suspicious",
            indicators=[{"type": "malformed_headers", "severity": "Medium", "detail": f"Header parsing failed ({e}) -- deliberately malformed to break analysis tools?"}],
            summary="Malformed PE/ELF headers.",
        )
    if pe_data is None and elf_data is None:
        return None

    hashes = record.hashes.copy()
    if pe_data is not None:
        try:
            section_findings = _analyze_sections(pe_data.get("sections", []))
            import_analysis = _analyze_imports(pe_data.get("imports", []))
            indicators = _generate_indicators(pe_data, section_findings, import_analysis)
            extra, metadata, rich_hash = _extended_pe_indicators(fpath, data, pe_data, import_analysis, record)
        except (struct.error, IndexError, ValueError) as e:
            section_findings, import_analysis, extra, rich_hash = [], {"suspicious_by_category": {}}, [], None
            indicators = [{"type": "malformed_headers", "severity": "Medium", "detail": f"Partial parse failure: {e}"}]
            metadata = {}
        indicators.extend(extra)
        if signature_checker is not None:
            sig = signature_checker(fpath)
            metadata["signature"] = sig
            indicators.extend(_signature_indicators(sig, metadata))
        hashes.imphash = compute_imphash(pe_data.get("imports", []))
        hashes.rich_header_hash = rich_hash
        section_entropies = {s["name"]: s["entropy"] for s in pe_data.get("sections", [])}
        file_type = "PE"
        suspicious_imports = import_analysis.get("suspicious_by_category", {})
        packing = any(i["type"] in ("high_entropy_section", "known_packer_section", "packing_detected", "minimal_import_table") for i in indicators)
    else:
        indicators = _analyze_elf_indicators(elf_data)
        metadata = {"elf_class": elf_data.get("elf_class"), "machine": elf_data.get("machine"),
                    "elf_type": elf_data.get("elf_type"), "imported_symbols_sample": elf_data.get("imported_symbols", [])[:60]}
        hashes.typehash = compute_typehash(elf_data.get("imported_symbols", []))
        section_entropies = {s["name"]: s["entropy"] for s in elf_data.get("sections", [])}
        file_type = "ELF"
        suspicious_imports = {}
        packing = any(i["type"] == "high_entropy_section" for i in indicators)

    status = _score_status(indicators)
    return StaticAnalysisReport(
        filepath=record.relative_path,
        file_type=file_type,
        hashes=hashes,
        overall_entropy=record.entropy,
        section_entropies=section_entropies,
        packing_suspected=packing,
        suspicious_imports=suspicious_imports,
        pe_metadata=metadata,
        indicators=indicators,
        status=status,
        summary=f"{file_type} ({record.detected_type}), {len(indicators)} deterministic indicator(s), status {status}.",
    )


class PEStaticTriageAgent(BaseHITLAgent):
    """Pure automation -- never calls execute_llm_analysis(). See
    run_automated_with_hitl() in core/base_agent.py."""

    def __init__(self):
        super().__init__(
            agent_name=AGENT_NAME,
            system_prompt="Deterministic automation agent -- this system prompt is unused. See agents/file_analysis/pestudio_analysis.py.",
            include_event_context=False,
        )

    async def process_task(self, staging_root: Path, targets: Optional[List[FileIntakeRecord]] = None):
        staging_root = Path(staging_root)
        if targets is None:
            targets = fc.targets_for(fc.ensure_intake_manifest(staging_root), route="binary")
        targets = targets[:MAX_BINARIES]
        if not targets:
            response = await self.submit_skipped("No PE/ELF binaries were routed by the File Intake Classifier.")
            response.ai_analysis["_static_reports"] = []
            return response

        checks_left = [MAX_SIGNATURE_CHECKS]

        def checker(path: Path) -> Dict:
            if checks_left[0] <= 0:
                return {"signature_status": "NotChecked", "signature_subject": None}
            checks_left[0] -= 1
            return self._check_digital_signature(path)

        results: List[Tuple[StaticAnalysisReport, FileIntakeRecord]] = []
        for record in targets:
            report = await asyncio.to_thread(build_static_report, record, checker if record.type_family == "pe" else None)
            if report is not None:
                results.append((report, record))

        anomalies = []
        for report, record in results:
            for indicator in report.indicators:
                if indicator.get("severity") == "Low" and report.status == "Clean":
                    continue  # informational noise on an otherwise clean binary
                anomalies.append(fc.make_anomaly(
                    report.filepath, indicator.get("type", "Static Indicator"), indicator.get("severity", "Medium"),
                    indicator.get("detail", "") + fc.describe(record),
                    "Escalated to CAPA capability mapping and Reverse Engineering automatically when not Clean.",
                ))

        status = fc.max_status(*(r.status for r, _ in results)) if results else "Clean"
        counts = {s: sum(1 for r, _ in results if r.status == s) for s in ("Critical", "Suspicious", "Clean")}
        deterministic = {
            "agent_name": self.agent_name,
            "status": status,
            "anomalies_found": anomalies,
            "summary": (f"{len(results)} binar{'y' if len(results) == 1 else 'ies'} triaged: "
                        f"{counts['Critical']} Critical, {counts['Suspicious']} Suspicious, {counts['Clean']} Clean."),
        }
        parsed = {"staging_root": str(staging_root), "reports": [r.dict() for r, _ in results]}
        response = await self.run_automated_with_hitl(parsed_tool_data=parsed, deterministic_analysis=deterministic)
        # Stashed for the Binary Analysis Sub-Master's gate / capability
        # mapper / RE prioritisation -- no re-triage downstream.
        response.ai_analysis["_static_reports"] = [
            {"report": r.dict(), "relative_path": rec.relative_path, "filepath": rec.staged_path} for r, rec in results
        ]
        return response


# Backwards-compatible alias (pre-restructure class name).
StaticTriageAndCapabilityMapperAgent = PEStaticTriageAgent


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    root = locate_staging_directory(explicit_path=explicit_path)
    asyncio.run(PEStaticTriageAgent().process_task(root))
