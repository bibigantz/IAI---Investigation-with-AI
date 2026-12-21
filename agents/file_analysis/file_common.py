"""
Shared, non-agent building blocks for every File / Malware Analysis agent --
the File Analysis equivalent of windows_forensics/execution_artifacts_common.py.

Everything here is a pure function (no LLM client, no bridge, no HITL), so
it is importable and unit-testable on its own:

  * identify_file_type()      -- magic-byte (not extension) type identification
                                 and routing to the right analyzer family
  * name_deception_indicators() -- double extension, RTLO, whitespace padding,
                                 extension-vs-content mismatch
  * compute_hashes()          -- md5/sha1/sha256 + optional ssdeep/TLSH
  * shannon_entropy(), extract_ascii_strings(), extract_unicode_strings()
  * extract_iocs()/merge_iocs() -- URL/domain/IP/email/registry/path/wallet
  * BEHAVIOR_RULES/scan_behaviors() -- one ATT&CK-mapped keyword table shared
                                 by the macro, script, PDF-JavaScript and LNK
                                 analyzers so "what counts as suspicious" is
                                 defined once
  * Iso9660Reader             -- minimal ISO9660 + Joliet directory walker
  * load_intake_manifest()/targets_for_route() -- how every child agent reads
                                 the File Intake Classifier's routing output

References used for the formats/heuristics in this file:
  - Gary Kessler's file signature table, and each format's spec (PE/COFF,
    ELF, [MS-CFB], ECMA-376, ISO 9660/ECMA-119, [MS-SHLLINK], [MS-ONESTORE])
  - MITRE ATT&CK technique pages for every technique_id below
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import struct
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple
from urllib.parse import urlparse

from core.models import ExtractedIOCSet, FileHashSet, FileIntakeManifest, FileIntakeRecord

INTAKE_MANIFEST_FILENAME = "File_Intake_Manifest.json"
EXTRACTED_CATEGORY = "ExtractedContainers"
MAX_ANALYSIS_BYTES = 50_000_000

# Staging categories that hold forensic *artifacts* consumed by the Windows
# Forensics / Memory agents (hives, EVTX, prefetch, browser DBs, a memory
# dump...) rather than candidate suspicious files. File Analysis skips them;
# every other category's raw/ folder (Downloads, TempFolder, ProgramDataList,
# CommonMalwarePaths, StartupFolders, Shortcuts, RecycleBin, uploads,
# handoffs...) is fair game.
NON_FILE_ANALYSIS_CATEGORIES = {
    "Registry", "Prefetch", "Amcache", "Logs", "Thumbcache", "JumpLists", "SRUM",
    "BrowserHistory", "SetupAPILogs", "HostsFile", "PowerShellHistory", "RDPCache",
    "MFT", "Timeline", "VSS_Shadows", "SysinternalsAutoruns", "WindowsErrorReporting",
    "ScheduledTasks", "MemoryDumps", "AlternateDataStreams", EXTRACTED_CATEGORY,
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi", ".msi", ".msp", ".pif",
}
SCRIPT_EXTENSIONS = {
    ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell",
    ".js": "javascript", ".jse": "javascript", ".mjs": "javascript",
    ".vbs": "vbscript", ".vbe": "vbscript", ".vba": "vbscript",
    ".hta": "hta", ".bat": "batch", ".cmd": "batch",
    ".wsf": "wsf", ".wsc": "wsf", ".sct": "wsf",
    ".py": "python", ".sh": "shell",
}
DOCUMENT_LURE_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt", ".jpg", ".jpeg",
    ".png", ".gif", ".mp3", ".mp4", ".zip", ".csv", ".odt",
}
RISKY_MEMBER_EXTENSIONS = EXECUTABLE_EXTENSIONS | set(SCRIPT_EXTENSIONS) | {".lnk", ".url", ".iso", ".img", ".vhd", ".vhdx", ".chm", ".one"}

# extension -> families it may legitimately contain
_EXPECTED_FAMILIES = {
    ".pdf": {"pdf"},
    ".doc": {"office_ole", "rtf"}, ".xls": {"office_ole"}, ".ppt": {"office_ole"}, ".msg": {"office_ole"},
    ".dot": {"office_ole", "rtf"}, ".xlt": {"office_ole"}, ".pps": {"office_ole"},
    ".docx": {"office_ooxml"}, ".docm": {"office_ooxml"}, ".dotm": {"office_ooxml"}, ".dotx": {"office_ooxml"},
    ".xlsx": {"office_ooxml"}, ".xlsm": {"office_ooxml"}, ".xlsb": {"office_ooxml"}, ".xltm": {"office_ooxml"},
    ".pptx": {"office_ooxml"}, ".pptm": {"office_ooxml"}, ".ppsm": {"office_ooxml"},
    ".rtf": {"rtf"}, ".lnk": {"lnk"}, ".one": {"onenote"},
    ".zip": {"archive", "office_ooxml"}, ".jar": {"archive"}, ".7z": {"archive"}, ".rar": {"archive"},
    ".cab": {"archive"}, ".gz": {"archive"},
    ".iso": {"disk_image"}, ".img": {"disk_image", "other"}, ".vhd": {"disk_image"}, ".vhdx": {"disk_image"},
    ".exe": {"pe"}, ".dll": {"pe"}, ".sys": {"pe"}, ".scr": {"pe"}, ".cpl": {"pe"}, ".ocx": {"pe"},
    ".drv": {"pe"}, ".efi": {"pe"}, ".msi": {"office_ole"},
    ".elf": {"elf"}, ".so": {"elf"},
    ".jpg": {"other"}, ".jpeg": {"other"}, ".png": {"other"}, ".gif": {"other"}, ".txt": {"other", "script"},
}

_ROUTE_BY_FAMILY = {
    "pe": "binary", "elf": "binary",
    "office_ole": "document", "office_ooxml": "document", "rtf": "document", "pdf": "document", "onenote": "document",
    "script": "script",
    "lnk": "shortcut_container", "archive": "shortcut_container", "disk_image": "shortcut_container",
    "other": "none",
}

SEVERITY_POINTS = {"Critical": 40, "High": 20, "Medium": 8, "Low": 2}
_STATUS_RANK = {"Clean": 0, "Suspicious": 1, "Critical": 2}
_SEVERITY_RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}


# ---------------------------------------------------------------------------
# Small numeric / text helpers
# ---------------------------------------------------------------------------

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    length = len(data)
    entropy = 0.0
    for count in Counter(data).values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_ascii_strings(data: bytes, min_len: int = 6) -> List[str]:
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    return [m.group(0).decode("ascii", errors="ignore") for m in pattern.finditer(data)]


def extract_unicode_strings(data: bytes, min_len: int = 5) -> List[str]:
    pattern = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
    return [m.group(0).decode("utf-16le", errors="ignore") for m in pattern.finditer(data)]


def read_text_any_encoding(data: bytes) -> str:
    """Scripts are frequently saved as UTF-16LE (PowerShell ISE default,
    and a deliberate trick to defeat naive grep). Honour BOMs, then sniff
    for an every-other-byte-NUL pattern before falling back to UTF-8."""
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16le", errors="ignore")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16be", errors="ignore")
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="ignore")
    sample = data[:2000]
    if len(sample) >= 8 and sample[1::2].count(0) > len(sample) * 0.4:
        return data.decode("utf-16le", errors="ignore")
    return data.decode("utf-8", errors="ignore")


def looks_like_text(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:8192]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if len(sample) >= 8 and sample[1::2].count(0) > len(sample) * 0.4:
        sample = sample[0::2]  # BOM-less UTF-16LE: judge the low bytes only
    if b"\x00" in sample:
        return False
    nontext = sum(1 for b in sample if b < 9 or (13 < b < 32 and b != 27))
    return nontext / len(sample) < 0.10


def max_status(*statuses: str) -> str:
    return max(statuses or ("Clean",), key=lambda s: _STATUS_RANK.get(s, 0))


def max_severity(severities: Iterable[str], default: str = "Low") -> str:
    severities = list(severities)
    return max(severities, key=lambda s: _SEVERITY_RANK.get(s, 0)) if severities else default


def status_from_score(score: int) -> str:
    if score >= 60:
        return "Critical"
    if score >= 20:
        return "Suspicious"
    return "Clean"


def severity_from_score(score: int) -> str:
    if score >= 60:
        return "Critical"
    if score >= 40:
        return "High"
    if score >= 20:
        return "Medium"
    return "Low"


def make_anomaly(filepath: str, anomaly_type: str, severity: str, justification: str,
                 recommended_action: str = "Review the artifact manually and escalate if confirmed.") -> Dict[str, str]:
    return {
        "filepath": filepath,
        "anomaly_type": anomaly_type,
        "severity": severity if severity in _SEVERITY_RANK else "Medium",
        "justification": justification,
        "recommended_action": recommended_action,
    }


# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def compute_hashes(path: Path, data: Optional[bytes] = None) -> FileHashSet:
    """md5/sha1/sha256 always (streamed when `data` isn't supplied). ssdeep
    and TLSH are best-effort: `ssdeep` needs native libfuzzy, so the pure-
    Python `ppdeep` is tried as a drop-in; TLSH needs `py-tlsh` and >= 50
    bytes of input. Absence of either degrades to None, never an error."""
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    try:
        if data is not None:
            md5.update(data); sha1.update(data); sha256.update(data)
        else:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    md5.update(chunk); sha1.update(chunk); sha256.update(chunk)
    except OSError:
        return FileHashSet()

    hashes = FileHashSet(md5=md5.hexdigest(), sha1=sha1.hexdigest(), sha256=sha256.hexdigest())
    if data is None:
        return hashes

    try:
        import ssdeep  # type: ignore
        hashes.ssdeep = ssdeep.hash(data)
    except Exception:
        try:
            import ppdeep  # type: ignore
            hashes.ssdeep = ppdeep.hash(data)
        except Exception:
            pass
    try:
        import tlsh  # type: ignore
        value = tlsh.hash(data)
        hashes.tlsh = value if value and value != "TNULL" else None
    except Exception:
        pass
    return hashes


# ---------------------------------------------------------------------------
# File type identification
# ---------------------------------------------------------------------------

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00"
_ONENOTE_MAGIC = bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3")


def _pe_label(data: bytes) -> Optional[str]:
    if len(data) < 0x40 or not data.startswith(b"MZ"):
        return None
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    characteristics = struct.unpack_from("<H", data, e_lfanew + 22)[0]
    magic = struct.unpack_from("<H", data, e_lfanew + 24)[0] if e_lfanew + 26 <= len(data) else 0
    bits = "PE32+" if magic == 0x20B else "PE32"
    subsystem = struct.unpack_from("<H", data, e_lfanew + 24 + 68)[0] if e_lfanew + 24 + 70 <= len(data) else 0
    if subsystem == 1:
        kind = "native driver"
    elif characteristics & 0x2000:
        kind = "DLL"
    else:
        kind = "executable"
    return f"{bits} {kind}"


def _sniff_script_language(text: str, ext: str) -> Optional[str]:
    if ext in SCRIPT_EXTENSIONS:
        return SCRIPT_EXTENSIONS[ext]
    head = text[:6000].lower()
    if "#@~^" in head:
        return "vbscript"
    if "hta:application" in head or ("<script" in head and ("vbscript" in head or "jscript" in head)):
        return "hta"
    if "<job" in head and "<script" in head:
        return "wsf"
    if re.search(r"\b(invoke-expression|iex\s*\(|new-object\s+net\.webclient|\$env:|-encodedcommand|set-executionpolicy|\[system\.convert\])", head):
        return "powershell"
    if re.search(r"(wscript\.shell|createobject\s*\(|dim\s+\w+\s*(,|$)|end\s+sub|on\s+error\s+resume\s+next)", head, re.M):
        return "vbscript"
    if re.search(r"(activexobject|wscript\.createobject|string\.fromcharcode|\bfunction\s*\w*\s*\(|\bvar\s+\w+\s*=|eval\s*\()", head):
        return "javascript"
    if re.search(r"^\s*@?echo\s+off|^\s*(set|goto|call)\s+\S|%~?dp0", head, re.M):
        return "batch"
    if head.startswith("#!/") and ("sh" in head[:40]):
        return "shell"
    return None


def _zip_kind(path: Path) -> Tuple[str, str]:
    import zipfile
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
    except Exception:
        return "ZIP archive (unreadable)", "archive"
    if "[Content_Types].xml" in names:
        if any(n.startswith("word/") for n in names):
            kind = "docm" if "word/vbaProject.bin" in names else "docx"
        elif any(n.startswith("xl/") for n in names):
            kind = "xlsm" if any(n.startswith("xl/vbaProject") or n.startswith("xl/macrosheets/") for n in names) else "xlsx"
        elif any(n.startswith("ppt/") for n in names):
            kind = "pptm" if "ppt/vbaProject.bin" in names else "pptx"
        else:
            kind = "unknown part set"
        return f"OOXML ({kind})", "office_ooxml"
    if "AndroidManifest.xml" in names:
        return "Android APK (ZIP)", "archive"
    if "META-INF/MANIFEST.MF" in names:
        return "Java JAR (ZIP)", "archive"
    return "ZIP archive", "archive"


def identify_file_type(path: Path, head: bytes, file_size: int) -> Tuple[str, str, Optional[str]]:
    """Returns (detected_type_label, type_family, script_language).
    Content always wins over extension -- the extension is attacker-chosen."""
    ext = path.suffix.lower()

    pe = _pe_label(head)
    if pe:
        return pe, "pe", None
    if head.startswith(b"MZ"):
        return "MS-DOS MZ (no valid PE header)", "other", None
    if head.startswith(b"\x7fELF"):
        return "ELF", "elf", None
    if head.startswith(_OLE2_MAGIC):
        return ("OLE2 (MSI installer)" if ext in (".msi", ".msp") else "OLE2 compound file (legacy Office)"), "office_ole", None
    if head.startswith(b"PK\x03\x04"):
        label, family = _zip_kind(path)
        return label, family, None
    if head.startswith(b"{\\rt"):
        return "RTF document", "rtf", None
    if head.startswith(_LNK_MAGIC):
        return "Windows Shortcut (LNK)", "lnk", None
    if head.startswith(_ONENOTE_MAGIC):
        return "OneNote section (.one)", "onenote", None
    pdf_at = head[:1024].find(b"%PDF-")
    if pdf_at != -1:
        version = head[pdf_at + 5:pdf_at + 8].decode("ascii", errors="ignore")
        return f"PDF {version}" + (f" (header at offset {pdf_at})" if pdf_at else ""), "pdf", None
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7-Zip archive", "archive", None
    if head.startswith(b"Rar!\x1a\x07"):
        return "RAR archive", "archive", None
    if head.startswith(b"MSCF"):
        return "Microsoft Cabinet (CAB)", "archive", None
    if head.startswith(b"\x1f\x8b"):
        return "GZIP archive", "archive", None
    if head.startswith(b"vhdxfile"):
        return "VHDX disk image", "disk_image", None
    if head.startswith(b"conectix"):
        return "VHD disk image", "disk_image", None
    if head.startswith(b"ITSF"):
        return "Compiled HTML Help (CHM)", "other", None
    if len(head) >= 0x8006 and head[0x8001:0x8006] == b"CD001":
        return "ISO9660 disk image", "disk_image", None
    if len(head) >= 0x8006 and head[0x8001:0x8006] in (b"BEA01", b"NSR02", b"NSR03"):
        return "UDF disk image", "disk_image", None
    if ext in (".vhd", ".img", ".iso") and file_size > 1_000_000:
        return f"Disk image ({ext}, unrecognised filesystem)", "disk_image", None

    if looks_like_text(head):
        if ext == ".psd1":
            # Module manifests are data (cmdlet export lists), not executable code.
            return "PowerShell module manifest (data)", "other", None
        text = read_text_any_encoding(head)
        lang = _sniff_script_language(text, ext)
        if lang:
            return f"Script ({lang})", "script", lang
        return "Text", "other", None
    return "Unknown binary data", "other", None


def route_for_family(family: str) -> str:
    return _ROUTE_BY_FAMILY.get(family, "none")


def sanitize_csv_cell(val: Any) -> Any:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR, LF)."""
    if not isinstance(val, str):
        return val
    cleaned = val.replace("\r", " ").replace("\n", " ")
    if (
        (val and val[0] in ("=", "+", "-", "@", "\t", "\r", "\n"))
        or (cleaned and cleaned[0] in ("=", "+", "-", "@", "\t"))
        or cleaned.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + cleaned
    return cleaned


_RTLO = "\u202e"
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")


def name_deception_indicators(filename: str, family: str, detected_type: str) -> List[Dict[str, str]]:
    """ATT&CK T1036.002 (Right-to-Left Override), T1036.007 (Double File
    Extension), T1036.008 (Masquerade File Type) checks on the filename
    against what the content actually is."""
    indicators: List[Dict[str, str]] = []
    lower = filename.lower()
    ext = Path(lower).suffix

    bidi_match = _BIDI_RE.search(filename)
    if bidi_match:
        codepoints = ", ".join(f"U+{ord(c):04X}" for c in sorted(set(_BIDI_RE.findall(filename))))
        ind_type = "Right-to-Left Override in Filename" if _RTLO in filename else "Bidirectional Control Character in Filename"
        indicators.append({"type": ind_type, "severity": "Critical",
                           "detail": f"Filename contains Unicode bidi control character(s) ({codepoints}) to visually spoof its extension (T1036.002): {filename!r}"})

    parts = lower.rsplit(".", 2)
    if len(parts) == 3:
        inner_ext, outer_ext = "." + parts[1].strip(), "." + parts[2]
        if inner_ext in DOCUMENT_LURE_EXTENSIONS and (outer_ext in EXECUTABLE_EXTENSIONS or outer_ext in SCRIPT_EXTENSIONS or outer_ext in (".lnk", ".hta")):
            indicators.append({"type": "Double File Extension", "severity": "High",
                               "detail": f"'{filename}' poses as {inner_ext} but is {outer_ext} (T1036.007)."})
    if re.search(r"\s{5,}\.[a-z0-9]{2,4}$", lower) or re.search("[\u2000-\u200f\u3000]", filename):
        indicators.append({"type": "Whitespace-Padded Extension", "severity": "High",
                           "detail": f"Filename pads whitespace/invisible characters before the real extension to hide it: {filename!r}"})

    expected = _EXPECTED_FAMILIES.get(ext)
    if expected and family not in expected:
        dangerous_content = family in ("pe", "elf", "script", "lnk", "onenote", "disk_image")
        severity = "High" if dangerous_content else ("Low" if family == "other" else "Medium")
        if ext in (".doc", ".dot") and family == "rtf":
            severity = "Low"
        indicators.append({"type": "Extension / Content Mismatch", "severity": severity,
                           "detail": f"Extension '{ext}' but content is {detected_type} (T1036.008)."})
    elif not ext and family in ("pe", "script"):
        indicators.append({"type": "Executable Without Extension", "severity": "Medium",
                           "detail": f"{detected_type} with no file extension -- common for staged second-stage payloads."})
    return indicators


# ---------------------------------------------------------------------------
# IOC extraction
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"'<>\)\]\}\\^`|]{4,300}", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
_TLDS = (
    "com|net|org|info|biz|io|co|me|us|uk|de|fr|ru|su|cn|br|in|ir|kp|nl|pl|ua|by|kz|tr|vn|jp|kr|"
    "xyz|top|club|online|site|tk|ml|ga|cf|gq|pw|cc|ws|to|ly|onion|shop|live|icu|vip|app|dev|cloud|"
    "link|click|space|website|fun|store|tech|pro|work|rest|buzz|monster|cyou|sbs|lol|zip|mov"
)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,12}(?:%s)\b" % _TLDS, re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]{1,63}\.){1,12}[a-z]{2,24}\b", re.IGNORECASE)
_REG_RE = re.compile(r"\b(?:HKLM|HKCU|HKCR|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS)(?::)?\\[^\s\"'<>|*]{3,200}", re.IGNORECASE)
_WINPATH_RE = re.compile(r"(?:\b[A-Za-z]:\\|%[A-Za-z_]+%\\|\\\\[A-Za-z0-9._-]+\\)[^\s\"'<>|*?\r\n]{2,200}")
_WALLET_RE = re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,59}|4[0-9AB][1-9A-HJ-NP-Za-km-z]{93})\b")

# Infrastructure that appears in almost every legitimate binary/document
# (certificate CRL/OCSP endpoints, XML schema namespaces) -- not IOCs.
_BENIGN_DOMAIN_SUFFIXES = (
    "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "w3.org", "xmlsoap.org",
    "openxmlformats.org", "purl.org", "adobe.com", "digicert.com", "verisign.com", "symantec.com",
    "symcb.com", "symcd.com", "globalsign.com", "globalsign.net", "sectigo.com", "comodoca.com",
    "usertrust.com", "thawte.com", "entrust.net", "godaddy.com", "letsencrypt.org", "msocsp.com",
    "apache.org", "mozilla.org", "python.org", "ietf.org", "iana.org", "example.com", "schemas.microsoft.com",
)
_FILE_EXT_TLD_COLLISIONS = {".zip", ".mov"}  # real TLDs, but far more often filenames


def _is_benign_domain(domain: str) -> bool:
    d = domain.lower().rstrip(".")
    return any(d == s or d.endswith("." + s) for s in _BENIGN_DOMAIN_SUFFIXES)


def _plausible_ip(ip: str) -> bool:
    octets = [int(o) for o in ip.split(".")]
    if octets[0] in (0, 255) or ip.startswith("127.") or ip == "1.0.0.0":
        return False
    # Assembly/file version strings ("6.0.0.0", "10.0.19041.1" fragments)
    if octets[0] < 20 and octets[2] == 0 and octets[3] == 0:
        return False
    return True


def extract_iocs(texts: Iterable[str], cap: int = 50) -> ExtractedIOCSet:
    urls, domains, ips, emails, regs, paths, wallets = ([] for _ in range(7))
    seen: Dict[str, set] = {k: set() for k in ("u", "d", "i", "e", "r", "p", "w")}

    def _add(bucket: List[str], key: str, value: str):
        v = value.strip().rstrip(".,;:'\")")
        if v and v.lower() not in seen[key] and len(bucket) < cap:
            seen[key].add(v.lower())
            bucket.append(v)

    for text in texts:
        if not text:
            continue
        for m in _URL_RE.finditer(text):
            url = m.group(0)
            try:
                host = urlparse(url).hostname or ""
            except ValueError:
                host = ""
            if not _is_benign_domain(host):
                _add(urls, "u", url)
        for m in _DOMAIN_RE.finditer(text):
            d = m.group(0)
            if Path(d).suffix.lower() in _FILE_EXT_TLD_COLLISIONS or _is_benign_domain(d):
                continue
            _add(domains, "d", d.lower())
        for m in _IPV4_RE.finditer(text):
            if _plausible_ip(m.group(0)):
                _add(ips, "i", m.group(0))
        for m in _EMAIL_RE.finditer(text):
            if not _is_benign_domain(m.group(0).split("@", 1)[1]):
                _add(emails, "e", m.group(0))
        for m in _REG_RE.finditer(text):
            _add(regs, "r", m.group(0))
        for m in _WINPATH_RE.finditer(text):
            _add(paths, "p", m.group(0))
        for m in _WALLET_RE.finditer(text):
            _add(wallets, "w", m.group(0))
    return ExtractedIOCSet(urls=urls, domains=domains, ipv4=ips, emails=emails,
                           registry_keys=regs, file_paths=paths, crypto_wallets=wallets)


def merge_iocs(sets: Iterable[ExtractedIOCSet], cap: int = 200) -> ExtractedIOCSet:
    merged: Dict[str, List[str]] = {f: [] for f in ExtractedIOCSet.__fields__}
    seen: Dict[str, set] = {f: set() for f in merged}
    for s in sets:
        if s is None:
            continue
        for field_name in merged:
            for v in getattr(s, field_name, []) or []:
                if v.lower() not in seen[field_name] and len(merged[field_name]) < cap:
                    seen[field_name].add(v.lower())
                    merged[field_name].append(v)
    return ExtractedIOCSet(**merged)


def ioc_count(iocs: ExtractedIOCSet) -> int:
    return len(iocs.urls) + len(iocs.domains) + len(iocs.ipv4) + len(iocs.crypto_wallets)


# ---------------------------------------------------------------------------
# Behaviour keyword table (macros / scripts / PDF JavaScript / LNK args)
# ---------------------------------------------------------------------------
# (regex, label, description, ATT&CK id, severity, applies_to)
# applies_to: set of languages ("vba", "powershell", "javascript", "vbscript",
# "batch", "hta", "wsf", "lnk", "pdfjs") or {"*"} for all.
_ALL = {"*"}
BEHAVIOR_RULES: List[Tuple[re.Pattern, str, str, Optional[str], str, set]] = [
    # --- auto-execution triggers (Office) ---
    (re.compile(r"\b(Auto_?Open|AutoExec|AutoNew|Document_Open|DocumentOpen|Workbook_Open|Workbook_Activate|"
                r"Document_ContentControlOnEnter|InkPicture1_Painted|Auto_Close|Document_Close|Workbook_BeforeClose)\b", re.I),
     "AutoExec trigger", "Macro runs automatically when the document is opened/closed", "T1204.002", "High", {"vba"}),
    # --- execution ---
    (re.compile(r"\b(WScript\.Shell|Shell\.Application|ShellExecute|\.Run\s*\(|\.Exec\s*\(|\bShell\s*\(|Shell\s+\")", re.I),
     "Command execution", "Spawns a process / shell command", "T1059", "Low", {"vba", "vbscript", "javascript", "hta", "wsf"}),
    (re.compile(r"Win32_Process[^\n]{0,60}\bCreate\b|\bCreate\b[^\n]{0,60}Win32_Process|Invoke-(?:Wmi|Cim)Method[^\n]{0,80}Win32_Process", re.I),
     "WMI process creation", "Uses WMI to create a process (parent-PID decoupling)", "T1047", "Medium", _ALL),
    (re.compile(r"\b(Invoke-Expression|\bIEX\b|\.InvokeScript|Invoke-Command\s+-ScriptBlock|\[ScriptBlock\]::Create)", re.I),
     "Dynamic code execution", "Executes a dynamically built PowerShell string", "T1059.001", "Medium", {"powershell", "lnk", "batch", "vba", "hta"}),
    (re.compile(r"\beval\s*\(|new\s+Function\s*\(|\bExecute(Global)?\s*\(|\bExecuteStatement\b", re.I),
     "Dynamic code execution", "Evaluates a dynamically built code string", "T1059.007", "Medium", {"javascript", "vbscript", "hta", "wsf", "pdfjs", "vba"}),
    (re.compile(r"\bpowershell(\.exe)?\b|\bpwsh(\.exe)?\b", re.I),
     "PowerShell invocation", "Launches PowerShell from another interpreter", "T1059.001", "Low", {"vba", "vbscript", "javascript", "hta", "wsf", "batch", "lnk"}),
    (re.compile(r"\s-(?:w|wi|win|window|windowstyle)\s+(?:h|hid|hidden|1)\b|-nop\b|-noni\b|-noprofile\b|-ep\s+bypass|-exec(?:utionpolicy)?\s+bypass", re.I),
     "Stealthy PowerShell flags", "Hidden window / no profile / execution-policy bypass", "T1059.001", "High", {"powershell", "batch", "lnk", "vba", "vbscript", "javascript", "hta"}),
    (re.compile(r"-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I),
     "Encoded PowerShell command", "Base64 -EncodedCommand payload", "T1027.010", "High", _ALL),
    # --- download / ingress ---
    (re.compile(r"(DownloadString|DownloadFile|DownloadData|Net\.WebClient|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|Start-BitsTransfer|"
                r"MSXML2\.(Server)?XMLHTTP|WinHttp\.WinHttpRequest|URLDownloadToFile|Microsoft\.XMLHTTP)", re.I),
     "Remote payload download", "Fetches content from the network", "T1105", "Medium", _ALL),
    # A download and its execution on the same line is a cradle, not a capability.
    (re.compile(r"\b(?:IEX|Invoke-Expression)\b[^\n]{0,250}(?:DownloadString|DownloadData|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b|Net\.WebClient)"
                r"|(?:DownloadString|DownloadData|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b)[^\n]{0,250}\|\s*(?:IEX|Invoke-Expression)\b", re.I),
     "Download cradle", "Downloads code and executes it in memory in one statement", "T1059.001", "Critical", _ALL),
    (re.compile(r"\bcertutil(\.exe)?\b.*(-urlcache|-decode|-f\b)|\bbitsadmin(\.exe)?\b.*/transfer|\bcurl(\.exe)?\s+-[a-z]*o", re.I),
     "LOLBin download/decode", "certutil/bitsadmin/curl used to fetch or decode a payload", "T1105", "High", _ALL),
    (re.compile(r"(ADODB\.Stream|\.SaveToFile|\.Write\s*\(|Out-File|Set-Content|\[IO\.File\]::WriteAll)", re.I),
     "Writes file to disk", "Drops content to disk", "T1105", "Low", {"vba", "vbscript", "javascript", "hta", "wsf", "powershell"}),
    # --- signed binary proxy execution ---
    (re.compile(r"\bmshta(\.exe)?\b", re.I), "mshta proxy execution", "Runs HTA/script via mshta", "T1218.005", "High", _ALL),
    (re.compile(r"\bregsvr32(\.exe)?\b.*(/i:|scrobj|/s)", re.I), "regsvr32 proxy execution", "Squiblydoo-style regsvr32 abuse", "T1218.010", "High", _ALL),
    (re.compile(r"\brundll32(\.exe)?\b", re.I), "rundll32 proxy execution", "Executes a DLL export via rundll32", "T1218.011", "Low", _ALL),
    (re.compile(r"\bmsiexec(\.exe)?\b.*(/q|https?://)", re.I), "msiexec remote install", "Silent/remote MSI install", "T1218.007", "High", _ALL),
    (re.compile(r"\b(wscript|cscript)(\.exe)?\b", re.I), "Windows Script Host", "Launches WSH to run a script", "T1059.005", "Low", {"batch", "lnk", "powershell", "vba"}),
    # --- in-memory / native code ---
    (re.compile(r"(Reflection\.Assembly\]::Load|\[System\.Reflection\.Assembly\]::Load|Assembly\.Load\s*\()", re.I),
     "Reflective .NET load", "Loads a .NET assembly from memory", "T1620", "Critical", _ALL),
    (re.compile(r"\b(VirtualAlloc|VirtualProtect|RtlMoveMemory|CreateThread|WriteProcessMemory|CreateRemoteThread|EnumSystemLocales[AW]?|CallWindowProc)\b", re.I),
     "Native API / shellcode", "Calls memory-allocation/thread APIs typical of shellcode runners", "T1106", "Critical", {"vba", "powershell", "vbscript", "javascript", "hta"}),
    (re.compile(r"\bDeclare\s+(PtrSafe\s+)?(Function|Sub)\b.*\bLib\b", re.I),
     "Win32 API declaration", "Macro declares direct Win32 API imports", "T1106", "Medium", {"vba"}),
    (re.compile(r"\b(ExecuteExcel4Macro|Application\.Run|XLM|=EXEC\(|=CALL\(|=REGISTER\()", re.I),
     "Excel 4.0 / Application.Run", "XLM macro or indirect macro execution", "T1059.005", "High", {"vba"}),
    # --- defense evasion ---
    (re.compile(r"(AmsiUtils|amsiInitFailed|AmsiScanBuffer|amsi\.dll)", re.I), "AMSI bypass", "Disables the Antimalware Scan Interface", "T1562.001", "Critical", _ALL),
    (re.compile(r"(Set-MpPreference|Add-MpPreference).*(Disable|Exclusion)", re.I), "Defender tampering", "Disables Defender or adds exclusions", "T1562.001", "Critical", _ALL),
    (re.compile(r"(FromBase64String|\batob\s*\(|base64\s+-d|\bDecodeBase64\b|Base64Decode)", re.I),
     "Base64 decoding", "Decodes an embedded base64 blob at runtime", "T1140", "Medium", _ALL),
    (re.compile(r"(GzipStream|DeflateStream|IO\.Compression)", re.I), "Compressed payload", "Decompresses an embedded payload in memory", "T1140", "Medium", _ALL),
    (re.compile(r"\[char\]\s*(?:\(\s*)?(?:0x[0-9a-f]+|\d+)|Chr[WB]?\s*\(\s*\d+\s*\)|String\.fromCharCode", re.I),
     "Char-code obfuscation", "Builds strings from character codes to defeat signatures", "T1027", "Medium", _ALL),
    (re.compile(r"\bStrReverse\s*\(|-join\s*\(\s*\$\w+\[\s*-1\s*\.\.|\.reverse\(\)\.join", re.I),
     "String reversal", "Reverses strings to hide keywords", "T1027", "Medium", _ALL),
    (re.compile(r"(wevtutil(\.exe)?\s+cl|Clear-EventLog|Remove-EventLog)", re.I), "Log clearing", "Clears Windows event logs", "T1070.001", "High", _ALL),
    # --- persistence ---
    (re.compile(r"\\(Microsoft\\Windows\\CurrentVersion\\Run|RunOnce)\b|reg(\.exe)?\s+add\s+.*\\Run\b|New-ItemProperty.*\\Run\b", re.I),
     "Run key persistence", "Writes a registry Run/RunOnce entry", "T1547.001", "High", _ALL),
    (re.compile(r"\bschtasks(\.exe)?\s+/create|Register-ScheduledTask|New-ScheduledTask", re.I), "Scheduled task persistence", "Creates a scheduled task", "T1053.005", "High", _ALL),
    (re.compile(r"\\Start Menu\\Programs\\Startup|shell:startup", re.I), "Startup folder persistence", "Drops into the Startup folder", "T1547.001", "High", _ALL),
    (re.compile(r"\bsc(\.exe)?\s+create\b|New-Service\b", re.I), "Service creation", "Creates a Windows service", "T1543.003", "High", _ALL),
    # --- impact / credential access / discovery ---
    (re.compile(r"(vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|bcdedit(\.exe)?.*recoveryenabled\s+no|wbadmin\s+delete)", re.I),
     "Shadow copy / recovery deletion", "Inhibits system recovery (ransomware precursor)", "T1490", "Critical", _ALL),
    (re.compile(r"(sekurlsa|Invoke-Mimikatz|mimikatz|lsadump|procdump.*lsass|comsvcs(\.dll)?.*MiniDump)", re.I),
     "Credential dumping", "References credential-dumping tooling", "T1003", "Critical", _ALL),
    (re.compile(r"\bnet(\.exe)?\s+(user|localgroup)\s+.*/add\b", re.I), "Account creation", "Creates a local account / adds to a group", "T1136.001", "High", _ALL),
    (re.compile(r"\b(whoami|systeminfo|ipconfig\s+/all|nltest|net\s+view|Get-WmiObject\s+Win32_ComputerSystem)\b", re.I),
     "Host discovery", "Enumerates host / domain information", "T1082", "Low", _ALL),
    # --- PDF JavaScript exploit-associated APIs ---
    (re.compile(r"(util\.printf|Collab\.(collectEmailInfo|getIcon)|media\.newPlayer|spell\.customDictionaryOpen|getAnnots|this\.exportDataObject|app\.launchURL)", re.I),
     "Exploit-associated Acrobat API", "Acrobat JavaScript API historically abused by PDF exploits/droppers", "T1203", "Critical", {"pdfjs"}),
    (re.compile(r"\bunescape\s*\(|%u[0-9a-f]{4}%u[0-9a-f]{4}", re.I), "Heap-spray / unescape", "unescape()/%u-encoded shellcode pattern", "T1203", "High", {"pdfjs", "javascript", "hta"}),
]

_LANGUAGE_ALIAS = {"hta": "hta", "wsf": "wsf", "python": "python", "shell": "shell"}
# Rules that only mean something when they repeat (a single [char]65 is
# normal code; dozens of them is obfuscation).
_MIN_MATCHES = {"Char-code obfuscation": 6}


def scan_behaviors(text: str, language: str, max_hits: int = 60) -> List[Dict[str, Any]]:
    """Returns [{keyword, description, technique_id, severity, sample}] --
    one entry per rule label that matched, with the first matching excerpt."""
    hits: List[Dict[str, Any]] = []
    seen_labels = set()
    if not text:
        return hits
    lang = _LANGUAGE_ALIAS.get(language, language)
    for pattern, label, description, technique, severity, applies in BEHAVIOR_RULES:
        if "*" not in applies and lang not in applies:
            continue
        if label in seen_labels:
            continue
        m = pattern.search(text)
        if not m:
            continue
        min_matches = _MIN_MATCHES.get(label, 1)
        if min_matches > 1:
            count = 0
            for _ in pattern.finditer(text):
                count += 1
                if count >= min_matches:
                    break
            if count < min_matches:
                continue
        seen_labels.add(label)
        sample = text[max(0, m.start() - 40): m.end() + 60].replace("\r", " ").replace("\n", " ")
        hits.append({
            "keyword": label, "description": f"{description} -- e.g. …{sample[:200]}…",
            "technique_id": technique, "severity": severity,
        })
        if len(hits) >= max_hits:
            break
    # Combination rule: each step alone is ordinary admin scripting; all three
    # together in one script is the classic dropper chain.
    labels = {h["keyword"] for h in hits}
    executes = labels & {"Command execution", "WMI process creation", "mshta proxy execution", "regsvr32 proxy execution",
                         "rundll32 proxy execution", "Windows Script Host", "PowerShell invocation"}
    if "Remote payload download" in labels and "Writes file to disk" in labels and executes:
        hits.append({"keyword": "Download-write-execute chain", "technique_id": "T1105",
                     "severity": "Critical",
                     "description": f"Downloads content, writes it to disk and executes it ({', '.join(sorted(executes))}) -- dropper behaviour."})
    return hits


def behavior_score(behaviors: Iterable[Dict[str, Any]]) -> int:
    points = {"Critical": 30, "High": 15, "Medium": 6, "Low": 1}
    return min(100, sum(points.get(b.get("severity", "Low"), 1) for b in behaviors))


# ---------------------------------------------------------------------------
# ISO9660 (+ Joliet) reader -- enough to list and extract members of the
# ISO lure containers commonly used to bypass Mark-of-the-Web (T1553.005).
# ---------------------------------------------------------------------------

class Iso9660Reader:
    SECTOR = 2048

    def __init__(self, path: Path):
        self.path = path
        self.block_size = self.SECTOR
        self.root_extent = None
        self.root_size = None
        self.joliet = False
        self._parse_volume_descriptors()

    def _read(self, f, offset: int, size: int) -> bytes:
        f.seek(offset)
        return f.read(size)

    def _parse_volume_descriptors(self):
        primary = None
        joliet = None
        with open(self.path, "rb") as f:
            for i in range(16, 64):
                vd = self._read(f, i * self.SECTOR, self.SECTOR)
                if len(vd) < 190 or vd[1:6] != b"CD001":
                    break
                vd_type = vd[0]
                if vd_type == 255:
                    break
                if vd_type == 1 and primary is None:
                    primary = vd
                elif vd_type == 2 and vd[88:91] in (b"%/@", b"%/C", b"%/E"):
                    joliet = vd
        vd = joliet or primary
        if vd is None:
            raise ValueError("No ISO9660 primary volume descriptor")
        self.joliet = vd is joliet
        raw_block_size = struct.unpack_from("<H", vd, 128)[0] or self.SECTOR
        if raw_block_size not in (512, 1024, 2048, 4096):
            raise ValueError(f"Invalid ISO9660 block size: {raw_block_size}")
        self.block_size = raw_block_size
        root = vd[156:156 + 34]
        self.root_extent = struct.unpack_from("<I", root, 2)[0]
        self.root_size = struct.unpack_from("<I", root, 10)[0]

    def _decode_name(self, raw: bytes) -> str:
        if self.joliet:
            name = raw.decode("utf-16-be", errors="ignore")
        else:
            name = raw.decode("ascii", errors="ignore")
        return name.split(";")[0].rstrip(".") or name

    def walk(self, max_entries: int = 2000, max_depth: int = 8,
             max_dirs: int = 500, max_dir_bytes: int = 32 * 1024 * 1024) -> List[Dict[str, Any]]:
        """[{path, size, extent, is_dir}] for every file (directories not
        returned), bounded so a malformed/cyclic image can't hang triage."""
        out: List[Dict[str, Any]] = []
        visited = set()
        dirs_read = 0
        dir_bytes_read = 0
        with open(self.path, "rb") as f:
            stack = [("", self.root_extent, self.root_size, 0)]
            while stack and len(out) < max_entries and dirs_read < max_dirs:
                prefix, extent, size, depth = stack.pop()
                if extent in visited or depth > max_depth or size > 16 * 1024 * 1024:
                    continue
                if dir_bytes_read + size > max_dir_bytes:
                    continue
                visited.add(extent)
                dirs_read += 1
                data = self._read(f, extent * self.block_size, size)
                dir_bytes_read += len(data)
                pos = 0
                while pos < len(data) and len(out) < max_entries:
                    rec_len = data[pos]
                    if rec_len == 0:
                        pos = (pos // self.block_size + 1) * self.block_size
                        continue
                    rec = data[pos:pos + rec_len]
                    pos += rec_len
                    if len(rec) < 34:
                        break
                    name_len = rec[32]
                    raw_name = rec[33:33 + name_len]
                    if raw_name in (b"\x00", b"\x01"):
                        continue
                    child_extent = struct.unpack_from("<I", rec, 2)[0]
                    child_size = struct.unpack_from("<I", rec, 10)[0]
                    is_dir = bool(rec[25] & 0x02)
                    hidden = bool(rec[25] & 0x01)
                    name = self._decode_name(raw_name)
                    child_path = f"{prefix}/{name}" if prefix else name
                    if is_dir:
                        stack.append((child_path, child_extent, child_size, depth + 1))
                    else:
                        out.append({"path": child_path, "size": child_size, "extent": child_extent,
                                    "hidden": hidden, "is_dir": False})
        return out

    def read_member(self, entry: Dict[str, Any], max_bytes: int) -> bytes:
        with open(self.path, "rb") as f:
            return self._read(f, entry["extent"] * self.block_size, min(entry["size"], max_bytes))


# ---------------------------------------------------------------------------
# Intake manifest access (how every child agent gets its targets)
# ---------------------------------------------------------------------------

def load_intake_manifest(staging_root: Path) -> Optional[FileIntakeManifest]:
    path = Path(staging_root) / INTAKE_MANIFEST_FILENAME
    if not path.is_file():
        return None
    try:
        return FileIntakeManifest(**json.loads(path.read_text(encoding="utf-8")))
    except Exception:
        return None


def ensure_intake_manifest(staging_root: Path) -> FileIntakeManifest:
    """Standalone-run fallback: a child agent run on its own (python -m ...)
    builds the manifest itself rather than requiring the intake agent first.
    Lazy import to avoid a module cycle."""
    manifest = load_intake_manifest(staging_root)
    if manifest is not None:
        return manifest
    from .file_intake import build_intake_manifest
    manifest = build_intake_manifest(Path(staging_root))
    try:
        (Path(staging_root) / INTAKE_MANIFEST_FILENAME).write_text(
            json.dumps(manifest.dict(), indent=2, default=str), encoding="utf-8")
    except Exception:
        pass
    return manifest


def targets_for(manifest: FileIntakeManifest, route: Optional[str] = None,
                families: Optional[Iterable[str]] = None, include_duplicates: bool = False) -> List[FileIntakeRecord]:
    fams = set(families) if families else None
    out = []
    for r in manifest.records:
        if not include_duplicates and r.duplicate_of:
            continue
        if route and r.analysis_route != route:
            continue
        if fams and r.type_family not in fams:
            continue
        out.append(r)
    return out


def read_target_bytes(record: FileIntakeRecord, max_bytes: int = MAX_ANALYSIS_BYTES) -> bytes:
    try:
        with open(record.staged_path, "rb") as f:
            return f.read(max_bytes)
    except OSError:
        return b""


def describe(record: FileIntakeRecord) -> str:
    """Short provenance string appended to justifications so the analyst
    sees the original evidence path, not just the staging copy."""
    bits = []
    if record.original_path:
        bits.append(f"original: {record.original_path}")
    if record.parent_container:
        bits.append(f"extracted from {record.parent_container}")
    if record.handoff_source_agent:
        bits.append(f"handed off by {record.handoff_source_agent}")
    if record.hashes.sha256:
        bits.append(f"sha256 {record.hashes.sha256[:16]}…")
    return f" [{'; '.join(bits)}]" if bits else ""
