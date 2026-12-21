"""
Office Macro & Document Analyzer -- Hybrid (deterministic rules -> LLM).

Child of the Document & Script Sub-Master. Targets the intake families
office_ole (.doc/.xls/.ppt/.msi/.msg), office_ooxml (.docx/.docm/.xlsm/...),
rtf and onenote.

Deterministic layer
  * oletools (decalage2/oletools), when installed -- the de-facto standard:
      - olevba.VBA_Parser: detect_vba_macros(), extract_macros() ->
        (filename, stream_path, vba_filename, vba_code), analyze_macros() ->
        (type, keyword, description) with type in AutoExec / Suspicious /
        IOC / Hex String / Base64 String / Dridex String / VBA obfuscated
        Strings, reveal() for the deobfuscated source, XLM detection
      - mraptor.MacroRaptor: AutoExec + Write/Execute verdict
      - msodde: DDE / DDEAUTO field links
      - rtfobj.RtfObjParser: embedded OLE objects / OLE Package in RTF
  * Built-in checks (always run -- oletools doesn't cover all of them):
      - OOXML relationship parts with TargetMode="External": remote template
        injection (attachedTemplate, T1221), external oleObject/MHTML/
        ms-msdt links (CVE-2021-40444 / CVE-2022-30190 'Follina'), frames
      - OOXML vbaProject.bin / xl/macrosheets (XLM) / embeddings / activeX
      - RTF: \\objupdate auto-update, Equation Editor objects
        (CVE-2017-11882 / CVE-2018-0802), OLE Package, '{\\rt' header tricks
      - OneNote: embedded FileDataStoreObject payloads (MZ / script / LNK /
        HTA) -- the 2023 OneNote phishing wave
      - Fallback macro detection + keyword scan when oletools is absent
  * Shared ATT&CK keyword table (file_common.BEHAVIOR_RULES, 'vba')

LLM layer (only for documents that actually carry macro source, DDE or an
external link): explains intent, finishes deobfuscation, extracts the
download-and-execute chain.
"""
import asyncio
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET

from core.base_agent import BaseHITLAgent
from core.models import BehaviorIndicator, FileIntakeRecord, OfficeDocumentReport
from core.utils import locate_staging_directory, safe_xml_fromstring
from . import file_common as fc

AGENT_NAME = "Office_Macro_Analyzer"
OFFICE_FAMILIES = ("office_ole", "office_ooxml", "rtf", "onenote")
MAX_DOCUMENTS = 60
MAX_SOURCE_CHARS = 60_000
LLM_SOURCE_CHARS = 12_000
MAX_OOXML_PART_BYTES = 10_000_000  # uncompressed-size cap per OOXML zip part (decompression-bomb guard)
MAX_OOXML_XML_PARTS = 200

OFFICE_SYSTEM_PROMPT = (
    "You are a malicious-document analyst. You receive Office/RTF/OneNote documents already processed by "
    "deterministic tooling (oletools olevba/mraptor/msodde/rtfobj when available, plus built-in OOXML "
    "relationship, RTF-object and OneNote-payload checks). For each document: read the macro source excerpt "
    "(already partially deobfuscated), the DDE links and external relationships, and explain exactly what "
    "happens when a victim opens it -- the trigger, every decode step, the download URL(s), the dropped file "
    "path(s) and the process finally executed. Finish any deobfuscation the tooling did not (string "
    "concatenation, Chr() chains, StrReverse, Replace() tricks, environment-variable building). Name the "
    "likely delivery technique (VBA dropper, XLM 4.0 macro, remote template injection, Follina/MSDT, "
    "Equation Editor exploit, OneNote embedded payload). Report one anomalies_found entry per distinct "
    "malicious behaviour using the document's 'filepath' value VERBATIM. Do not repeat deterministic findings; "
    "never invent URLs, paths or code that are not in the input."
)

_REL_NS = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_ONENOTE_FILE_GUID = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
_EQUATION_HEX = "4571756174696f6e2e33"  # 'Equation.3'
_PACKAGE_HEX = "5061636b616765"  # 'Package'
_XML_UNSAFE_DTD_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.I)
MAX_OOXML_TOTAL_UNCOMPRESSED = 100_000_000
MAX_OOXML_COMPRESSION_RATIO = 150
MAX_OOXML_MEMBERS = 2000


def _prescreen_ooxml_zip(path: str) -> Tuple[bool, Optional[str]]:
    """Pre-screen an OOXML ZIP container for zip-bomb indicators (excessive
    member count, oversized members, high compression ratio, or excessive total
    uncompressed size) before handing it to oletools."""
    try:
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_OOXML_MEMBERS:
                return False, f"OOXML has {len(infos)} members (limit {MAX_OOXML_MEMBERS})"
            total_uncompressed = 0
            for info in infos:
                if info.file_size > MAX_OOXML_PART_BYTES:
                    return False, f"OOXML member '{info.filename}' declares {info.file_size} bytes uncompressed (limit {MAX_OOXML_PART_BYTES})"
                total_uncompressed += info.file_size
                if total_uncompressed > MAX_OOXML_TOTAL_UNCOMPRESSED:
                    return False, f"OOXML total uncompressed size exceeds {MAX_OOXML_TOTAL_UNCOMPRESSED} bytes"
                if info.file_size > 1_000_000:
                    ratio = info.file_size / max(info.compress_size, 1)
                    if ratio > MAX_OOXML_COMPRESSION_RATIO:
                        return False, f"OOXML member '{info.filename}' has compression ratio {int(ratio)}x (limit {MAX_OOXML_COMPRESSION_RATIO}x)"
    except Exception:
        return True, None
    return True, None


# ---------------------------------------------------------------------------
# oletools layer (optional)
# ---------------------------------------------------------------------------

def _oletools_available() -> bool:
    try:
        import oletools.olevba  # noqa: F401  # type: ignore
        return True
    except Exception:
        return False


def _run_olevba(path: str, report: OfficeDocumentReport, texts: List[str]) -> None:
    from oletools.olevba import VBA_Parser  # type: ignore
    vp = VBA_Parser(path)
    try:
        if vp.detect_vba_macros():
            report.has_vba_macros = True
            sources = []
            for (_fn, _stream, vba_filename, vba_code) in vp.extract_macros():
                code = vba_code if isinstance(vba_code, str) else vba_code.decode("latin-1", errors="ignore")
                if code.strip():
                    sources.append(f"' ---- {vba_filename} ----\n{code}")
            source = "\n".join(sources)
            texts.append(source)
            try:
                revealed = vp.reveal()
                if revealed:
                    texts.append(revealed)
                    source = revealed
            except Exception:
                pass
            report.macro_source_excerpt = source[:MAX_SOURCE_CHARS]
            for kw_type, keyword, description in vp.analyze_macros() or []:
                if kw_type == "AutoExec":
                    if keyword not in report.autoexec_triggers:
                        report.autoexec_triggers.append(keyword)
                elif kw_type == "Suspicious":
                    report.behaviors.append(BehaviorIndicator(keyword=f"olevba: {keyword}", description=description,
                                                              severity="High" if any(k in keyword.lower() for k in ("shell", "exec", "create", "download", "run")) else "Medium"))
                elif kw_type == "IOC":
                    texts.append(keyword)
                elif kw_type in ("Hex String", "Base64 String", "Dridex String", "VBA obfuscated Strings", "VBA string"):
                    report.behaviors.append(BehaviorIndicator(keyword=f"olevba: {kw_type}", description=f"{description}: {keyword[:120]}",
                                                              technique_id="T1027", severity="Medium"))
        detect_xlm = getattr(vp, "detect_xlm_macros", None)
        if callable(detect_xlm):
            try:
                if detect_xlm():
                    report.has_xlm_macros = True
            except Exception:
                pass
    finally:
        try:
            vp.close()
        except Exception:
            pass

    if report.macro_source_excerpt:
        try:
            from oletools import mraptor  # type: ignore
            m = mraptor.MacroRaptor(report.macro_source_excerpt)
            m.scan()
            if m.suspicious:
                report.behaviors.append(BehaviorIndicator(
                    keyword="mraptor: SUSPICIOUS", technique_id="T1204.002", severity="High",
                    description=f"MacroRaptor flags auto-exec + {'write ' if m.write else ''}{'execute' if m.execute else ''} capability."))
        except Exception as e:
            report.analyzer += f"; mraptor failed: {str(e)[:80]}"


def _run_msodde(path: str, report: OfficeDocumentReport) -> None:
    try:
        from oletools import msodde  # type: ignore
        fn = getattr(msodde, "process_maybe_encrypted", None) or getattr(msodde, "process_file")
        text = fn(path)
        if text and text.strip():
            report.dde_links.extend([l.strip()[:300] for l in text.splitlines() if l.strip()][:10])
    except Exception as e:
        report.analyzer += f"; msodde failed (DDE check incomplete): {str(e)[:80]}"


def _run_rtfobj(data: bytes, report: OfficeDocumentReport) -> None:
    try:
        from oletools.rtfobj import RtfObjParser  # type: ignore
        parser = RtfObjParser(data)
        parser.parse()
        for obj in parser.objects[:30]:
            label = "RTF object"
            if getattr(obj, "is_ole", False):
                cls = getattr(obj, "class_name", b"") or b""
                cls = cls.decode("latin-1", errors="ignore") if isinstance(cls, bytes) else str(cls)
                label = f"OLE object class '{cls}'"
                if getattr(obj, "clsid_desc", None):
                    label += f" ({obj.clsid_desc})"
                if getattr(obj, "is_package", False):
                    label += f" OLE Package filename='{getattr(obj, 'filename', '')}'"
            report.embedded_objects.append(label[:300])
    except Exception as e:
        report.analyzer += f"; rtfobj failed (embedded-object check incomplete): {str(e)[:80]}"


# ---------------------------------------------------------------------------
# Built-in layer (always)
# ---------------------------------------------------------------------------

def _read_ooxml_part(zf: zipfile.ZipFile, name: str, limit: int, oversized: List[str]) -> Optional[bytes]:
    """Bounded read of one zip part. The declared UNCOMPRESSED size is checked
    before any decompression, and the stream read itself is capped at `limit`
    bytes, so a high-ratio member can never be fully inflated into memory."""
    info = zf.getinfo(name)
    if info.file_size > MAX_OOXML_PART_BYTES:
        oversized.append(name)
        return None
    with zf.open(info) as fh:
        return fh.read(min(limit, MAX_OOXML_PART_BYTES))


def _ooxml_checks(path: str, report: OfficeDocumentReport, texts: List[str]) -> None:
    try:
        zf = zipfile.ZipFile(path)
    except Exception:
        return
    oversized: List[str] = []
    with zf:
        names = zf.namelist()
        if any(n.lower().endswith("vbaproject.bin") for n in names):
            report.has_vba_macros = True
        if any(n.startswith("xl/macrosheets/") for n in names):
            report.has_xlm_macros = True
        embedded = [n for n in names
                    if n.startswith(("word/embeddings/", "xl/embeddings/", "ppt/embeddings/")) or "/activeX/" in n]
        report.embedded_objects.extend(embedded)
        if embedded:
            report.behaviors.append(BehaviorIndicator(
                keyword="Embedded OOXML object(s)", technique_id="T1204.002", severity="Medium",
                description=f"Document contains {len(embedded)} embedded OLE/ActiveX part(s) "
                            f"({', '.join(embedded[:5])}) -- common payload carrier (OLE Package, executable, nested document)."))
        for n in [x for x in names if x.endswith(".rels")][:MAX_OOXML_XML_PARTS]:
            try:
                blob = _read_ooxml_part(zf, n, 2_000_000, oversized)
                if blob is None:
                    continue
                if _XML_UNSAFE_DTD_RE.search(blob):
                    report.behaviors.append(BehaviorIndicator(
                        keyword="Suspicious XML DTD/Entity Declaration", technique_id="T1027", severity="High",
                        description=f"OOXML part '{n}' contains <!DOCTYPE or <!ENTITY -- skipped XML parsing (XXE/entity-expansion guard)."))
                    continue
                root = safe_xml_fromstring(blob, max_bytes=2_000_000)
            except Exception:
                continue
            for rel in root.iter(f"{_REL_NS}Relationship"):
                if rel.get("TargetMode") != "External":
                    continue
                rtype = (rel.get("Type") or "").rsplit("/", 1)[-1]
                target = rel.get("Target") or ""
                report.external_relationships.append({"part": n, "type": rtype, "target": target[:500]})
                texts.append(target)
        dde_parts = [n for n in names
                     if n in ("word/document.xml", "word/settings.xml") or n.startswith("xl/worksheets/")]
        for n in dde_parts[:MAX_OOXML_XML_PARTS]:
            try:
                blob = _read_ooxml_part(zf, n, 5_000_000, oversized)
                if blob is None:
                    continue
                xml = blob.decode("utf-8", errors="ignore")
            except Exception:
                continue
            for m in re.finditer(r"(DDEAUTO|DDE)\b[^<]{0,300}", xml):
                if "instr" in xml[max(0, m.start() - 200):m.start()].lower() or "fldSimple" in xml[max(0, m.start() - 200):m.start()]:
                    report.dde_links.append(re.sub(r"\s+", " ", m.group(0))[:300])
    if oversized:
        report.analyzer += (f"; skipped {len(oversized)} OOXML part(s) over {MAX_OOXML_PART_BYTES // 1_000_000}MB "
                            f"uncompressed ({', '.join(oversized[:3])})")


def _ole_fallback(data: bytes, report: OfficeDocumentReport, texts: List[str]) -> None:
    """Without oletools we cannot decompress VBA source ([MS-OVBA]), but the
    storage names and many identifiers are still visible in the raw CFB."""
    if "_VBA_PROJECT".encode("utf-16le") in data or b"_VBA_PROJECT" in data or "VBA".encode("utf-16le") + b"\x00\x00" in data:
        report.has_vba_macros = True
    # BIFF8 BOUNDSHEET record (0x0085): lbPlyPos(4) hsState(1) dt(1); dt == 0x01
    # marks an Excel 4.0 macro sheet (hsState 0/1/2 = visible/hidden/very hidden).
    if "Workbook".encode("utf-16le") in data and re.search(rb"\x85\x00[\x08-\xff]\x00[\s\S]{4}[\x00-\x02]\x01", data[:20_000_000]):
        report.has_xlm_macros = True
    texts.append(data.decode("latin-1", errors="ignore"))


def _rtf_checks(data: bytes, report: OfficeDocumentReport) -> None:
    lower = data[:20_000_000].lower()
    if not data.startswith(b"{\\rtf"):
        report.behaviors.append(BehaviorIndicator(keyword="Malformed RTF header", technique_id="T1027", severity="Medium",
                                                  description="Header is '{\\rt' without the full '{\\rtf1' -- Word still opens it, many parsers don't (evasion)."))
    obj_count = lower.count(b"\\object")
    if obj_count:
        report.embedded_objects.append(f"{obj_count} \\object control word(s)")
    if b"\\objupdate" in lower:
        report.behaviors.append(BehaviorIndicator(keyword="\\objupdate", technique_id="T1203", severity="High",
                                                  description="Embedded object auto-updates on open (no user click needed) -- exploit delivery trick."))
    hexblob = re.sub(rb"[^0-9a-f]", b"", lower[:20_000_000]).decode("ascii", errors="ignore")
    if _EQUATION_HEX in hexblob or b"equation.3" in lower or "0002ce02" in hexblob:
        report.behaviors.append(BehaviorIndicator(keyword="Equation Editor object", technique_id="T1203", severity="Critical",
                                                  description="Embedded Microsoft Equation 3.0 object -- CVE-2017-11882 / CVE-2018-0802 exploit carrier."))
    if _PACKAGE_HEX in hexblob:
        report.behaviors.append(BehaviorIndicator(keyword="OLE Package object", technique_id="T1204.002", severity="High",
                                                  description="Embedded OLE Package (drops a file to %TEMP% when activated)."))
    if "d0cf11e0a1b11ae1" in hexblob:
        report.embedded_objects.append("hex-encoded OLE2 compound file inside \\objdata")


def _onenote_checks(data: bytes, report: OfficeDocumentReport) -> None:
    pos = 0
    count = 0
    while count < 50:
        idx = data.find(_ONENOTE_FILE_GUID, pos)
        if idx == -1:
            break
        count += 1
        payload = data[idx + 36: idx + 36 + 4096]  # guid(16) + cbLength(8) + unused(4) + reserved(8)
        head = payload.lstrip(b"\x00")[:400]
        kind = None
        if head.startswith(b"MZ"):
            kind, sev = "PE executable", "Critical"
        elif head.startswith(b"\x4c\x00\x00\x00\x01\x14\x02\x00"):
            kind, sev = "Windows shortcut (LNK)", "Critical"
        elif re.match(rb"\s*(<hta|<html|<script|@echo|powershell|set |dim |on error|function |var |#@~\^)", head, re.I):
            kind, sev = "script/HTA", "Critical"
        elif head.startswith(b"PK\x03\x04"):
            kind, sev = "ZIP archive", "High"
        elif head.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8")):
            kind = None  # ordinary embedded image
        if kind:
            report.embedded_objects.append(f"OneNote embedded file #{count}: {kind}")
            report.behaviors.append(BehaviorIndicator(
                keyword="OneNote embedded payload", technique_id="T1566.001", severity=sev,
                description=f"Embedded {kind} inside the notebook -- victim is lured to double-click it behind a fake 'click to view' button."))
        pos = idx + 16


def _score(report: OfficeDocumentReport) -> int:
    score = 0
    if report.has_vba_macros:
        score += 15
    if report.has_xlm_macros:
        score += 25
    if report.autoexec_triggers:
        score += 20
    if report.dde_links:
        score += 35
    for rel in report.external_relationships:
        t, target = rel.get("type", "").lower(), rel.get("target", "").lower()
        if t in ("attachedtemplate", "oleobject", "frame") or target.startswith(("mhtml:", "ms-msdt:", "\\\\")) or target.endswith("!"):
            score += 35
        elif t != "hyperlink":
            score += 10
    score += fc.behavior_score(b.dict() for b in report.behaviors)
    return min(100, score)


def _external_rel_findings(report: OfficeDocumentReport) -> List[Tuple[str, str, str]]:
    out = []
    for rel in report.external_relationships:
        t, target = rel.get("type", ""), rel.get("target", "")
        tl = target.lower()
        if "ms-msdt:" in tl or (t.lower() == "oleobject" and (tl.startswith("mhtml:") or tl.rstrip().endswith("!"))):
            out.append(("Follina / MSHTML External Object", "Critical",
                        f"External {t} relationship '{target[:200]}' -- CVE-2022-30190 (ms-msdt) / CVE-2021-40444 (MSHTML) pattern (T1203)."))
        elif t.lower() == "attachedtemplate":
            out.append(("Remote Template Injection", "High",
                        f"Document fetches its template from '{target[:200]}' at open time -- template-injection macro delivery (T1221)."))
        elif tl.startswith("\\\\") or tl.startswith("file://"):
            out.append(("UNC External Reference", "High",
                        f"External {t} to UNC path '{target[:200]}' -- leaks NTLM hashes on open (T1187)."))
        elif t.lower() in ("oleobject", "frame", "subdocument"):
            out.append(("External Object Link", "Medium", f"External {t} relationship to '{target[:200]}'."))
    return out


def analyze_document(record: FileIntakeRecord, use_oletools: bool) -> OfficeDocumentReport:
    """Pure function: deterministic analysis of one document."""
    data = fc.read_target_bytes(record)
    fmt = {"office_ole": "OLE2", "office_ooxml": "OOXML", "rtf": "RTF", "onenote": "OneNote"}.get(record.type_family, "Unknown")
    report = OfficeDocumentReport(filepath=record.relative_path, container_format=fmt,
                                  analyzer="oletools" if use_oletools and fmt in ("OLE2", "OOXML", "RTF") else "builtin")
    texts: List[str] = []
    if fmt in ("OLE2", "OOXML") and use_oletools:
        ooxml_safe, unsafe_reason = _prescreen_ooxml_zip(record.staged_path) if fmt == "OOXML" else (True, None)
        if not ooxml_safe:
            report.analyzer = f"builtin (oletools skipped: {unsafe_reason})"
            report.behaviors.append(BehaviorIndicator(
                keyword="Suspicious OOXML Zip Bomb Pattern", technique_id="T1027", severity="Medium",
                description=f"Skipped oletools on OOXML archive: {unsafe_reason}."))
        else:
            try:
                _run_olevba(record.staged_path, report, texts)
            except Exception as e:
                report.analyzer = f"builtin (olevba failed: {str(e)[:80]})"
            _run_msodde(record.staged_path, report)
    if fmt == "OOXML":
        _ooxml_checks(record.staged_path, report, texts)
    elif fmt == "OLE2" and report.analyzer.startswith("builtin"):
        _ole_fallback(data, report, texts)
    elif fmt == "RTF":
        _rtf_checks(data, report)
        if use_oletools:
            _run_rtfobj(data, report)
        texts.append(data[:5_000_000].decode("latin-1", errors="ignore"))
    elif fmt == "OneNote":
        _onenote_checks(data, report)
        texts.extend(fc.extract_ascii_strings(data[:20_000_000], 8) + fc.extract_unicode_strings(data[:20_000_000], 8))

    # Shared ATT&CK keyword table over macro source (or raw text fallback).
    # Raw-bytes fallback text is only trusted when macros/payloads are known
    # to exist -- otherwise ordinary documents/MSI tables produce keyword noise.
    raw_ok = (fmt == "OLE2" and report.has_vba_macros) or (fmt == "OneNote" and report.embedded_objects)
    scan_text = report.macro_source_excerpt or ("\n".join(texts)[:2_000_000] if raw_ok else "")
    known = {b.keyword for b in report.behaviors}
    for hit in fc.scan_behaviors(scan_text, "vba"):
        if hit["keyword"] == "AutoExec trigger" and not report.macro_source_excerpt and fmt == "OLE2":
            # raw-bytes fallback: only trust auto-exec names if macros exist
            if not report.has_vba_macros:
                continue
            report.autoexec_triggers.append("(name seen in raw OLE storage)")
        if hit["keyword"] not in known:
            report.behaviors.append(BehaviorIndicator(**hit))
    if report.macro_source_excerpt:
        for m in re.finditer(r"\b(Auto_?Open|AutoExec|Document_Open|Workbook_Open|Document_Close|Auto_Close)\b", report.macro_source_excerpt, re.I):
            if m.group(1) not in report.autoexec_triggers:
                report.autoexec_triggers.append(m.group(1))

    report.iocs = fc.extract_iocs(texts + report.dde_links + [r["target"] for r in report.external_relationships])
    report.risk_score = _score(report)
    report.status = fc.status_from_score(report.risk_score)
    return report


def _anomalies_for(report: OfficeDocumentReport, record: FileIntakeRecord) -> List[Dict[str, str]]:
    prov = fc.describe(record)
    out = []
    if report.has_vba_macros:
        sev = "High" if report.autoexec_triggers else "Medium"
        out.append(fc.make_anomaly(report.filepath, "VBA Macros Present", sev,
                                   f"{report.container_format} document carries VBA macros"
                                   + (f" with auto-exec trigger(s): {', '.join(report.autoexec_triggers[:5])}" if report.autoexec_triggers else "")
                                   + f" (T1059.005 / T1204.002).{prov}",
                                   "Read the extracted macro source; do not open the document outside an isolated VM."))
    if report.has_xlm_macros:
        out.append(fc.make_anomaly(report.filepath, "Excel 4.0 (XLM) Macros", "High",
                                   f"XLM macro sheet present -- legacy macro language widely abused to evade VBA-focused detection.{prov}",
                                   "Deobfuscate with XLMMacroDeobfuscator."))
    for link in report.dde_links[:5]:
        out.append(fc.make_anomaly(report.filepath, "DDE Field Execution", "High",
                                   f"DDE/DDEAUTO field: {link} (T1559.002).{prov}", "Treat as command execution on open."))
    for t, sev, detail in _external_rel_findings(report):
        out.append(fc.make_anomaly(report.filepath, t, sev, detail + prov, "Block the referenced host/URL and hunt for it in proxy logs."))
    for b in report.behaviors:
        out.append(fc.make_anomaly(report.filepath, b.keyword, b.severity,
                                   f"{b.description}" + (f" ({b.technique_id})" if b.technique_id else "") + prov,
                                   "Confirm in the macro/document source."))
    if report.embedded_objects and not any(b.keyword == "OneNote embedded payload" for b in report.behaviors):
        out.append(fc.make_anomaly(report.filepath, "Embedded Objects", "Low",
                                   f"Embedded objects: {', '.join(report.embedded_objects[:8])}.{prov}",
                                   "Extract with oleobj/rtfobj and analyse each payload."))
    return out


class OfficeMacroAnalyzerAgent(BaseHITLAgent):
    def __init__(self):
        super().__init__(agent_name=AGENT_NAME, system_prompt=OFFICE_SYSTEM_PROMPT)

    async def process_task(self, staging_root: Path, targets: Optional[List[FileIntakeRecord]] = None):
        staging_root = Path(staging_root)
        if targets is None:
            targets = fc.targets_for(fc.ensure_intake_manifest(staging_root), families=OFFICE_FAMILIES)
        targets = targets[:MAX_DOCUMENTS]
        if not targets:
            response = await self.submit_skipped("No Office/RTF/OneNote documents were routed by the File Intake Classifier.")
            response.ai_analysis.update({"_office_reports": [], "_iocs_by_file": {}})
            return response

        use_oletools = _oletools_available()
        reports: List[Tuple[OfficeDocumentReport, FileIntakeRecord]] = []
        for record in targets:
            reports.append((await asyncio.to_thread(analyze_document, record, use_oletools), record))

        anomalies = [a for rep, rec in reports for a in _anomalies_for(rep, rec)]
        status = fc.max_status(*(r.status for r, _ in reports))
        deterministic = {
            "agent_name": self.agent_name, "status": status, "anomalies_found": anomalies,
            "summary": (f"{len(reports)} document(s) analysed ({'oletools' if use_oletools else 'built-in checks only -- pip install oletools for VBA source extraction'}): "
                        f"{sum(1 for r, _ in reports if r.has_vba_macros)} with VBA, {sum(1 for r, _ in reports if r.has_xlm_macros)} with XLM, "
                        f"{sum(1 for r, _ in reports if r.external_relationships)} with external links."),
        }
        parsed = {"staging_root": str(staging_root), "oletools": use_oletools, "reports": [r.dict() for r, _ in reports]}

        llm_worthy = [r for r, _ in reports if r.macro_source_excerpt or r.dde_links or r.external_relationships
                      or any(b.severity == "Critical" for b in r.behaviors)]
        if llm_worthy:
            payload = self._truncate_payload(json.dumps({
                "deterministic_findings": anomalies,
                "documents": [{**r.dict(exclude={"macro_source_excerpt"}),
                               "macro_source_excerpt": (r.macro_source_excerpt or "")[:LLM_SOURCE_CHARS]} for r in llm_worthy],
            }, default=str))
            response = await self.run_hybrid_with_hitl(parsed, deterministic, llm_payload=payload)
        else:
            response = await self.run_automated_with_hitl(parsed, deterministic)
        response.ai_analysis["_office_reports"] = [r.dict() for r, _ in reports]
        response.ai_analysis["_iocs_by_file"] = {r.filepath: r.iocs.dict() for r, _ in reports}
        return response


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    root = locate_staging_directory(explicit_path=explicit_path)
    asyncio.run(OfficeMacroAnalyzerAgent().process_task(root))
