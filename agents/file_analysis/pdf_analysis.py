"""
PDF Document Analyzer -- Hybrid (deterministic census -> LLM only when
JavaScript is present).

Child of the Document & Script Sub-Master. Stdlib only. The approach is
Didier Stevens' pdfid/pdf-parser triage, automated:

  * Keyword census (pdfid's list): obj/endobj/stream/endstream/xref/trailer/
    startxref, /Page, /Encrypt, /ObjStm, /JS, /JavaScript, /AA, /OpenAction,
    /AcroForm, /JBIG2Decode, /RichMedia, /Launch, /EmbeddedFile, /XFA, /URI,
    /SubmitForm, /GoToR, /GoToE.
  * Name de-obfuscation: PDF names may hex-escape characters ('/J#61vaScript'
    == '/JavaScript'); every name is normalised before counting, and the
    number of escaped names is itself reported (pdfid's "obfuscated" tell).
  * FlateDecode streams are inflated (bounded) and re-scanned -- this is what
    catches keywords hidden inside /ObjStm object streams and JavaScript
    stored in a compressed stream rather than a literal string.
  * Extraction: JavaScript (literal + referenced-object streams), /Launch
    targets (/F, /Win /F + /P params), /URI targets, embedded-file names.
  * Exploit-associated Acrobat JS APIs (util.printf, Collab.getIcon,
    media.newPlayer, ...) via the shared file_common.BEHAVIOR_RULES 'pdfjs'.

Scoring is a fixed, auditable point table (see _score()).
"""
import asyncio
import json
import re
import sys
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from core.base_agent import BaseHITLAgent
from core.models import BehaviorIndicator, FileIntakeRecord, PdfDocumentReport
from core.utils import locate_staging_directory
from . import file_common as fc

AGENT_NAME = "PDF_Document_Analyzer"
MAX_PDFS = 60
MAX_STREAMS = 300
MAX_INFLATE = 5_000_000
MAX_TOTAL_INFLATE = 60_000_000

PDF_KEYWORDS = ["obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref",
                "/Page", "/Encrypt", "/ObjStm", "/JS", "/JavaScript", "/AA", "/OpenAction", "/AcroForm",
                "/JBIG2Decode", "/RichMedia", "/Launch", "/EmbeddedFile", "/XFA", "/URI", "/SubmitForm",
                "/GoToR", "/GoToE"]
_NAME_KEYWORDS = [k for k in PDF_KEYWORDS if k.startswith("/")]
_NAME_RE = re.compile(rb"/[^\s/<>\[\]()%{}]{1,64}")
_HEX_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_STREAM_RE = re.compile(rb"stream\r?\n(.*?)endstream", re.S)
_LITERAL = rb"\((?:\\.|[^\\)]){0,20000}\)"
_JS_LITERAL_START_RE = re.compile(rb"/JS\s*\(")
_JS_REF_RE = re.compile(rb"/JS\s+(\d+)\s+(\d+)\s+R")
MAX_JS_REFS = 50
_URI_RE = re.compile(rb"/URI\s*(" + _LITERAL + rb")", re.S)
_LAUNCH_RE = re.compile(rb"/Launch.{0,400}?/F\s*(" + _LITERAL + rb")(?:.{0,200}?/P\s*(" + _LITERAL + rb"))?", re.S)
_FILESPEC_RE = re.compile(rb"/(?:UF|F)\s*(" + _LITERAL + rb")")
_GOTOR_UNC_RE = re.compile(rb"/(?:GoToR|GoToE|Launch).{0,300}?\(\s*\\\\\\\\", re.S)

PDF_SYSTEM_PROMPT = (
    "You are a malicious-PDF analyst. You receive PDF documents that already went through a pdfid-style "
    "keyword census and stream decompression, plus every JavaScript snippet, /Launch target, URI and embedded "
    "file name extracted from them. Deobfuscate the JavaScript (eval/unescape chains, String.fromCharCode, "
    "heap-spray %u sequences), state whether it targets a specific Acrobat/Reader vulnerability (name the CVE "
    "only if the API pattern makes it specific), and describe what executes or is dropped/opened when the PDF "
    "is viewed. Also judge phishing-lure patterns (single page + external link, credential-form SubmitForm). "
    "Report one anomalies_found entry per distinct behaviour using the document's 'filepath' value VERBATIM. "
    "Do not repeat deterministic findings; never invent code or URLs not present in the input."
)


def _decode_name(raw: bytes) -> Tuple[str, bool]:
    decoded = _HEX_ESCAPE_RE.sub(lambda m: bytes([int(m.group(1), 16)]), raw)
    return decoded.decode("latin-1"), decoded != raw


def _normalize_pdf_names(blob: bytes) -> bytes:
    """Apply hex-escape decoding ONLY to PDF /Name tokens, never globally
    across compressed binary streams (which would corrupt FlateDecode data)."""
    return _NAME_RE.sub(
        lambda m: _HEX_ESCAPE_RE.sub(lambda hm: bytes([int(hm.group(1), 16)]), m.group(0)),
        blob,
    )


def _extract_balanced_literal(blob: bytes, open_pos: int, max_len: int = 100_000) -> Optional[bytes]:
    """Balanced-parenthesis PDF literal string scanner starting at `open_pos`
    (which must point to '('). Handles nested unescaped parens and backslash
    escapes per PDF 1.7 §7.3.4.2."""
    n = len(blob)
    if open_pos >= n or blob[open_pos:open_pos + 1] != b"(":
        return None
    depth = 0
    i = open_pos
    end_limit = min(n, open_pos + max_len)
    while i < end_limit:
        ch = blob[i]
        if ch == 0x5C:  # backslash escape
            i += 2
            continue
        if ch == 0x28:  # '('
            depth += 1
        elif ch == 0x29:  # ')'
            depth -= 1
            if depth == 0:
                return blob[open_pos:i + 1]
        i += 1
    return None


def _find_js_literals(blob: bytes) -> List[str]:
    out: List[str] = []
    for m in _JS_LITERAL_START_RE.finditer(blob):
        lit = _extract_balanced_literal(blob, m.end() - 1)
        if lit:
            out.append(_unescape_literal(lit))
    return out


def _unescape_literal(lit: bytes) -> str:
    body = lit[1:-1] if lit.startswith(b"(") and lit.endswith(b")") else lit
    body = re.sub(rb"\\([nrtbf()\\])", lambda m: {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f"}.get(m.group(1), m.group(1)), body)
    body = re.sub(rb"\\([0-7]{1,3})", lambda m: bytes([int(m.group(1), 8) & 0xFF]), body)
    if body.startswith(b"\xfe\xff"):
        return body[2:].decode("utf-16-be", errors="ignore")
    return body.decode("latin-1", errors="ignore")


def _inflate(blob: bytes) -> Optional[bytes]:
    for candidate in (blob, blob.lstrip(b"\r\n")):
        try:
            d = zlib.decompressobj()
            out = d.decompress(candidate, MAX_INFLATE)
            if out:
                return out
        except zlib.error:
            continue
    return None


def _census(blob: bytes, counts: Dict[str, int]) -> int:
    obfuscated = 0
    for kw in ("obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref"):
        counts[kw] = counts.get(kw, 0) + len(re.findall(rb"(?<![A-Za-z])" + kw.encode() + rb"(?![A-Za-z])", blob))
    for m in _NAME_RE.finditer(blob):
        name, was_escaped = _decode_name(m.group(0))
        if name in _NAME_KEYWORDS or name == "/Page":
            counts[name] = counts.get(name, 0) + 1
            if was_escaped:
                obfuscated += 1
    return obfuscated


def analyze_pdf(record: FileIntakeRecord) -> PdfDocumentReport:
    """Pure function: deterministic analysis of one PDF."""
    data = fc.read_target_bytes(record)
    report = PdfDocumentReport(filepath=record.relative_path)
    header_at = data[:1024].find(b"%PDF-")
    report.header_version = data[header_at + 5:header_at + 8].decode("ascii", errors="ignore") if header_at != -1 else None

    counts: Dict[str, int] = {}
    obfuscated = _census(data, counts)
    blobs = [data]
    total_inflated = 0
    for m in list(_STREAM_RE.finditer(data))[:MAX_STREAMS]:
        if total_inflated > MAX_TOTAL_INFLATE:
            break
        inflated = _inflate(m.group(1))
        if inflated:
            total_inflated += len(inflated)
            report.streams_decoded += 1
            sub_counts: Dict[str, int] = {}
            obfuscated += _census(inflated, sub_counts)
            for k, v in sub_counts.items():
                if k.startswith("/"):
                    counts[k] = counts.get(k, 0) + v
            blobs.append(inflated)
    report.keyword_counts = {k: counts.get(k, 0) for k in PDF_KEYWORDS}
    report.obfuscated_names = obfuscated
    report.encrypted = counts.get("/Encrypt", 0) > 0

    # Normalise hex-escaped PDF /Name tokens only (never globally across raw binary streams).
    norm_blobs = [_normalize_pdf_names(b) for b in blobs]
    js, uris, launches, files = [], [], [], []
    for b in norm_blobs:
        js.extend(_find_js_literals(b))
        for m in _URI_RE.finditer(b):
            uris.append(_unescape_literal(m.group(1)))
        for m in _LAUNCH_RE.finditer(b):
            target = _unescape_literal(m.group(1))
            params = _unescape_literal(m.group(2)) if m.group(2) else ""
            launches.append(f"{target} {params}".strip())
        if b"/EmbeddedFile" in b or b"/Filespec" in b:
            for m in _FILESPEC_RE.finditer(b):
                files.append(_unescape_literal(m.group(1)))
    # /JS n 0 R -> the referenced object's (inflated) stream body (search raw `data`
    # so FlateDecode stream bytes are untouched; deduplicate and cap refs).
    seen_refs = set()
    for m in _JS_REF_RE.finditer(norm_blobs[0]):
        ref_key = (m.group(1), m.group(2))
        if ref_key in seen_refs:
            continue
        seen_refs.add(ref_key)
        if len(seen_refs) > MAX_JS_REFS:
            break
        obj_re = re.compile(rb"(?<!\d)" + m.group(1) + rb"\s+" + m.group(2) + rb"\s+obj(.*?)endobj", re.S)
        o = obj_re.search(data)
        if o:
            sm = _STREAM_RE.search(o.group(1))
            body = (_inflate(sm.group(1)) or sm.group(1)) if sm else o.group(1)
            js.append(body[:50_000].decode("latin-1", errors="ignore"))
    # JavaScript living directly in decompressed streams (no /JS key in the same blob)
    for b in norm_blobs[1:]:
        if re.search(rb"(app\.(alert|launchURL|setTimeOut)|this\.(exportDataObject|getField)|eval\s*\(|unescape\s*\(|String\.fromCharCode)", b[:200_000]):
            js.append(b[:50_000].decode("latin-1", errors="ignore"))

    report.javascript_snippets = list(dict.fromkeys(s.strip() for s in js if s.strip()))[:20]
    report.uris = list(dict.fromkeys(u.strip() for u in uris if u.strip()))[:50]
    report.launch_targets = list(dict.fromkeys(launches))[:20]
    report.embedded_file_names = list(dict.fromkeys(f.strip() for f in files if f.strip()))[:30]

    behaviors: List[BehaviorIndicator] = []
    joined_js = "\n".join(report.javascript_snippets)
    for hit in fc.scan_behaviors(joined_js, "pdfjs"):
        behaviors.append(BehaviorIndicator(**hit))
    if _GOTOR_UNC_RE.search(norm_blobs[0]):
        behaviors.append(BehaviorIndicator(keyword="Remote UNC action", technique_id="T1187", severity="High",
                                           description="GoToR/GoToE/Launch to a UNC path -- leaks NTLM credentials when opened."))
    report.behaviors = behaviors
    report.iocs = fc.extract_iocs(report.uris + report.launch_targets + report.javascript_snippets)
    report.risk_score = _score(report, header_at)
    report.status = fc.status_from_score(report.risk_score)
    return report


def _score(r: PdfDocumentReport, header_at: int) -> int:
    k = r.keyword_counts
    score = 0
    has_js = k.get("/JS", 0) or k.get("/JavaScript", 0) or r.javascript_snippets
    auto = k.get("/OpenAction", 0) or k.get("/AA", 0)
    if has_js:
        score += 30
        if auto:
            score += 20
    if k.get("/Launch", 0):
        score += 35
    if k.get("/EmbeddedFile", 0):
        score += 15
        if any(Path(n.lower()).suffix in fc.RISKY_MEMBER_EXTENSIONS for n in r.embedded_file_names):
            score += 25
    if k.get("/RichMedia", 0):
        score += 15
    if k.get("/XFA", 0):
        score += 10
    if k.get("/JBIG2Decode", 0):
        score += 10
    if k.get("/SubmitForm", 0) or k.get("/GoToR", 0) or k.get("/GoToE", 0):
        score += 10
    if r.obfuscated_names:
        score += 20
    if header_at > 0 or header_at == -1:
        score += 10
    if k.get("/Page", 0) == 1 and r.uris and not has_js:
        score += 10  # single-page link lure
    score += fc.behavior_score(b.dict() for b in r.behaviors)
    return min(100, score)


def _anomalies_for(r: PdfDocumentReport, record: FileIntakeRecord) -> List[Dict[str, str]]:
    prov = fc.describe(record)
    k = r.keyword_counts
    out = []
    if k.get("/JS") or k.get("/JavaScript") or r.javascript_snippets:
        auto = k.get("/OpenAction") or k.get("/AA")
        out.append(fc.make_anomaly(r.filepath, "PDF JavaScript" + (" (auto-run)" if auto else ""), "High" if auto else "Medium",
                                   f"{k.get('/JS', 0)} /JS, {k.get('/JavaScript', 0)} /JavaScript, {k.get('/OpenAction', 0)} /OpenAction, "
                                   f"{k.get('/AA', 0)} /AA keyword(s); {len(r.javascript_snippets)} script(s) extracted (T1204.002).{prov}",
                                   "Review the extracted JavaScript; open only in an isolated reader."))
    for t in r.launch_targets[:5]:
        out.append(fc.make_anomaly(r.filepath, "PDF /Launch Action", "High",
                                   f"Launches '{t[:200]}' (T1204.002).{prov}", "Treat as command execution on open."))
    if k.get("/EmbeddedFile"):
        risky = [n for n in r.embedded_file_names if Path(n.lower()).suffix in fc.RISKY_MEMBER_EXTENSIONS]
        out.append(fc.make_anomaly(r.filepath, "PDF Embedded File", "High" if risky else "Medium",
                                   f"{k.get('/EmbeddedFile')} embedded file(s): {', '.join(r.embedded_file_names[:8]) or 'unnamed'} (T1027.009).{prov}",
                                   "Extract with pdf-parser --object N --filter --raw --dump and analyse the payload."))
    if r.obfuscated_names:
        out.append(fc.make_anomaly(r.filepath, "Obfuscated PDF Names", "High",
                                   f"{r.obfuscated_names} security-relevant name(s) hex-escaped (e.g. /J#61vaScript) to evade keyword scanners (T1027).{prov}",
                                   "Strong intent signal -- legitimate generators don't do this."))
    for kw, sev, why in (("/RichMedia", "Medium", "embedded Flash/media"), ("/XFA", "Medium", "XFA forms (scriptable)"),
                         ("/JBIG2Decode", "Medium", "JBIG2 filter (historic exploit surface, e.g. CVE-2009-0658)"),
                         ("/SubmitForm", "Low", "form submission (credential phishing pattern)"),
                         ("/GoToR", "Low", "remote go-to action"), ("/GoToE", "Low", "embedded go-to action")):
        if k.get(kw):
            out.append(fc.make_anomaly(r.filepath, f"PDF {kw}", sev, f"{k[kw]} occurrence(s): {why}.{prov}", "Inspect the referenced objects."))
    if r.uris and k.get("/Page", 0) == 1 and not r.javascript_snippets:
        out.append(fc.make_anomaly(r.filepath, "Single-Page Link Lure", "Medium",
                                   f"One-page PDF whose purpose is a link: {', '.join(r.uris[:3])} (T1566.002).{prov}",
                                   "Check the URL(s) against proxy logs / threat intel."))
    for b in r.behaviors:
        out.append(fc.make_anomaly(r.filepath, b.keyword, b.severity, f"{b.description} ({b.technique_id or '-'}).{prov}",
                                   "Confirm in the extracted JavaScript."))
    return out


class PdfDocumentAnalyzerAgent(BaseHITLAgent):
    def __init__(self):
        super().__init__(agent_name=AGENT_NAME, system_prompt=PDF_SYSTEM_PROMPT)

    async def process_task(self, staging_root: Path, targets: Optional[List[FileIntakeRecord]] = None):
        staging_root = Path(staging_root)
        if targets is None:
            targets = fc.targets_for(fc.ensure_intake_manifest(staging_root), families=("pdf",))
        targets = targets[:MAX_PDFS]
        if not targets:
            response = await self.submit_skipped("No PDF documents were routed by the File Intake Classifier.")
            response.ai_analysis.update({"_pdf_reports": [], "_iocs_by_file": {}})
            return response

        reports = [(await asyncio.to_thread(analyze_pdf, rec), rec) for rec in targets]
        anomalies = [a for rep, rec in reports for a in _anomalies_for(rep, rec)]
        deterministic = {
            "agent_name": self.agent_name, "status": fc.max_status(*(r.status for r, _ in reports)),
            "anomalies_found": anomalies,
            "summary": (f"{len(reports)} PDF(s): {sum(1 for r, _ in reports if r.javascript_snippets)} with JavaScript, "
                        f"{sum(1 for r, _ in reports if r.launch_targets)} with /Launch, "
                        f"{sum(1 for r, _ in reports if r.keyword_counts.get('/EmbeddedFile'))} with embedded files."),
        }
        parsed = {"staging_root": str(staging_root), "reports": [r.dict() for r, _ in reports]}
        llm_worthy = [r for r, _ in reports if r.javascript_snippets or r.launch_targets]
        if llm_worthy:
            payload = self._truncate_payload(json.dumps({
                "deterministic_findings": anomalies,
                "documents": [{**r.dict(exclude={"javascript_snippets"}),
                               "javascript_snippets": [s[:6000] for s in r.javascript_snippets[:6]]} for r in llm_worthy],
            }, default=str))
            response = await self.run_hybrid_with_hitl(parsed, deterministic, llm_payload=payload)
        else:
            response = await self.run_automated_with_hitl(parsed, deterministic)
        response.ai_analysis["_pdf_reports"] = [r.dict() for r, _ in reports]
        response.ai_analysis["_iocs_by_file"] = {r.filepath: r.iocs.dict() for r, _ in reports}
        return response


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    root = locate_staging_directory(explicit_path=explicit_path)
    asyncio.run(PdfDocumentAnalyzerAgent().process_task(root))
