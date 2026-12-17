"""
Script Deobfuscation Analyzer -- Hybrid (deterministic deobfuscation -> LLM).

Child of the Document & Script Sub-Master. Targets the intake `script`
route: PowerShell, JavaScript/JScript, VBScript, HTA, Batch, WSF (language
sniffed from content, not just extension).

Deterministic layer -- iterative "peel the onion" (bounded rounds), each
successful transform recorded as a DeobfuscationLayer so the analyst can
see exactly how the final payload was recovered:

  * PowerShell -EncodedCommand (any accepted prefix: -e/-en/-enc/-ec ...)
    -> base64 -> UTF-16LE
  * [Convert]::FromBase64String('...') / atob('...') -> base64 (UTF-8 or
    UTF-16LE), then gzip / raw-deflate if the script wraps it in
    GzipStream / DeflateStream (the classic Invoke-Obfuscation 'compress')
  * -f format-operator reordering: ("{1}{0}" -f 'ell','sh') -> 'shell'
  * [char]NN / [char[]](..) -join, String.fromCharCode(..), Chr()/ChrW()
  * String-concatenation collapse: 'a'+'b', "a" & "b"
  * StrReverse("...") and PowerShell backtick escapes (I`E`X), Batch '^'
    carets, JS \\xNN / \\uNNNN escapes
  * Detection only (no safe generic decoder): Microsoft Script Encoder
    (#@~^ ... ^#~@ -- .vbe/.jse), Batch %VAR:~n,m% substring obfuscation

Then the shared ATT&CK keyword table (file_common.BEHAVIOR_RULES) runs over
the original AND every decoded layer, plus IOC extraction.

LLM layer (only for scripts that scored or needed deobfuscation): finishes
whatever the transforms could not, and explains the execution chain.

The transforms here are also reused by lnk_container_analysis.py on LNK
command-line arguments (deobfuscate()).
"""
import asyncio
import base64
import binascii
import json
import re
import sys
import zlib
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from core.base_agent import BaseHITLAgent
from core.models import BehaviorIndicator, DeobfuscationLayer, FileIntakeRecord, ScriptAnalysisReport
from core.utils import locate_staging_directory
from . import file_common as fc

AGENT_NAME = "Script_Deobfuscation_Analyzer"
MAX_SCRIPTS = 80
MAX_SCRIPT_CHARS = 2_000_000
MAX_ROUNDS = 6
LLM_SCRIPT_CHARS = 8_000
MAX_DECOMPRESSED_BYTES = 10_000_000  # hard cap on gzip/deflate output per base64 blob

SCRIPT_SYSTEM_PROMPT = (
    "You are a script-malware analyst (PowerShell, JScript, VBScript, HTA, Batch, WSF). Each script comes with "
    "its original excerpt, every deterministic deobfuscation layer already peeled (technique + output), the "
    "ATT&CK-mapped behaviours matched, and extracted IOCs. Finish the deobfuscation where the layers stop "
    "(variable substitution, custom XOR/char-shift loops, split/join tricks, Invoke-Obfuscation token/AST "
    "obfuscation), then explain the full execution chain: how it is launched, what it downloads or decodes, "
    "what it writes and where, what persistence or defence evasion it sets up, and the final payload. Name the "
    "loader/framework only if the evidence is specific (e.g. Cobalt Strike stager, Empire launcher, "
    "GootLoader). Report one anomalies_found entry per distinct malicious behaviour using the script's "
    "'filepath' value VERBATIM; include the decoded command line in 'justification' when you recover one. "
    "Do not repeat deterministic findings; never invent code, URLs or paths not present in the input."
)

_ENC_CMD_RE = re.compile(r"-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})", re.I)
_B64_CALL_RE = re.compile(r"(?:FromBase64String|atob|DecodeBase64|Base64Decode)\s*\(\s*(?:\$\w+\s*=\s*)?[\"']([A-Za-z0-9+/\s]{16,}={0,2})[\"']", re.I)
_FORMAT_RE = re.compile(r"\(\s*[\"']((?:\{\d{1,4}\}){2,})[\"']\s*-f\s*((?:[\"'][^\"']*[\"']\s*,\s*)*[\"'][^\"']*[\"'])\s*\)", re.I)
_CHAR_SEQ_RE = re.compile(r"(?:\[char\]\s*(?:\(\s*)?(?:0x[0-9a-f]{1,6}|\d{1,7})\s*(?:\)\s*)?(?:\+\s*)?){3,}", re.I)
_CHAR_ONE_RE = re.compile(r"\[char\]\s*(?:\(\s*)?(0x[0-9a-f]{1,6}|\d{1,7})", re.I)
_CHAR_ARRAY_RE = re.compile(r"\[char\[\]\]\s*\(\s*((?:(?:0x[0-9a-f]{1,6}|\d{1,7})\s*,\s*){3,}(?:0x[0-9a-f]{1,6}|\d{1,7}))\s*\)\s*-join\s*[\"']{2}", re.I)
_FROMCHARCODE_RE = re.compile(r"String\.fromCharCode\s*\(\s*((?:\d{1,7}\s*,\s*)*\d{1,7})\s*\)", re.I)
_CHR_RE = re.compile(r"Chr[WB]?\s*\(\s*(\d{1,7})\s*\)", re.I)
_CONCAT_SQ_RE = re.compile(r"'([^'\n]{0,200})'\s*\+\s*'([^'\n]{0,200})'")
_CONCAT_DQ_RE = re.compile(r"\"([^\"\n]{0,200})\"\s*[+&]\s*\"([^\"\n]{0,200})\"")
_STRREVERSE_RE = re.compile(r"StrReverse\s*\(\s*\"([^\"]{4,})\"\s*\)", re.I)
_JS_ESC_RE = re.compile(r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})")
_BACKTICK_RE = re.compile(r"`(?=[A-Za-z])")
_SCRIPT_ENCODER_RE = re.compile(r"#@~\^[A-Za-z0-9+/]{6}==")
_BATCH_SUBSTR_RE = re.compile(r"%[A-Za-z_][A-Za-z0-9_]*:~-?\d{1,7},-?\d{1,7}%")


def _bounded_decompress(raw: bytes, wbits: int, limit: int = MAX_DECOMPRESSED_BYTES) -> Optional[bytes]:
    """Incremental zlib/gzip/raw-deflate decompression that never produces
    more than `limit` bytes (decompression-bomb guard). Output beyond the cap
    is discarded. Returns None when the input ends before the end-of-stream
    marker without hitting the cap (same as zlib.decompress raising on a
    truncated stream); raises zlib.error on corrupt data."""
    d = zlib.decompressobj(wbits)
    out = bytearray()
    data = raw
    while len(out) < limit:
        chunk = d.decompress(data, limit - len(out))
        out += chunk
        if d.eof:
            return bytes(out)
        data = d.unconsumed_tail
        if not data or not chunk:
            break
    return bytes(out) if len(out) >= limit else None


def _b64_to_text(blob: str) -> Optional[Tuple[str, str]]:
    blob = re.sub(r"\s+", "", blob)
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None
    if raw[:2] == b"\x1f\x8b":
        try:
            unzipped = _bounded_decompress(raw, zlib.MAX_WBITS | 16)  # gzip container
            if unzipped is not None:
                return unzipped.decode("utf-8", errors="ignore"), "base64+gzip"
        except Exception:
            pass
    try:
        inflated = _bounded_decompress(raw, -15)  # raw deflate
        if inflated:
            return fc.read_text_any_encoding(inflated), "base64+deflate"
    except zlib.error:
        pass
    if raw.startswith(b"MZ"):
        return "<embedded PE payload>", "base64->PE"
    text = fc.read_text_any_encoding(raw)
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    if text and printable / max(len(text), 1) > 0.9:
        return text, "base64"
    return None


def _to_int(tok: str) -> int:
    tok = tok.strip().lower()
    try:
        return int(tok, 16) if tok.startswith("0x") else int(tok)
    except ValueError:
        return -1


def _safe_chr(n: int) -> str:
    return chr(n) if 0 <= n < 0x110000 else "?"


def _apply_once(text: str, seen: set) -> Tuple[str, List[DeobfuscationLayer]]:
    layers: List[DeobfuscationLayer] = []
    decoded_payloads: List[str] = []

    for m in [m for m in _ENC_CMD_RE.finditer(text) if m.group(1) not in seen][:10]:
        seen.add(m.group(1))
        try:
            raw = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4))
            dec = raw.decode("utf-16le", errors="ignore")
            if dec.strip():
                layers.append(DeobfuscationLayer(technique="powershell -EncodedCommand (base64/UTF-16LE)", output_excerpt=dec[:1500]))
                decoded_payloads.append(dec)
        except (binascii.Error, ValueError):
            continue

    for m in [m for m in _B64_CALL_RE.finditer(text) if m.group(1) not in seen][:10]:
        seen.add(m.group(1))
        res = _b64_to_text(m.group(1))
        if res:
            dec, how = res
            layers.append(DeobfuscationLayer(technique=f"FromBase64String/atob ({how})", output_excerpt=dec[:1500]))
            decoded_payloads.append(dec)

    new = text

    def _format(m: re.Match) -> str:
        order_strs = re.findall(r"\{(\d{1,4})\}", m.group(1))
        if not order_strs or len(order_strs) > 256:
            return m.group(0)
        try:
            order = [int(x) for x in order_strs]
        except ValueError:
            return m.group(0)
        args = re.findall(r"[\"']([^\"']*)[\"']", m.group(2))
        try:
            if sum(len(args[i]) for i in order) > 64_000:
                return m.group(0)
            return "'" + "".join(args[i] for i in order) + "'"
        except IndexError:
            return m.group(0)
    replaced = _FORMAT_RE.sub(_format, new)
    if replaced != new:
        layers.append(DeobfuscationLayer(technique="-f format-operator reordering", output_excerpt=replaced[:800]))
        new = replaced

    def _char_seq(m: re.Match) -> str:
        return "'" + "".join(_safe_chr(_to_int(c)) for c in _CHAR_ONE_RE.findall(m.group(0))) + "'"
    replaced = _CHAR_SEQ_RE.sub(_char_seq, new)
    replaced = _CHAR_ARRAY_RE.sub(lambda m: "'" + "".join(_safe_chr(_to_int(c)) for c in m.group(1).split(",")) + "'", replaced)
    replaced = _FROMCHARCODE_RE.sub(lambda m: "'" + "".join(_safe_chr(_to_int(c)) for c in m.group(1).split(",")) + "'", replaced)
    replaced = _CHR_RE.sub(lambda m: "\"" + _safe_chr(_to_int(m.group(1))).replace("\"", "\"\"") + "\"", replaced)
    if replaced != new:
        layers.append(DeobfuscationLayer(technique="char-code reconstruction ([char]/fromCharCode/Chr)", output_excerpt=replaced[:800]))
        new = replaced

    replaced = _STRREVERSE_RE.sub(lambda m: "\"" + m.group(1)[::-1] + "\"", new)
    if replaced != new:
        layers.append(DeobfuscationLayer(technique="StrReverse()", output_excerpt=replaced[:800]))
        new = replaced

    for _ in range(20):
        collapsed = _CONCAT_DQ_RE.sub(lambda m: "\"" + m.group(1) + m.group(2) + "\"", _CONCAT_SQ_RE.sub(lambda m: "'" + m.group(1) + m.group(2) + "'", new))
        if collapsed == new:
            break
        if not any(l.technique == "string concatenation collapse" for l in layers):
            layers.append(DeobfuscationLayer(technique="string concatenation collapse", output_excerpt=""))
        new = collapsed
    for l in layers:
        if l.technique == "string concatenation collapse":
            l.output_excerpt = new[:800]

    if new.count("`") > 10:
        replaced = _BACKTICK_RE.sub("", new)
        if replaced != new:
            layers.append(DeobfuscationLayer(technique="PowerShell backtick-escape removal", output_excerpt=replaced[:800]))
            new = replaced
    if new.count("^") > 15:
        replaced = re.sub(r"\^(?=[A-Za-z0-9])", "", new)
        if replaced != new:
            layers.append(DeobfuscationLayer(technique="Batch caret-escape removal", output_excerpt=replaced[:800]))
            new = replaced
    if len(_JS_ESC_RE.findall(new)) > 10:
        replaced = _JS_ESC_RE.sub(lambda m: _safe_chr(int(m.group(1) or m.group(2), 16)), new)
        layers.append(DeobfuscationLayer(technique="\\xNN/\\uNNNN escape decoding", output_excerpt=replaced[:800]))
        new = replaced

    if decoded_payloads:
        new = new + "\n\n# ---- decoded payloads ----\n" + "\n".join(decoded_payloads)
    return new, layers


def deobfuscate(text: str, max_rounds: int = MAX_ROUNDS) -> Tuple[str, List[DeobfuscationLayer]]:
    """Repeatedly applies every transform until nothing changes (bounded).
    Returns (fully-expanded text, layers in the order they were peeled)."""
    all_layers: List[DeobfuscationLayer] = []
    current = text[:MAX_SCRIPT_CHARS]
    seen: set = set()
    for round_no in range(max_rounds):
        nxt, layers = _apply_once(current, seen)
        if not layers or nxt == current:
            break
        for l in layers:
            l.technique = f"round {round_no + 1}: {l.technique}"
        all_layers.extend(layers)
        current = nxt[:MAX_SCRIPT_CHARS * 2]
    return current, all_layers[:40]


def obfuscation_score(text: str) -> int:
    """Cheap heuristics in the spirit of Revoke-Obfuscation's feature set."""
    if not text:
        return 0
    score = 0
    longest = max((len(l) for l in text.splitlines()), default=0)
    if longest > 1000:
        score += 20
    if longest > 5000:
        score += 10
    sample = text[:200_000]
    entropy = fc.shannon_entropy(sample.encode("utf-8", errors="ignore"))
    if entropy > 5.2:
        score += 15
    symbols = sum(1 for c in sample if c in "`^+&'\"{}[]()$%")
    if symbols / max(len(sample), 1) > 0.25:
        score += 20
    if len(re.findall(r"\[char\]|Chr[WB]?\(|fromCharCode", sample, re.I)) > 10:
        score += 15
    if re.search(r"[A-Za-z0-9+/]{400,}={0,2}", sample):
        score += 20
    if sample.count("`") > 30:
        score += 10
    return min(100, score)


# Layer techniques that are encodings in their own right (vs. char-code /
# concatenation / format, which are also everyday coding style -- slmgr.vbs
# uses Chr(13) & Chr(10) -- and only count when they HIDE something).
STRONG_DECODING = ("EncodedCommand", "FromBase64String", "escape decoding", "StrReverse", "backtick-escape", "caret-escape")


def is_strong_layer(technique: str) -> bool:
    return any(s in technique for s in STRONG_DECODING)


def analyze_script(record: FileIntakeRecord) -> Tuple[ScriptAnalysisReport, str]:
    """Pure function. Returns (report, original_text_excerpt)."""
    data = fc.read_target_bytes(record, MAX_SCRIPT_CHARS)
    text = fc.read_text_any_encoding(data)
    language = record.script_language or "unknown"
    expanded, layers = deobfuscate(text)

    behaviors: List[BehaviorIndicator] = []
    lang_key = {"hta": "hta", "wsf": "wsf"}.get(language, language)
    original_hits = fc.scan_behaviors(text, lang_key)
    original_labels = {h["keyword"] for h in original_hits}
    for hit in original_hits:
        behaviors.append(BehaviorIndicator(**hit))
    if layers:
        for hit in fc.scan_behaviors(expanded, lang_key):
            if hit["keyword"] in original_labels:
                continue
            behaviors.append(BehaviorIndicator(**hit))
            # Visible only after decoding = deliberately hidden (T1027).
            behaviors.append(BehaviorIndicator(
                keyword=f"Hidden by obfuscation: {hit['keyword']}", technique_id="T1027",
                severity="Critical" if hit["severity"] == "Critical" else "High",
                description=f"'{hit['keyword']}' is invisible in the original text and only appears after deobfuscation."))
    if _SCRIPT_ENCODER_RE.search(text):
        behaviors.append(BehaviorIndicator(keyword="Microsoft Script Encoder", technique_id="T1027", severity="High",
                                           description="Encoded VBScript/JScript (#@~^ .vbe/.jse) -- decode with a Script Encoder decoder before review."))
    if len(_BATCH_SUBSTR_RE.findall(text)) > 10:
        behaviors.append(BehaviorIndicator(keyword="Batch substring obfuscation", technique_id="T1027", severity="High",
                                           description="Dozens of %VAR:~n,m% substring expansions build the real command at runtime."))

    obf = obfuscation_score(text)
    if obf >= 40 and not any(b.keyword == "Heavy obfuscation" for b in behaviors):
        behaviors.append(BehaviorIndicator(keyword="Heavy obfuscation", technique_id="T1027", severity="Medium",
                                           description=f"Obfuscation heuristics score {obf}/100 (very long lines, symbol density, char-code use, large base64)."))
    iocs = fc.extract_iocs([text, expanded])
    risk = min(100, fc.behavior_score(b.dict() for b in behaviors) + (10 if any(is_strong_layer(l.technique) for l in layers) else 0) + (5 if fc.ioc_count(iocs) else 0))
    report = ScriptAnalysisReport(
        filepath=record.relative_path, language=language, size_bytes=record.size_bytes,
        obfuscation_score=obf, deobfuscation_layers=layers, behaviors=behaviors, iocs=iocs,
        risk_score=risk, status=fc.status_from_score(risk),
    )
    return report, text[:LLM_SCRIPT_CHARS]


class ScriptDeobfuscationAnalyzerAgent(BaseHITLAgent):
    def __init__(self):
        super().__init__(agent_name=AGENT_NAME, system_prompt=SCRIPT_SYSTEM_PROMPT)

    async def process_task(self, staging_root: Path, targets: Optional[List[FileIntakeRecord]] = None):
        staging_root = Path(staging_root)
        if targets is None:
            targets = fc.targets_for(fc.ensure_intake_manifest(staging_root), route="script")
        targets = targets[:MAX_SCRIPTS]
        if not targets:
            response = await self.submit_skipped("No scripts were routed by the File Intake Classifier.")
            response.ai_analysis.update({"_script_reports": [], "_iocs_by_file": {}})
            return response

        results = [(await asyncio.to_thread(analyze_script, rec), rec) for rec in targets]
        anomalies = []
        for (report, _orig), rec in results:
            prov = fc.describe(rec)
            if report.deobfuscation_layers:
                final = report.deobfuscation_layers[-1].output_excerpt
                techniques = {l.technique.split(": ", 1)[-1] for l in report.deobfuscation_layers}
                # Char codes / concatenation / format are everyday style (they score via the
                # "Hidden by obfuscation" behaviours instead); real encodings are intent signals.
                real_decoding = any(is_strong_layer(t) for t in techniques)
                if not real_decoding:
                    severity = "Low"
                else:
                    severity = "Medium" if report.status == "Clean" else "High"
                anomalies.append(fc.make_anomaly(
                    report.filepath, "Obfuscated Script Decoded" if real_decoding else "Code Layers Rebuilt (char codes / concatenation)", severity,
                    f"{len(report.deobfuscation_layers)} deobfuscation layer(s) peeled "
                    f"({', '.join(sorted({l.technique.split(': ', 1)[-1] for l in report.deobfuscation_layers}))[:300]}); "
                    f"last layer: {final[:300]}{prov}",
                    "Review the decoded layers in the raw data panel; block any recovered URL/host.",
                ))
            for b in report.behaviors:
                anomalies.append(fc.make_anomaly(report.filepath, b.keyword, b.severity,
                                                 f"[{report.language}] {b.description} ({b.technique_id or '-'}){prov}",
                                                 "Confirm in the (deobfuscated) script source."))
        reports = [r for (r, _), _ in results]
        deterministic = {
            "agent_name": self.agent_name, "status": fc.max_status(*(r.status for r in reports)),
            "anomalies_found": anomalies,
            "summary": (f"{len(reports)} script(s): {sum(1 for r in reports if r.deobfuscation_layers)} needed deobfuscation, "
                        f"{sum(1 for r in reports if r.status != 'Clean')} scored Suspicious/Critical."),
        }
        parsed = {"staging_root": str(staging_root), "reports": [r.dict() for r in reports]}
        llm_worthy = [(r, orig) for (r, orig), _ in results if r.risk_score >= 15 or r.deobfuscation_layers or r.obfuscation_score >= 40]
        if llm_worthy:
            payload = self._truncate_payload(json.dumps({
                "deterministic_findings": anomalies,
                "scripts": [{"filepath": r.filepath, "language": r.language, "original_excerpt": orig,
                             "deobfuscation_layers": [l.dict() for l in r.deobfuscation_layers[-8:]],
                             "behaviors": [b.dict() for b in r.behaviors], "iocs": r.iocs.dict()} for r, orig in llm_worthy[:15]],
            }, default=str))
            response = await self.run_hybrid_with_hitl(parsed, deterministic, llm_payload=payload)
        else:
            response = await self.run_automated_with_hitl(parsed, deterministic)
        response.ai_analysis["_script_reports"] = [r.dict() for r in reports]
        response.ai_analysis["_iocs_by_file"] = {r.filepath: r.iocs.dict() for r in reports}
        return response


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    root = locate_staging_directory(explicit_path=explicit_path)
    asyncio.run(ScriptDeobfuscationAnalyzerAgent().process_task(root))
