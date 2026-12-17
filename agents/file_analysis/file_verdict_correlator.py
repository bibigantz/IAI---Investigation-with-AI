"""
File Verdict Correlator -- Pure Automation (zero LLM tokens).

Final stage of the File / Malware Analysis Father Agent (direct child).
Every other File Analysis agent reports *findings*; this one answers the
analyst's actual question -- "which of these files is malicious, and why?"
-- by fusing all of them per file into one auditable verdict, the same
fixed-point-table philosophy as memory_analysis/malfind_correlator.py:

  * Every anomaly is attributed to a file (relative_path join-key, the RE
    agent's function->file map, or original-path/filename fallback) and
    scored once per (agent, anomaly_type): Critical 40 / High 20 / Medium 8
    / Low 2 (all Lows together capped at 8 per file), capped at 60 per agent
    so one noisy agent can't decide alone.
  * +10 when another father agent independently flagged the file (it
    arrived through core/handoff.py).
  * Container propagation: a container inherits half its worst member's
    score (an ISO is as bad as the DLL hidden inside it).
  * Clustering: files sharing an imphash or Rich-header hash are listed as
    similar_files (same builder/toolchain -> likely same campaign).
  * Score -> verdict: >= 60 Critical, >= 20 Suspicious, else Clean.

Outputs one FileVerdict per analysed file, one anomaly per non-Clean file,
an aggregated deduplicated IOC set, and File_Analysis_IOCs.csv for direct
import into a blocklist / TIP.
"""
import csv
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from core.base_agent import BaseHITLAgent
from core.models import ExtractedIOCSet, FileIntakeManifest, FileVerdict, MitreMapping, StaticAnalysisReport
from core.utils import locate_staging_directory
from . import file_common as fc

AGENT_NAME = "File_Verdict_Correlator"
PER_AGENT_CAP = 60
LOW_POINTS_CAP = 8  # informational Low notes alone must never reach Suspicious (20)
HANDOFF_BONUS = 10
IOC_CSV_FILENAME = "File_Analysis_IOCs.csv"
_TECHNIQUE_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")


def _key(s: str) -> str:
    return os.path.normcase(str(s or "").strip().replace("/", "\\"))


def build_resolver(manifest: FileIntakeManifest) -> Dict[str, str]:
    resolver: Dict[str, str] = {}
    name_counts: Dict[str, int] = {}
    for r in manifest.records:
        name_counts[_key(r.filename)] = name_counts.get(_key(r.filename), 0) + 1
    for r in manifest.records:
        target = r.duplicate_of or r.relative_path
        for k in (r.relative_path, r.staged_path, r.original_path):
            if k:
                resolver[_key(k)] = target
        if name_counts[_key(r.filename)] == 1:
            resolver[_key(r.filename)] = target
    return resolver


def _resolve(filepath: str, resolver: Dict[str, str], key_map: Dict[str, str]) -> Optional[str]:
    if filepath in key_map:
        return key_map[filepath]
    k = _key(filepath)
    if k in resolver:
        return resolver[k]
    base = _key(re.split(r"[\\/]", filepath)[-1]) if filepath else ""
    return resolver.get(base)


def correlate(
    manifest: FileIntakeManifest,
    agent_results: Dict[str, Any],
    static_reports: Optional[Dict[str, StaticAnalysisReport]] = None,
    capabilities: Optional[Dict[str, List[MitreMapping]]] = None,
) -> Tuple[List[FileVerdict], ExtractedIOCSet]:
    """Pure function. `agent_results` maps agent_name -> AgentResponse (or
    an Exception / None for agents that failed or didn't run)."""
    static_reports = static_reports or {}
    capabilities = capabilities or {}
    resolver = build_resolver(manifest)
    records = {r.relative_path: r for r in manifest.records if not r.duplicate_of}

    scores: Dict[str, int] = {rel: 0 for rel in records}
    reasons: Dict[str, List[str]] = {rel: [] for rel in records}
    agents_for: Dict[str, set] = {rel: set() for rel in records}
    techniques: Dict[str, set] = {rel: set() for rel in records}
    iocs_for: Dict[str, List[ExtractedIOCSet]] = {rel: [] for rel in records}
    low_points: Dict[str, int] = {}

    for agent_name, result in agent_results.items():
        if result is None or isinstance(result, Exception):
            continue
        analysis = getattr(result, "ai_analysis", None) or {}
        key_map = analysis.get("_file_key_map", {}) or {}
        per_agent_points: Dict[str, int] = {}
        seen: set = set()
        for a in analysis.get("anomalies_found", []) or []:
            if not isinstance(a, dict):
                continue
            rel = _resolve(str(a.get("filepath", "")), resolver, key_map)
            if rel not in records:
                continue
            dedupe = (rel, str(a.get("anomaly_type", "")).lower())
            if dedupe in seen:
                continue
            seen.add(dedupe)
            sev = a.get("severity", "Low")
            pts = fc.SEVERITY_POINTS.get(sev, 0)
            room = PER_AGENT_CAP - per_agent_points.get(rel, 0)
            pts = max(0, min(pts, room))
            if sev == "Low":
                pts = max(0, min(pts, LOW_POINTS_CAP - low_points.get(rel, 0)))
                low_points[rel] = low_points.get(rel, 0) + pts
            per_agent_points[rel] = per_agent_points.get(rel, 0) + pts
            agents_for[rel].add(agent_name)
            techniques[rel].update(_TECHNIQUE_RE.findall(f"{a.get('anomaly_type', '')} {a.get('justification', '')}"))
            if pts:
                scores[rel] += pts
                reasons[rel].append(f"+{pts} [{sev}] {agent_name}: {a.get('anomaly_type')}")
        for rel_or_path, ioc_dict in (analysis.get("_iocs_by_file", {}) or {}).items():
            rel = _resolve(rel_or_path, resolver, {})
            if rel in records and isinstance(ioc_dict, dict):
                try:
                    iocs_for[rel].append(ExtractedIOCSet(**ioc_dict))
                except Exception:
                    pass

    for rel, caps in capabilities.items():
        if rel in techniques:
            techniques[rel].update(c.technique_id for c in caps if c.technique_id)

    for rel, rec in records.items():
        if rec.handoff_source_agent:
            scores[rel] += HANDOFF_BONUS
            reasons[rel].append(f"+{HANDOFF_BONUS} independently flagged upstream by {rec.handoff_source_agent} (cross-agent handoff)")

    # Container propagation, deepest members first so a ZIP inside an ISO
    # passes its score up before the ISO is scored. Iterates over ALL
    # manifest.records (including deduplicated members) so a container holding
    # a duplicate of an already-seen malicious payload still inherits its score.
    all_records = {r.relative_path: r for r in manifest.records}

    def _depth(rec) -> int:
        d, cur = 0, rec
        while cur is not None and cur.parent_container and d < 10:
            d += 1
            cur = all_records.get(cur.parent_container)
        return d

    for rec in sorted(manifest.records, key=_depth, reverse=True):
        parent = rec.parent_container
        if not parent:
            continue
        parent_rec = all_records.get(parent)
        parent_key = (parent_rec.duplicate_of or parent_rec.relative_path) if parent_rec else parent
        member_key = rec.duplicate_of or rec.relative_path
        member_score = scores.get(member_key, 0)
        if parent_key in scores and member_score >= 20:
            bonus = min(30, member_score // 2)
            scores[parent_key] += bonus
            reasons[parent_key].append(f"+{bonus} contains '{rec.filename}' (member score {min(100, member_score)})")
            techniques[parent_key].update(techniques.get(member_key, set()))

    clusters: Dict[str, List[str]] = {}
    for rel, rep in static_reports.items():
        for h in (rep.hashes.imphash, rep.hashes.rich_header_hash):
            if h:
                clusters.setdefault(h, []).append(rel)

    verdicts: List[FileVerdict] = []
    for rel, rec in records.items():
        if rec.analysis_route == "none" and not reasons[rel]:
            continue
        score = min(100, scores[rel])
        rep = static_reports.get(rel)
        own_hashes = [h for h in ((rep.hashes.imphash, rep.hashes.rich_header_hash) if rep else ()) if h]
        similar = sorted({o for h in own_hashes for o in clusters.get(h, []) if o != rel})
        verdicts.append(FileVerdict(
            filepath=rel, original_path=rec.original_path, sha256=rec.hashes.sha256, type_family=rec.type_family,
            score=score, verdict=fc.status_from_score(score), contributing_agents=sorted(agents_for[rel]),
            reasons=reasons[rel][:40], mitre_techniques=sorted(techniques[rel]),
            iocs=fc.merge_iocs(iocs_for[rel], cap=100), handoff_source_agent=rec.handoff_source_agent,
            similar_files=similar[:20],
        ))
    verdicts.sort(key=lambda v: v.score, reverse=True)
    aggregated = fc.merge_iocs((v.iocs for v in verdicts), cap=500)
    return verdicts, aggregated


def write_ioc_csv(verdicts: Iterable[FileVerdict], staging_root: Path) -> Optional[Path]:
    path = Path(staging_root) / IOC_CSV_FILENAME
    rows = []
    for v in verdicts:
        for field, label in (("urls", "url"), ("domains", "domain"), ("ipv4", "ipv4"), ("emails", "email"),
                             ("crypto_wallets", "wallet"), ("registry_keys", "registry"), ("file_paths", "path")):
            for value in getattr(v.iocs, field):
                rows.append([label, value, v.filepath, v.verdict, v.score])
        if v.sha256 and v.verdict != "Clean":
            rows.append(["sha256", v.sha256, v.filepath, v.verdict, v.score])
    try:
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["type", "value", "source_file", "file_verdict", "file_score"])
            for row in rows:
                w.writerow([fc.sanitize_csv_cell(c) for c in row])
        return path
    except OSError:
        return None


class FileVerdictCorrelatorAgent(BaseHITLAgent):
    """Pure automation -- never calls execute_llm_analysis()."""

    def __init__(self):
        super().__init__(
            agent_name=AGENT_NAME,
            system_prompt="Deterministic automation agent -- this system prompt is unused. See agents/file_analysis/file_verdict_correlator.py.",
            include_event_context=False,
        )

    async def process_task(self, staging_root: Path, manifest: Optional[FileIntakeManifest] = None,
                           agent_results: Optional[Dict[str, Any]] = None,
                           static_reports: Optional[Dict[str, StaticAnalysisReport]] = None,
                           capabilities: Optional[Dict[str, List[MitreMapping]]] = None):
        staging_root = Path(staging_root)
        manifest = manifest or fc.ensure_intake_manifest(staging_root)
        agent_results = agent_results or {}
        if not manifest.records:
            response = await self.submit_skipped("No files were analysed -- nothing to correlate.")
            response.ai_analysis.update({"_file_verdicts": [], "_aggregated_iocs": ExtractedIOCSet().dict()})
            return response

        verdicts, aggregated = correlate(manifest, agent_results, static_reports, capabilities)
        csv_path = write_ioc_csv(verdicts, staging_root)

        anomalies = []
        for v in verdicts:
            if v.verdict == "Clean":
                continue
            sev = "Critical" if v.verdict == "Critical" else ("High" if v.score >= 40 else "Medium")
            ioc_bits = [f"{len(getattr(v.iocs, f))} {f}" for f in ("urls", "domains", "ipv4") if getattr(v.iocs, f)]
            anomalies.append(fc.make_anomaly(
                v.filepath, f"File Verdict: {v.verdict} (score {v.score})", sev,
                f"{'; '.join(v.reasons[:6])}"
                + (f"; ATT&CK: {', '.join(v.mitre_techniques[:12])}" if v.mitre_techniques else "")
                + (f"; IOCs: {', '.join(ioc_bits)}" if ioc_bits else "")
                + (f"; similar: {', '.join(v.similar_files[:3])}" if v.similar_files else "")
                + (f" [original: {v.original_path}]" if v.original_path else ""),
                "Contain hosts where this hash/path exists; block extracted IOCs; escalate Critical verdicts for full RE.",
            ))
        counts = {s: sum(1 for v in verdicts if v.verdict == s) for s in ("Critical", "Suspicious", "Clean")}
        status = "Critical" if counts["Critical"] else ("Suspicious" if counts["Suspicious"] else "Clean")
        deterministic = {
            "agent_name": self.agent_name, "status": status, "anomalies_found": anomalies,
            "summary": (f"{len(verdicts)} file verdict(s): {counts['Critical']} Critical, {counts['Suspicious']} Suspicious, "
                        f"{counts['Clean']} Clean; {fc.ioc_count(aggregated)} network IOC(s)"
                        + (f" exported to {IOC_CSV_FILENAME}" if csv_path else "") + "."),
        }
        parsed = {"staging_root": str(staging_root), "verdicts": [v.dict() for v in verdicts[:300]],
                  "aggregated_iocs": aggregated.dict(), "ioc_csv": str(csv_path) if csv_path else None}
        response = await self.run_automated_with_hitl(parsed, deterministic)
        response.ai_analysis["_file_verdicts"] = [v.dict() for v in verdicts]
        response.ai_analysis["_aggregated_iocs"] = aggregated.dict()
        return response


if __name__ == "__main__":
    import asyncio
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    root = locate_staging_directory(explicit_path=explicit_path)
    asyncio.run(FileVerdictCorrelatorAgent().process_task(root))
