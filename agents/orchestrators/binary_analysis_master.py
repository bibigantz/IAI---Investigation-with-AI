"""
Binary Analysis Sub-Master (child of File_Analysis_Father_Agent).

Mirrors the Windows Forensics sub-masters (execution_artifacts_master.py,
malware_path_master.py): owns a group of closely related leaf agents and
compiles their reports into Binary_Analysis_Report.json.

Lifecycle -- strictly staged, because each stage consumes the previous one:

    1. PE/ELF Static Triage        (pure automation)  -> StaticAnalysisReport per binary
    2. CAPA Capability Mapper      (pure automation)  -> MITRE mappings per binary
                                                         (its offline fallback needs 1's imports)
    3. Conditional gate: only binaries Static Triage did not clear, or for
       which CAPA (not the import heuristic) found Medium+/ATT&CK-mapped
       capabilities, go on -- ranked most suspicious first.
    4. Reverse Engineering & String Analyzer (automation -> LLM) on the
       gated set, or a no-pause SKIPPED result explaining why.

Each stage is individually try/except'd: a crash in CAPA must not cost the
analyst the static results or the RE pass.
"""
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.models import FileIntakeRecord, MitreMapping, StaticAnalysisReport
from ..file_analysis.capability_mapper import CapabilityMapperAgent
from ..file_analysis.pestudio_analysis import PEStaticTriageAgent
from ..file_analysis.reverse_engineering import ReverseEngineeringAndStringAnalyzerAgent

_RANK = {"Critical": 2, "Suspicious": 1, "Clean": 0}


def _mark(node: str, state: str) -> None:
    try:
        from bridge.hitl_bridge import bridge
        bridge.update_node_state(node, state)
    except Exception:
        pass


def _log(source: str, message: str, level: str = "INFO") -> None:
    try:
        from bridge.hitl_bridge import bridge
        bridge.log_event(source, message, level=level)
    except Exception:
        print(f"[{source}][{level}] {message}")


class BinaryAnalysisSubMaster:
    def __init__(self):
        self.master_name = "Binary_Analysis_SubMaster"
        self.static_triage = PEStaticTriageAgent()
        self.capability_mapper = CapabilityMapperAgent()
        self.reverse_engineering = ReverseEngineeringAndStringAnalyzerAgent()
        self.sub_agents = [self.static_triage, self.capability_mapper, self.reverse_engineering]

    async def execute_investigation(self, staging_root: Path, targets: List[FileIntakeRecord]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Returns (report_dict, context). `context` carries the typed objects
        the Father Agent / Verdict Correlator need without re-parsing JSON."""
        staging_root = Path(staging_root)
        _mark(self.master_name, "GREEN")
        errors: Dict[str, str] = {}
        results: Dict[str, Any] = {}

        static_reports: Dict[str, StaticAnalysisReport] = {}
        try:
            static_result = await self.static_triage.process_task(staging_root, targets=targets)
            results[self.static_triage.agent_name] = static_result
            for entry in static_result.ai_analysis.get("_static_reports", []):
                try:
                    static_reports[entry["relative_path"]] = StaticAnalysisReport(**entry["report"])
                except Exception:
                    continue
        except Exception as e:
            errors[self.static_triage.agent_name] = str(e)
            _log(self.master_name, f"Static triage failed: {e}", "ERROR")

        capabilities: Dict[str, List[MitreMapping]] = {}
        try:
            capa_result = await self.capability_mapper.process_task(staging_root, targets=targets, static_reports=static_reports)
            results[self.capability_mapper.agent_name] = capa_result
            for rel, maps in (capa_result.ai_analysis.get("_capabilities_by_file", {}) or {}).items():
                parsed_maps = []
                for m in (maps or []):
                    try:
                        parsed_maps.append(MitreMapping(**m))
                    except Exception:
                        continue
                capabilities[rel] = parsed_maps
        except Exception as e:
            errors[self.capability_mapper.agent_name] = str(e)
            _log(self.master_name, f"Capability mapping failed: {e}", "ERROR")

        gated = self._gate(targets, static_reports, capabilities)
        re_skipped_reason: Optional[str] = None
        try:
            if not targets:
                re_skipped_reason = "No PE/ELF binaries in this run."
                results[self.reverse_engineering.agent_name] = await self.reverse_engineering.submit_skipped(re_skipped_reason)
            elif not gated:
                re_skipped_reason = ("Every binary was cleared by Static Triage and CAPA (no non-Low indicators, no "
                                     "rule-based capabilities) -- Reverse Engineering skipped to save LLM budget.")
                results[self.reverse_engineering.agent_name] = await self.reverse_engineering.submit_skipped(re_skipped_reason)
            else:
                results[self.reverse_engineering.agent_name] = await self.reverse_engineering.process_task(
                    staging_root, targets=gated, static_reports=static_reports, capabilities=capabilities)
        except Exception as e:
            errors[self.reverse_engineering.agent_name] = str(e)
            _log(self.master_name, f"Reverse engineering failed: {e}", "ERROR")

        report = self._compile(staging_root, results, errors, re_skipped_reason, gated)
        _mark(self.master_name, "BLUE")
        context = {"results": results, "static_reports": static_reports, "capabilities": capabilities,
                   "re_skipped_reason": re_skipped_reason, "errors": errors}
        return report, context

    @staticmethod
    def _gate(targets: List[FileIntakeRecord], static_reports: Dict[str, StaticAnalysisReport],
              capabilities: Dict[str, List[MitreMapping]]) -> List[FileIntakeRecord]:
        def caps_signal(rel: str) -> int:
            return sum(1 for c in capabilities.get(rel, []) if c.source != "import-heuristic" and (c.technique_id or c.confidence == "High"))

        chosen = []
        for t in targets:
            rep = static_reports.get(t.relative_path)
            if (rep and rep.status != "Clean") or caps_signal(t.relative_path) or t.handoff_source_agent or t.extension_mismatch:
                chosen.append(t)
        chosen.sort(key=lambda t: (_RANK.get(getattr(static_reports.get(t.relative_path), "status", "Clean"), 0),
                                   caps_signal(t.relative_path), bool(t.handoff_source_agent)), reverse=True)
        return chosen

    def _compile(self, staging_root: Path, results: Dict[str, Any], errors: Dict[str, str],
                 re_skipped_reason: Optional[str], gated: List[FileIntakeRecord]) -> Dict[str, Any]:
        report: Dict[str, Any] = {
            "orchestrator": self.master_name,
            "staging_root": str(staging_root),
            "timestamp": datetime.now().isoformat(),
            "total_anomalies_flagged": 0,
            "critical_findings": [],
            "reverse_engineering_targets": [t.relative_path for t in gated],
            "reverse_engineering_skipped_reason": re_skipped_reason,
            "errors": errors,
            "detailed_agent_reports": [],
        }
        for name in (self.static_triage.agent_name, self.capability_mapper.agent_name, self.reverse_engineering.agent_name):
            if name in errors:
                report["detailed_agent_reports"].append({"agent_name": name, "status": "ERROR", "error": errors[name]})
                continue
            result = results.get(name)
            if result is None:
                continue
            report["detailed_agent_reports"].append(result.dict())
            ai_analysis = result.ai_analysis if isinstance(result.ai_analysis, dict) else {}
            anomalies = ai_analysis.get("anomalies_found", [])
            if not isinstance(anomalies, list):
                anomalies = []
            for a in anomalies:
                if not isinstance(a, dict):
                    continue
                report["total_anomalies_flagged"] += 1
                if str(a.get("severity") or "").upper() in ("HIGH", "CRITICAL"):
                    report["critical_findings"].append({"agent": name, "finding": a})
        try:
            with open(staging_root / "Binary_Analysis_Report.json", "w", encoding="utf-8") as f:
                json.dump(report, f, indent=4, default=str)
        except OSError:
            pass
        return report
