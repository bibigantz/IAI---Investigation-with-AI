"""
Memory Analysis Father Agent.

Execution lifecycle (see docstrings on each sub-module for why):

    Stage 1 (must run first, deterministic, zero LLM tokens):
        Malfind_Correlator  -- scores every raw malfind hit against
                                threads/handles/loaded-modules

    Stage 2 (Stage 1's output feeds Injected Code Analyzer; the other two
             sub-modules are fully independent of Stage 1 and of each other
             -- all three run concurrently via asyncio.gather):
        Injected Code Analyzer  <- consumes Stage 1's ranked candidates
        Process & Thread Mapper <- independent evidence source
        Network Socket Correlator <- independent evidence source

This is the first orchestrator in the codebase to actually run its sub-agents
concurrently (every sibling Father/Master orchestrator awaits its children
strictly sequentially -- see ARCHITECTURE.md's known-gaps list). It's safe to
do here specifically because Stage 2's three agents don't share mutable state
with each other (each pulls its own Volatility3 rows and drives its own HITL
node independently through the bridge) -- Stage 1 -> Stage 2 stays a real
dependency, not something concurrency would break.
"""
import asyncio
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, List, Optional, Tuple

from core.models import (
    InjectedMemoryRegion, MalfindCorrelation, MalwareHandoffPayload, MemoryAnalysisReport,
    ProcessAnomaly, ProcessTreeFinding, SocketCorrelation,
)


def _safe_model(model_cls, data: Any):
    if not isinstance(data, dict):
        return None
    try:
        return model_cls(**data)
    except Exception:
        return None


def _safe_models(model_cls, items: Any) -> list:
    if not isinstance(items, list):
        return []
    out = []
    for item in items:
        obj = _safe_model(model_cls, item)
        if obj is not None:
            out.append(obj)
    return out


_PID_VA_RE = re.compile(r"PID\s+(\d+)\b.*?@\s*(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)


def _extract_pid_va(filepath: Any) -> Optional[Tuple[int, str]]:
    if not isinstance(filepath, str):
        return None
    m = _PID_VA_RE.search(filepath)
    if not m:
        return None
    return (int(m.group(1)), m.group(2).lower())
from core.utils import locate_staging_directory
from ..memory_analysis import volatility_runner as vol
from ..memory_analysis.malfind import InjectedCodeAnalyzerAgent
from ..memory_analysis.malfind_correlator import MalfindCorrelatorAgent
from ..memory_analysis.network import NetworkSocketCorrelatorAgent
from ..memory_analysis.pstree import ProcessTreeMapperAgent


class MemoryAnalysisMaster:
    def __init__(self):
        self.master_name = "Memory_Analysis_Father_Agent"
        self.malfind_correlator = MalfindCorrelatorAgent()
        self.injected_code_analyzer = InjectedCodeAnalyzerAgent()
        self.process_mapper = ProcessTreeMapperAgent()
        self.network_correlator = NetworkSocketCorrelatorAgent()
        # Kept for introspection/tests -- NOT iterated sequentially like the
        # sibling orchestrators' self.sub_agents; see execute_investigation().
        self.sub_agents = [
            self.malfind_correlator, self.injected_code_analyzer,
            self.process_mapper, self.network_correlator,
        ]

    async def execute_investigation(self, staging_dir: str = None, search_root: str = "."):
        staging_root = locate_staging_directory(search_root=search_root, explicit_path=staging_dir)
        image_path = vol.locate_memory_image(staging_root)

        # Stage 1 -- guarded: a failure here must not stop Stage 2's two
        # Malfind-independent agents from running. On failure (raised, or
        # reported status ERROR because Volatility3 failed), correlations
        # stays None so the Injected Code Analyzer falls back to deriving its
        # own candidates (its standalone path) -- and reports ERROR itself if
        # Volatility3 is what broke -- rather than reviewing an empty list
        # that would read as Clean.
        correlations = None
        try:
            malfind_result = await self.malfind_correlator.process_task(staging_root)
            stage1_status = malfind_result.ai_analysis.get("status") if isinstance(malfind_result.ai_analysis, dict) else None
            if stage1_status != "ERROR":
                correlations = self._extract_correlations(malfind_result)
        except Exception as e:
            malfind_result = e
            self._log(f"Stage 1 (Malfind_Correlator) failed: {e} -- continuing with Stage 2.", "ERROR")

        # Stage 2 -- concurrent. A failure in one must not take the others
        # down: return_exceptions=True, then each result is checked below.
        injected_result, process_result, network_result = await asyncio.gather(
            self.injected_code_analyzer.process_task(staging_root, correlations=correlations),
            self.process_mapper.process_task(staging_root),
            self.network_correlator.process_task(staging_root),
            return_exceptions=True,
        )
        for out in (injected_result, process_result, network_result):
            if isinstance(out, asyncio.CancelledError):
                raise out

        return self._compile_master_report(
            staging_root=staging_root,
            image_path=image_path,
            malfind_result=malfind_result,
            injected_result=injected_result,
            process_result=process_result,
            network_result=network_result,
            correlations=correlations or [],
        )

    def _log(self, message: str, level: str = "INFO") -> None:
        try:
            from bridge.hitl_bridge import bridge
            bridge.log_event(self.master_name, message, level=level)
        except Exception:
            print(f"[{self.master_name}][{level}] {message}")

    @staticmethod
    def _extract_correlations(malfind_result) -> List[MalfindCorrelation]:
        raw = malfind_result.raw_data_parsed
        if not isinstance(raw, dict):
            return []
        return _safe_models(MalfindCorrelation, raw.get("correlations", []))

    def _compile_master_report(
        self, staging_root: Path, image_path, malfind_result,
        injected_result, process_result, network_result, correlations: List[MalfindCorrelation],
    ) -> dict:
        detailed_reports = []
        total_anomalies = 0
        critical_findings = []

        # Collect Stage 2 (MalFind_Injected_Code_Analyzer) (pid, va) keys first so
        # Stage 1 (Malfind_Correlator) hits for the same region are not double-counted.
        stage2_malfind_keys = set()
        if not isinstance(injected_result, BaseException) and isinstance(injected_result.ai_analysis, dict):
            s2_anoms = injected_result.ai_analysis.get("anomalies_found", [])
            if isinstance(s2_anoms, list):
                for a in s2_anoms:
                    if isinstance(a, dict):
                        key = _extract_pid_va(a.get("filepath"))
                        if key is not None:
                            stage2_malfind_keys.add(key)

        agent_results = {
            "Malfind_Correlator": malfind_result,
            "MalFind_Injected_Code_Analyzer": injected_result,
            "PsTree_Process_Mapper": process_result,
            "Network_Socket_Correlator": network_result,
        }
        for agent_name, result in agent_results.items():
            if isinstance(result, BaseException):
                detailed_reports.append({"agent_name": agent_name, "status": "ERROR", "error": str(result)})
                continue
            report_dict = result.dict()
            detailed_reports.append(report_dict)
            ai_analysis = result.ai_analysis if isinstance(result.ai_analysis, dict) else {}
            anomalies = ai_analysis.get("anomalies_found", [])
            if not isinstance(anomalies, list):
                anomalies = []
            for anomaly in anomalies:
                if not isinstance(anomaly, dict):
                    continue
                if agent_name == "Malfind_Correlator" and stage2_malfind_keys:
                    key = _extract_pid_va(anomaly.get("filepath"))
                    if key is not None and key in stage2_malfind_keys:
                        continue
                total_anomalies += 1
                if str(anomaly.get("severity") or "").upper() in ("HIGH", "CRITICAL"):
                    critical_findings.append({"agent": result.agent_name, "finding": anomaly})

        process_tree = self._build_process_tree_finding(process_result)
        socket_correlation = self._build_socket_correlation(network_result)
        handoffs = self._extract_handoffs(injected_result)
        injected_regions = self._extract_injected_regions(injected_result)

        report = MemoryAnalysisReport(
            orchestrator=self.master_name,
            staging_root=str(staging_root),
            timestamp=datetime.now().isoformat(),
            memory_image=str(image_path) if image_path else None,
            process_tree=process_tree,
            injected_regions=injected_regions,
            malfind_correlations=correlations,
            socket_correlation=socket_correlation,
            total_anomalies_flagged=total_anomalies,
            critical_findings=critical_findings,
            handoffs_to_malware_analysis=handoffs,
            detailed_agent_reports=detailed_reports,
        )

        report_path = staging_root / "Memory_Analysis_Master_Report.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report.dict(), f, indent=4, default=str)
        return report.dict()

    @staticmethod
    def _build_process_tree_finding(process_result):
        if isinstance(process_result, BaseException):
            return None
        try:
            payload = json.loads(process_result.raw_data_parsed)
        except (TypeError, ValueError):
            return None

        anomalies = _safe_models(ProcessAnomaly, payload.get("automation_flagged_parent_anomalies", []))
        # Fold in anything the LLM caught that the fixed rule table didn't --
        # ForensicAnomaly has no 'pid' field, so best-effort-parse it back out
        # of the filepath text the LLM was asked to report against.
        ai_analysis = process_result.ai_analysis if isinstance(process_result.ai_analysis, dict) else {}
        llm_anomalies = ai_analysis.get("anomalies_found", [])
        if not isinstance(llm_anomalies, list):
            llm_anomalies = []
        for a in llm_anomalies:
            if not isinstance(a, dict):
                continue
            filepath = str(a.get("filepath", ""))
            match = re.search(r"PID\s+(\d+)\s*(?:\(([^)]*)\))?", filepath, re.IGNORECASE)
            proc_anom = _safe_model(ProcessAnomaly, {
                "pid": int(match.group(1)) if match else -1,
                "process_name": match.group(2) if match and match.group(2) else None,
                "ppid": None,
                "anomaly_type": a.get("anomaly_type", "LLM-Flagged Anomaly"),
                "detail": a.get("justification", ""),
                "severity": a.get("severity", "Medium"),
            })
            if proc_anom is not None:
                anomalies.append(proc_anom)

        return _safe_model(ProcessTreeFinding, {
            "total_processes": payload.get("total_processes", 0),
            "hidden_or_unlinked_pids": payload.get("automation_flagged_hidden_pids", []),
            "anomalies": anomalies,
            "anomaly_score": payload.get("automation_anomaly_score", 0.0),
            "process_tree": payload.get("process_tree", []),
        })

    @staticmethod
    def _build_socket_correlation(network_result):
        if isinstance(network_result, BaseException):
            return None
        raw = network_result.raw_data_parsed
        if not isinstance(raw, dict) or "socket_correlation" not in raw:
            return None
        return _safe_model(SocketCorrelation, raw["socket_correlation"])

    @staticmethod
    def _extract_handoffs(injected_result) -> List[MalwareHandoffPayload]:
        if isinstance(injected_result, BaseException):
            return []
        ai_analysis = injected_result.ai_analysis if isinstance(injected_result.ai_analysis, dict) else {}
        regions = ai_analysis.get("_injected_regions", [])
        if not isinstance(regions, list):
            return []
        return _safe_models(MalwareHandoffPayload, [r.get("handoff") for r in regions if isinstance(r, dict) and r.get("handoff")])

    @staticmethod
    def _extract_injected_regions(injected_result):
        if isinstance(injected_result, BaseException):
            return []
        ai_analysis = injected_result.ai_analysis if isinstance(injected_result.ai_analysis, dict) else {}
        regions = ai_analysis.get("_injected_regions", [])
        return _safe_models(InjectedMemoryRegion, regions)


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    master = MemoryAnalysisMaster()
    asyncio.run(master.execute_investigation(staging_dir=explicit_path))
