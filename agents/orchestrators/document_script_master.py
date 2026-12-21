"""
Document & Script Sub-Master (child of File_Analysis_Father_Agent).

Owns the four non-binary analyzers. They read disjoint slices of the
intake manifest (Office / PDF / scripts / shortcuts+containers) and share no
mutable state, so -- like Memory Analysis Stage 2 -- they run concurrently
via asyncio.gather(..., return_exceptions=True): one crashing analyzer is
reported as an ERROR entry instead of taking its siblings down. An analyzer
with no matching files returns a no-pause SKIPPED result, so concurrency
only ever produces as many simultaneous HITL prompts as there are file
types actually present. Writes Document_Script_Analysis_Report.json.
"""
import asyncio
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Tuple

from core.models import FileIntakeManifest
from ..file_analysis import file_common as fc
from ..file_analysis.lnk_container_analysis import LnkContainerAnalyzerAgent
from ..file_analysis.office_analysis import OFFICE_FAMILIES, OfficeMacroAnalyzerAgent
from ..file_analysis.pdf_analysis import PdfDocumentAnalyzerAgent
from ..file_analysis.script_analysis import ScriptDeobfuscationAnalyzerAgent
from .binary_analysis_master import _mark


class DocumentScriptSubMaster:
    def __init__(self):
        self.master_name = "Document_Script_SubMaster"
        self.office = OfficeMacroAnalyzerAgent()
        self.pdf = PdfDocumentAnalyzerAgent()
        self.script = ScriptDeobfuscationAnalyzerAgent()
        self.lnk_container = LnkContainerAnalyzerAgent()
        self.sub_agents = [self.office, self.pdf, self.script, self.lnk_container]

    async def execute_investigation(self, staging_root: Path, manifest: FileIntakeManifest) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        staging_root = Path(staging_root)
        _mark(self.master_name, "GREEN")
        office_t = fc.targets_for(manifest, families=OFFICE_FAMILIES)
        pdf_t = fc.targets_for(manifest, families=("pdf",))
        script_t = fc.targets_for(manifest, route="script")
        lnk_t = fc.targets_for(manifest, route="shortcut_container")

        outcomes = await asyncio.gather(
            self.office.process_task(staging_root, targets=office_t),
            self.pdf.process_task(staging_root, targets=pdf_t),
            self.script.process_task(staging_root, targets=script_t),
            self.lnk_container.process_task(staging_root, targets=lnk_t, manifest=manifest),
            return_exceptions=True,
        )
        for outcome in outcomes:
            if isinstance(outcome, asyncio.CancelledError):
                raise outcome
        results: Dict[str, Any] = {}
        errors: Dict[str, str] = {}
        for agent, outcome in zip(self.sub_agents, outcomes):
            if isinstance(outcome, BaseException):
                errors[agent.agent_name] = str(outcome)
            else:
                results[agent.agent_name] = outcome

        report: Dict[str, Any] = {
            "orchestrator": self.master_name,
            "staging_root": str(staging_root),
            "timestamp": datetime.now().isoformat(),
            "targets": {"office": len(office_t), "pdf": len(pdf_t), "script": len(script_t), "shortcut_container": len(lnk_t)},
            "total_anomalies_flagged": 0,
            "critical_findings": [],
            "errors": errors,
            "detailed_agent_reports": [],
        }
        for agent in self.sub_agents:
            name = agent.agent_name
            if name in errors:
                report["detailed_agent_reports"].append({"agent_name": name, "status": "ERROR", "error": errors[name]})
                continue
            result = results[name]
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
            with open(staging_root / "Document_Script_Analysis_Report.json", "w", encoding="utf-8") as f:
                json.dump(report, f, indent=4, default=str)
        except OSError:
            pass
        _mark(self.master_name, "BLUE")
        return report, {"results": results, "errors": errors}
