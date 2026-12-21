"""
File / Malware Analysis Father Agent.

Tree (mirrors the Windows Forensics Father's "sub-masters + direct
children" shape):

    File_Analysis_Father_Agent
    ├── File_Intake_Classifier            (direct, pure automation)     Stage 0
    ├── Binary_Analysis_SubMaster                                       Stage 1 ┐
    │   ├── PeStudio_Static_Triage_Analyzer  (pure automation)                  │
    │   ├── CAPA_Capability_Mapper           (pure automation)                  │
    │   └── Ghidra_Reverse_Engineering_Agent (automation -> LLM, gated)         │ concurrent
    ├── Document_Script_SubMaster                                       Stage 1 │
    │   ├── Office_Macro_Analyzer            (hybrid)                           │
    │   ├── PDF_Document_Analyzer            (hybrid)                           │
    │   ├── Script_Deobfuscation_Analyzer    (hybrid)                           │
    │   └── LNK_Container_Analyzer           (pure automation)                  │
    ├── YARA_Signature_Scanner            (direct, pure automation)     Stage 1 ┘
    └── File_Verdict_Correlator           (direct, pure automation)     Stage 2

Execution lifecycle:

    Stage 0 (blocking): File Intake Classifier walks every non-artifact
        staging category, identifies files by magic bytes, hashes/dedupes,
        records provenance (hash_manifest / handoffs / Mark-of-the-Web),
        extracts ZIP/ISO members, and writes File_Intake_Manifest.json --
        the routing contract every other child reads.

    Stage 1 (concurrent, asyncio.gather(..., return_exceptions=True)): the
        Binary sub-master, the Document & Script sub-master and the YARA
        scanner read disjoint manifest slices (YARA reads all of them,
        read-only) and share no mutable state. Inside the Binary sub-master
        the stages stay sequential because each consumes the previous one
        (static -> CAPA -> gated RE). Children with no matching files return
        a no-pause SKIPPED result, so SUPERVISED mode only prompts for file
        types actually present.

    Stage 2 (blocking): File Verdict Correlator fuses every child's
        findings into one scored verdict per file + an aggregated IOC set.

Dynamic sandbox detonation (the former Dynamic_Sandbox_Correlator / Cuckoo
MCP) is deliberately NOT part of this project -- see
Agents_List_and_Assignments.md.

Writes File_Analysis_Master_Report.json (a typed MalwareAnalysisReport).
Every child response appears exactly ONCE in the report tree (intake /
YARA / verdict directly, the rest inside their sub-master's report), so
core.handoff.iter_anomalies() -- used by the Master Analyst's executive
report -- never double-counts.
"""
import asyncio
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.models import (
    ContainerAnalysisReport, ExtractedIOCSet, FileIntakeManifest, FileVerdict, MalwareAnalysisReport,
    OfficeDocumentReport, PdfDocumentReport, ReverseEngineeringModel, ScriptAnalysisReport, ShortcutAnalysisReport,
)
from core.utils import locate_staging_directory
from ..file_analysis import file_common as fc
from ..file_analysis.file_intake import FileIntakeClassifierAgent
from ..file_analysis.file_verdict_correlator import FileVerdictCorrelatorAgent
from ..file_analysis.yara_scanner import YaraSignatureScannerAgent
from .binary_analysis_master import BinaryAnalysisSubMaster, _log, _mark
from .document_script_master import DocumentScriptSubMaster


def _typed(items, model):
    out = []
    for item in items or []:
        try:
            out.append(model(**item))
        except Exception:
            continue
    return out


class FileAnalysisMaster:
    def __init__(self):
        self.master_name = "File_Analysis_Father_Agent"
        self.intake = FileIntakeClassifierAgent()
        self.binary_master = BinaryAnalysisSubMaster()
        self.document_master = DocumentScriptSubMaster()
        self.yara = YaraSignatureScannerAgent()
        self.verdict = FileVerdictCorrelatorAgent()
        # Introspection only -- execution order is defined in execute_investigation().
        self.direct_agents = [self.intake, self.yara, self.verdict]
        self.sub_masters = [self.binary_master, self.document_master]
        self.sub_agents = (self.direct_agents + self.binary_master.sub_agents + self.document_master.sub_agents)

    async def execute_investigation(self, staging_dir: str = None, search_root: str = "."):
        staging_root = locate_staging_directory(search_root=search_root, explicit_path=staging_dir)
        _mark(self.master_name, "GREEN")
        errors: Dict[str, str] = {}
        direct_errors: Dict[str, str] = {}
        stage0_failed = False

        # ---- Stage 0 ----
        intake_result = None
        try:
            intake_result = await self.intake.process_task(staging_root)
            manifest = fc.load_intake_manifest(staging_root) or FileIntakeManifest(
                staging_root=str(staging_root), timestamp=datetime.now().isoformat())
        except Exception as e:
            stage0_failed = True
            errors[self.intake.agent_name] = str(e)
            direct_errors[self.intake.agent_name] = str(e)
            _mark(self.master_name, "RED")
            _log(self.master_name, f"Stage 0 (File Intake) failed: {e}", "ERROR")
            manifest = FileIntakeManifest(staging_root=str(staging_root), timestamp=datetime.now().isoformat())

        # ---- Stage 1 ----
        binary_targets = fc.targets_for(manifest, route="binary")
        all_targets = fc.targets_for(manifest)
        binary_out, document_out, yara_out = await asyncio.gather(
            self.binary_master.execute_investigation(staging_root, binary_targets),
            self.document_master.execute_investigation(staging_root, manifest),
            self.yara.process_task(staging_root, targets=all_targets),
            return_exceptions=True,
        )
        for out in (binary_out, document_out, yara_out):
            if isinstance(out, asyncio.CancelledError):
                raise out

        agent_results: Dict[str, Any] = {}
        if intake_result is not None:
            agent_results[self.intake.agent_name] = intake_result
        binary_report = document_report = None
        binary_ctx: Dict[str, Any] = {"static_reports": {}, "capabilities": {}, "re_skipped_reason": None}
        if isinstance(binary_out, BaseException):
            errors[self.binary_master.master_name] = str(binary_out)
            direct_errors[self.binary_master.master_name] = str(binary_out)
            _log(self.master_name, f"Binary Analysis sub-master failed: {binary_out}", "ERROR")
        else:
            binary_report, binary_ctx = binary_out
            agent_results.update(binary_ctx["results"])
            errors.update(binary_ctx["errors"])
        if isinstance(document_out, BaseException):
            errors[self.document_master.master_name] = str(document_out)
            direct_errors[self.document_master.master_name] = str(document_out)
            _log(self.master_name, f"Document & Script sub-master failed: {document_out}", "ERROR")
        else:
            document_report, doc_ctx = document_out
            agent_results.update(doc_ctx["results"])
            errors.update(doc_ctx["errors"])
        if isinstance(yara_out, BaseException):
            errors[self.yara.agent_name] = str(yara_out)
            direct_errors[self.yara.agent_name] = str(yara_out)
        else:
            agent_results[self.yara.agent_name] = yara_out

        # ---- Stage 2 ----
        verdict_result = None
        try:
            verdict_result = await self.verdict.process_task(
                staging_root, manifest=manifest, agent_results=agent_results,
                static_reports=binary_ctx.get("static_reports"), capabilities=binary_ctx.get("capabilities"))
        except Exception as e:
            errors[self.verdict.agent_name] = str(e)
            direct_errors[self.verdict.agent_name] = str(e)
            _log(self.master_name, f"Verdict correlation failed: {e}", "ERROR")

        report = self._compile_master_report(
            staging_root, manifest, agent_results, intake_result, yara_out, verdict_result,
            binary_report, document_report, binary_ctx, errors, direct_errors)
        if not stage0_failed:
            _mark(self.master_name, "BLUE")
        return report

    def _compile_master_report(self, staging_root: Path, manifest: FileIntakeManifest, agent_results: Dict[str, Any],
                               intake_result, yara_out, verdict_result, binary_report, document_report,
                               binary_ctx: Dict[str, Any], errors: Dict[str, str],
                               direct_errors: Optional[Dict[str, str]] = None) -> dict:
        def analysis(name: str) -> Dict[str, Any]:
            r = agent_results.get(name)
            return r.ai_analysis if r is not None and not isinstance(r, BaseException) and isinstance(r.ai_analysis, dict) else {}

        # Each child response appears exactly once in this list (see module docstring).
        # Sub-master child errors are already recorded inside binary_report / document_report,
        # so only direct_errors are appended here to avoid duplicating them.
        detailed: List[Dict[str, Any]] = []
        if intake_result is not None:
            detailed.append(intake_result.dict())
        if binary_report is not None:
            detailed.append({"source": self.binary_master.master_name, "report": binary_report})
        if document_report is not None:
            detailed.append({"source": self.document_master.master_name, "report": document_report})
        if yara_out is not None and not isinstance(yara_out, BaseException):
            detailed.append(yara_out.dict())
        if verdict_result is not None:
            detailed.append(verdict_result.dict())
        for name, err in (direct_errors if direct_errors is not None else errors).items():
            detailed.append({"agent_name": name, "status": "ERROR", "error": err})

        all_anomalies = []
        for name, r in list(agent_results.items()) + [(self.verdict.agent_name, verdict_result)]:
            if r is None or isinstance(r, BaseException):
                continue
            ai_analysis = r.ai_analysis if isinstance(r.ai_analysis, dict) else {}
            raw_anoms = ai_analysis.get("anomalies_found", [])
            if not isinstance(raw_anoms, list):
                continue
            for a in raw_anoms:
                if isinstance(a, dict):
                    all_anomalies.append((name, a))
        critical = [{"agent": n, "finding": a} for n, a in all_anomalies if str(a.get("severity") or "").upper() in ("HIGH", "CRITICAL")]

        verdicts = _typed((verdict_result.ai_analysis.get("_file_verdicts") if verdict_result else []), FileVerdict)
        aggregated = ExtractedIOCSet(**(verdict_result.ai_analysis.get("_aggregated_iocs") or {})) if verdict_result else ExtractedIOCSet()
        static_reports = binary_ctx.get("static_reports", {}) or {}
        re_models = _typed(analysis("Ghidra_Reverse_Engineering_Agent").get("_re_models"), ReverseEngineeringModel)

        target = verdicts[0] if verdicts else None
        target_rel = target.filepath if target else (next(iter(static_reports), None))
        re_model = next((m for m in re_models if m.filepath == target_rel), re_models[0] if re_models else None)
        overall = "Critical" if any(v.verdict == "Critical" for v in verdicts) else (
            "Suspicious" if any(v.verdict == "Suspicious" for v in verdicts) else "Clean")

        report = MalwareAnalysisReport(
            orchestrator=self.master_name,
            staging_root=str(staging_root),
            timestamp=datetime.now().isoformat(),
            intake_summary={
                "manifest_file": fc.INTAKE_MANIFEST_FILENAME,
                "total_files_seen": manifest.total_files_seen, "unique_files": manifest.unique_files,
                "by_family": manifest.by_family, "extracted_from_containers": manifest.extracted_from_containers,
                "skipped": len(manifest.skipped),
            },
            target_file=(target.original_path or target.filepath) if target else target_rel,
            static=static_reports.get(target_rel) if target_rel else None,
            static_reports=list(static_reports.values()),
            capabilities_by_file=binary_ctx.get("capabilities", {}) or {},
            reverse_engineering=re_model,
            reverse_engineering_skipped_reason=binary_ctx.get("re_skipped_reason"),
            office_reports=_typed(analysis("Office_Macro_Analyzer").get("_office_reports"), OfficeDocumentReport),
            pdf_reports=_typed(analysis("PDF_Document_Analyzer").get("_pdf_reports"), PdfDocumentReport),
            script_reports=_typed(analysis("Script_Deobfuscation_Analyzer").get("_script_reports"), ScriptAnalysisReport),
            shortcut_reports=_typed(analysis("LNK_Container_Analyzer").get("_shortcut_reports"), ShortcutAnalysisReport),
            container_reports=_typed(analysis("LNK_Container_Analyzer").get("_container_reports"), ContainerAnalysisReport),
            file_verdicts=verdicts,
            aggregated_iocs=aggregated,
            overall_verdict=overall,
            total_anomalies_flagged=len(all_anomalies),
            critical_findings=critical,
            sub_agent_errors=errors,
            detailed_agent_reports=detailed,
        )
        report_path = staging_root / "File_Analysis_Master_Report.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report.dict(), f, indent=4, default=str)
        return report.dict()


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    master = FileAnalysisMaster()
    asyncio.run(master.execute_investigation(staging_dir=explicit_path))
