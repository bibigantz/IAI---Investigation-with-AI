import asyncio
import sys
import json
from pathlib import Path
from datetime import datetime

from core.utils import locate_staging_directory
from .execution_artifacts_master import ArtifactsAnalyzerMaster
from .malware_path_master import CommonMalwarePathsMaster
from ..windows_forensics.evtx_sysmon import EvtxSysmonAgent
from ..windows_forensics.registry_miner import RegistryMinerAgent
from ..windows_forensics.timeline_anomaly import TimelineAnomalyAgent


class WindowsForensicsMaster:
    def __init__(self):
        self.master_name = "Windows_Forensics_Father_Agent"
        self.execution_artifacts_master = ArtifactsAnalyzerMaster()
        self.malware_paths_master = CommonMalwarePathsMaster()
        self.direct_agents = [
            EvtxSysmonAgent(),
            RegistryMinerAgent(),
            TimelineAnomalyAgent()
        ]

    def _log_error(self, source: str, exc: Exception) -> None:
        try:
            from bridge.hitl_bridge import bridge
            bridge.log_event(self.master_name, f"{source} failed: {exc}", level="ERROR")
        except Exception:
            print(f"[{self.master_name}][ERROR] {source} failed: {exc}")

    async def execute_investigation(self, staging_dir: str = None, search_root: str = "."):
        staging_root = locate_staging_directory(search_root=search_root, explicit_path=staging_dir)
        all_reports = []
        errors = {}

        try:
            artifacts_report = await self.execution_artifacts_master.execute_investigation(staging_dir=str(staging_root))
            all_reports.append({"source": "Execution_Artifacts_SubMaster", "report": artifacts_report})
        except Exception as e:
            errors["Execution_Artifacts_SubMaster"] = str(e)
            all_reports.append({"source": "Execution_Artifacts_SubMaster", "report": {"status": "ERROR", "error": str(e)}})
            self._log_error("Execution_Artifacts_SubMaster", e)

        try:
            malware_paths_report = await self.malware_paths_master.execute_investigation(staging_dir=str(staging_root))
            all_reports.append({"source": "Common_Malware_Paths_SubMaster", "report": malware_paths_report})
        except Exception as e:
            errors["Common_Malware_Paths_SubMaster"] = str(e)
            all_reports.append({"source": "Common_Malware_Paths_SubMaster", "report": {"status": "ERROR", "error": str(e)}})
            self._log_error("Common_Malware_Paths_SubMaster", e)

        for agent in self.direct_agents:
            try:
                res = await agent.process_task(staging_root)
                all_reports.append({"source": agent.agent_name, "report": res.dict()})
            except Exception as e:
                errors[agent.agent_name] = str(e)
                all_reports.append({"source": agent.agent_name, "report": {"agent_name": agent.agent_name, "status": "ERROR", "error": str(e)}})
                self._log_error(agent.agent_name, e)

        return self._compile_master_report(all_reports, staging_root, errors=errors)

    def _compile_master_report(self, sub_reports: list, staging_root: Path, errors: dict = None) -> dict:
        total_anomalies = 0
        critical_findings = []
        summary_findings = []

        for entry in sub_reports:
            if not isinstance(entry, dict):
                continue
            source = entry.get("source", "unknown")
            report = entry.get("report")
            if not isinstance(report, dict):
                continue

            if report.get("status") == "ERROR" and "error" in report:
                summary_findings.append({
                    "source": source,
                    "status": "ERROR",
                    "anomaly_count": 0,
                    "error": report["error"],
                })
                continue

            source_anomaly_count = 0
            # Sub-master report shape: carries detailed_agent_reports
            detailed = report.get("detailed_agent_reports")
            if isinstance(detailed, list):
                for child in detailed:
                    if not isinstance(child, dict):
                        continue
                    child_name = child.get("agent_name", source)
                    ai_analysis = child.get("ai_analysis")
                    if not isinstance(ai_analysis, dict):
                        continue
                    anomalies = ai_analysis.get("anomalies_found", [])
                    if not isinstance(anomalies, list):
                        continue
                    for a in anomalies:
                        if not isinstance(a, dict):
                            continue
                        total_anomalies += 1
                        source_anomaly_count += 1
                        if str(a.get("severity") or "").upper() in ("HIGH", "CRITICAL"):
                            critical_findings.append({"agent": child_name, "finding": a})
                summary_findings.append({
                    "source": source,
                    "status": "Anomalous" if source_anomaly_count else "Clean",
                    "anomaly_count": source_anomaly_count,
                })
            else:
                # Direct agent report shape: carries ai_analysis
                ai_analysis = report.get("ai_analysis")
                anomalies = ai_analysis.get("anomalies_found", []) if isinstance(ai_analysis, dict) else []
                if not isinstance(anomalies, list):
                    anomalies = []
                for a in anomalies:
                    if not isinstance(a, dict):
                        continue
                    total_anomalies += 1
                    source_anomaly_count += 1
                    if str(a.get("severity") or "").upper() in ("HIGH", "CRITICAL"):
                        critical_findings.append({"agent": source, "finding": a})
                summary_findings.append({
                    "source": source,
                    "status": (ai_analysis.get("status") if isinstance(ai_analysis, dict) else None) or ("Anomalous" if source_anomaly_count else "Clean"),
                    "anomaly_count": source_anomaly_count,
                    "summary": ai_analysis.get("summary") if isinstance(ai_analysis, dict) else None,
                })

        master_report = {
            "orchestrator": self.master_name,
            "staging_root": str(staging_root),
            "timestamp": datetime.now().isoformat(),
            "total_anomalies_flagged": total_anomalies,
            "critical_findings": critical_findings,
            "summary_findings": summary_findings,
            "errors": errors or {},
            "sub_reports": sub_reports
        }
        report_path = staging_root / "Windows_Forensics_Master_Report.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(master_report, f, indent=4, default=str)
        return master_report


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    master = WindowsForensicsMaster()
    asyncio.run(master.execute_investigation(staging_dir=explicit_path))
