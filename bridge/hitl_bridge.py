import asyncio
import os
import re
import sys
import tempfile
import threading
import time
import json
import glob
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from core.finding_utils import compute_finding_id, compute_cluster_key, default_confidence_for_severity

DASHBOARD_STATE_FILENAME = "dashboard_state.json"
_STAGING_DIR_RE = re.compile(r"^investigation_staging_[A-Za-z0-9_.-]+$")
_VALID_NODE_STATES = {"GRAY", "GREEN", "YELLOW", "BLUE", "RED", "SKIPPED"}
_VALID_HITL_ACTIONS = {"APPROVE", "REVISE"}


class WebHITLBridge:
    def __init__(self):
        self._lock = threading.RLock()
        self.cancel_event = threading.Event()
        self.execution_mode = "SUPERVISED"
        self.active_investigation_id: Optional[str] = None
        self.pipeline_status = "IDLE"
        self.is_paused = False
        self.pause_event = asyncio.Event()
        self.pause_event.set()
        # The pipeline's actual running event loop (captured from the pipeline
        # side in wait_if_paused), so Flask request threads can dispatch
        # pause_event changes onto it via call_soon_threadsafe instead of
        # mutating the asyncio.Event cross-thread.
        self._pipeline_loop: Optional[asyncio.AbstractEventLoop] = None
        self.pending_approvals: Dict[str, Dict[str, Any]] = {}
        self.agent_states: Dict[str, Dict[str, Any]] = {}
        self.prompt_overrides: Dict[str, str] = {}
        self.logs: List[Dict[str, Any]] = []
        # Monotonically increasing per-entry id (never reused, even across
        # the 2000-entry trim) so clients can poll incrementally
        # ("everything with seq > my last-seen seq") instead of re-fetching
        # and re-rendering the entire buffer every 2s.
        self._log_seq_counter = 0
        # IAI Copilot conversation history, server-side so it survives page
        # navigation (a plain JS variable is wiped on every full page load in
        # this server-rendered, non-SPA app) and investigation resume/restart.
        self.copilot_history: List[Dict[str, str]] = []
        self._last_snapshot_save = 0.0
        self._init_topology_nodes()

    def _init_topology_nodes(self):
        self.nodes = {
            "Master_Analyst_Agent": {
                "id": "Master_Analyst_Agent", "label": "Master Analyst Agent",
                "type": "master", "state": "GRAY", "parent": None,
                "role": "Top-Level Master Orchestrator"
            },
            "Windows_Forensics_Father_Agent": {
                "id": "Windows_Forensics_Father_Agent", "label": "Windows Forensics Father Agent",
                "type": "father", "state": "GRAY", "parent": "Master_Analyst_Agent",
                "role": "Windows Disk & OS Triage Orchestrator"
            },
            "File_Analysis_Father_Agent": {
                "id": "File_Analysis_Father_Agent", "label": "File Analysis Father Agent",
                "type": "father", "state": "GRAY", "parent": "Master_Analyst_Agent",
                "role": "Malware & Binary Dissection Orchestrator"
            },
            "Memory_Analysis_Father_Agent": {
                "id": "Memory_Analysis_Father_Agent", "label": "Memory Analysis Father Agent",
                "type": "father", "state": "GRAY", "parent": "Master_Analyst_Agent",
                "role": "Volatile Memory Triage Orchestrator"
            },
            "Generic_Evidence_Router_Agent": {
                "id": "Generic_Evidence_Router_Agent", "label": "Adaptive Evidence Router",
                "type": "father", "state": "GRAY", "parent": "Master_Analyst_Agent",
                "role": "AI Classifier & Router for Non-Standard Folders"
            },
            "Generic_Cyber_Expert_Agent": {
                "id": "Generic_Cyber_Expert_Agent", "label": "Generic Cyber Expert Agent",
                "type": "child", "state": "GRAY", "parent": "Generic_Evidence_Router_Agent",
                "role": "Principal DFIR Investigator for Unknown Evidence"
            },
            "Master_Execution_Artifacts_Analyzer": {
                "id": "Master_Execution_Artifacts_Analyzer", "label": "Artifacts Sub-Master",
                "type": "submaster", "state": "GRAY", "parent": "Windows_Forensics_Father_Agent",
                "role": "Prefetch, Amcache & Shimcache Orchestrator"
            },
            "Master_Execution_Paths_Analyzer": {
                "id": "Master_Execution_Paths_Analyzer", "label": "Malware Paths Sub-Master",
                "type": "submaster", "state": "GRAY", "parent": "Windows_Forensics_Father_Agent",
                "role": "Execution Paths & Autoruns Orchestrator"
            },
            "Prefetch_Analyzer": {
                "id": "Prefetch_Analyzer", "label": "Prefetch Tool Agent",
                "type": "child", "state": "GRAY", "parent": "Master_Execution_Artifacts_Analyzer",
                "role": "Executions & Frequency Parser"
            },
            "Amcache_Analyzer": {
                "id": "Amcache_Analyzer", "label": "Amcache Tool Agent",
                "type": "child", "state": "GRAY", "parent": "Master_Execution_Artifacts_Analyzer",
                "role": "SHA1 & PE Metadata Inspector"
            },
            "Shimcache_Analyzer": {
                "id": "Shimcache_Analyzer", "label": "Shimcache Tool Agent",
                "type": "child", "state": "GRAY", "parent": "Master_Execution_Artifacts_Analyzer",
                "role": "AppCompatCache Timeline Agent"
            },
            "Temp_Folder_Analyzer": {
                "id": "Temp_Folder_Analyzer", "label": "Temp Folder Agent",
                "type": "child", "state": "GRAY", "parent": "Master_Execution_Paths_Analyzer",
                "role": "Temp Droppers & Script Hunter"
            },
            "Downloads_Folder_Analyzer": {
                "id": "Downloads_Folder_Analyzer", "label": "Downloads Folder Agent",
                "type": "child", "state": "GRAY", "parent": "Master_Execution_Paths_Analyzer",
                "role": "MotW & Payload Inspector"
            },
            "AppData_Public_Paths_Analyzer": {
                "id": "AppData_Public_Paths_Analyzer", "label": "AppData/Public Agent",
                "type": "child", "state": "GRAY", "parent": "Master_Execution_Paths_Analyzer",
                "role": "Top-Level AppData & Public Dropper Hunter"
            },
            "ProgramData_Analyzer": {
                "id": "ProgramData_Analyzer", "label": "ProgramData Agent",
                "type": "child", "state": "GRAY", "parent": "Master_Execution_Paths_Analyzer",
                "role": "ProgramData Manifest Hunter"
            },
            "Scheduled_Tasks_Analyzer": {
                "id": "Scheduled_Tasks_Analyzer", "label": "Scheduled Tasks Agent",
                "type": "child", "state": "GRAY", "parent": "Master_Execution_Paths_Analyzer",
                "role": "Task Persistence Inspector"
            },
            "Services_Analyzer": {
                "id": "Services_Analyzer", "label": "Services Agent",
                "type": "child", "state": "GRAY", "parent": "Master_Execution_Paths_Analyzer",
                "role": "Service ImagePath Inspector"
            },
            "Drivers_Analyzer": {
                "id": "Drivers_Analyzer", "label": "Drivers Agent",
                "type": "child", "state": "GRAY", "parent": "Master_Execution_Paths_Analyzer",
                "role": "Kernel BYOVD Driver Hunter"
            },
            "Autoruns_Analyzer": {
                "id": "Autoruns_Analyzer", "label": "Autoruns Agent",
                "type": "child", "state": "GRAY", "parent": "Master_Execution_Paths_Analyzer",
                "role": "Startup & Logon Persistence"
            },
            "EVTX_Sysmon_Correlator": {
                "id": "EVTX_Sysmon_Correlator", "label": "EVTX & Sysmon Agent",
                "type": "child", "state": "GRAY", "parent": "Windows_Forensics_Father_Agent",
                "role": "Event Log & Process Tree Correlator"
            },
            "Registry_Hive_Miner": {
                "id": "Registry_Hive_Miner", "label": "Registry Hive Miner",
                "type": "child", "state": "GRAY", "parent": "Windows_Forensics_Father_Agent",
                "role": "Registry Key & Hive Parser"
            },
            "Timeline_Anomaly_Detector": {
                "id": "Timeline_Anomaly_Detector", "label": "Timeline Anomaly Agent",
                "type": "child", "state": "GRAY", "parent": "Windows_Forensics_Father_Agent",
                "role": "Plaso Super Timeline Detector"
            },
            "File_Intake_Classifier": {
                "id": "File_Intake_Classifier", "label": "File Intake Classifier",
                "type": "child", "state": "GRAY", "parent": "File_Analysis_Father_Agent",
                "role": "Magic-Byte Typing, Hashing, Provenance & Container Extraction (No LLM)"
            },
            "Binary_Analysis_SubMaster": {
                "id": "Binary_Analysis_SubMaster", "label": "Binary Analysis Sub-Master",
                "type": "submaster", "state": "GRAY", "parent": "File_Analysis_Father_Agent",
                "role": "PE/ELF Static -> CAPA -> Gated Reverse Engineering Orchestrator"
            },
            "Document_Script_SubMaster": {
                "id": "Document_Script_SubMaster", "label": "Docs & Scripts Sub-Master",
                "type": "submaster", "state": "GRAY", "parent": "File_Analysis_Father_Agent",
                "role": "Office / PDF / Script / LNK & Container Orchestrator"
            },
            "PeStudio_Static_Triage_Analyzer": {
                "id": "PeStudio_Static_Triage_Analyzer", "label": "PE/ELF Static Triage",
                "type": "child", "state": "GRAY", "parent": "Binary_Analysis_SubMaster",
                "role": "Headers, Entropy, Imports, Rich/Overlay/TLS/Resources, Signature (No LLM)"
            },
            "CAPA_Capability_Mapper": {
                "id": "CAPA_Capability_Mapper", "label": "CAPA Capability Mapper",
                "type": "child", "state": "GRAY", "parent": "Binary_Analysis_SubMaster",
                "role": "capa CLI / MCP -> MITRE ATT&CK, Import-Heuristic Fallback (No LLM)"
            },
            "Ghidra_Reverse_Engineering_Agent": {
                "id": "Ghidra_Reverse_Engineering_Agent", "label": "Reverse Eng & Strings",
                "type": "child", "state": "GRAY", "parent": "Binary_Analysis_SubMaster",
                "role": "Ghidra Decompilation, FLOSS, XOR/Base64 Decode & Intent (LLM)"
            },
            "Office_Macro_Analyzer": {
                "id": "Office_Macro_Analyzer", "label": "Office Macro Analyzer",
                "type": "child", "state": "GRAY", "parent": "Document_Script_SubMaster",
                "role": "VBA/XLM, DDE, Template Injection, RTF & OneNote Payloads (Hybrid)"
            },
            "PDF_Document_Analyzer": {
                "id": "PDF_Document_Analyzer", "label": "PDF Analyzer",
                "type": "child", "state": "GRAY", "parent": "Document_Script_SubMaster",
                "role": "pdfid Census, JavaScript/Launch/Embedded Extraction (Hybrid)"
            },
            "Script_Deobfuscation_Analyzer": {
                "id": "Script_Deobfuscation_Analyzer", "label": "Script Deobfuscator",
                "type": "child", "state": "GRAY", "parent": "Document_Script_SubMaster",
                "role": "PowerShell/JS/VBS/HTA/BAT Layer Peeling & Behaviour Mapping (Hybrid)"
            },
            "LNK_Container_Analyzer": {
                "id": "LNK_Container_Analyzer", "label": "LNK & Container Analyzer",
                "type": "child", "state": "GRAY", "parent": "Document_Script_SubMaster",
                "role": "Shortcut Parsing, ISO/ZIP Lure & MOTW-Bypass Detection (No LLM)"
            },
            "YARA_Signature_Scanner": {
                "id": "YARA_Signature_Scanner", "label": "YARA Scanner",
                "type": "child", "state": "GRAY", "parent": "File_Analysis_Father_Agent",
                "role": "Management-DB + Offline Rule-Pack Signature Matching (No LLM)"
            },
            "File_Verdict_Correlator": {
                "id": "File_Verdict_Correlator", "label": "File Verdict Correlator",
                "type": "child", "state": "GRAY", "parent": "File_Analysis_Father_Agent",
                "role": "Per-File Scored Verdict, ATT&CK Roll-up & IOC Export (No LLM)"
            },
            "PsTree_Process_Mapper": {
                "id": "PsTree_Process_Mapper", "label": "PsTree Agent",
                "type": "child", "state": "GRAY", "parent": "Memory_Analysis_Father_Agent",
                "role": "Volatility Process Tree Mapper"
            },
            "Network_Socket_Correlator": {
                "id": "Network_Socket_Correlator", "label": "Network Agent",
                "type": "child", "state": "GRAY", "parent": "Memory_Analysis_Father_Agent",
                "role": "Volatility NetScan Socket Correlator"
            },
            "MalFind_Injected_Code_Analyzer": {
                "id": "MalFind_Injected_Code_Analyzer", "label": "Injected Code Analyzer",
                "type": "child", "state": "GRAY", "parent": "Memory_Analysis_Father_Agent",
                "role": "Hybrid LLM Triage + Malware Analysis Handoff"
            },
            "Malfind_Correlator": {
                "id": "Malfind_Correlator", "label": "Malfind Correlator",
                "type": "child", "state": "GRAY", "parent": "Memory_Analysis_Father_Agent",
                "role": "Deterministic Injection Scoring (No LLM)"
            }
        }

    def cancel_pending_waits(self):
        """Signal pipeline cancellation and wake every coroutine currently
        blocked in wait_if_paused() or awaiting a HITL approval decision."""
        with self._lock:
            self.cancel_event.set()
            loop = self._pipeline_loop
            if loop is not None and not loop.is_closed() and loop.is_running():
                try:
                    loop.call_soon_threadsafe(self.pause_event.set)
                except RuntimeError:
                    self.pause_event.set()
            else:
                self.pause_event.set()

            for record in list(self.pending_approvals.values()):
                record["decision"] = {"action": "CANCEL", "feedback": "Pipeline cancelled"}
                event: Optional[asyncio.Event] = record.get("event")
                rec_loop = record.get("loop")
                if event is None:
                    continue
                if rec_loop is not None and not rec_loop.is_closed() and rec_loop.is_running():
                    try:
                        rec_loop.call_soon_threadsafe(event.set)
                    except RuntimeError:
                        event.set()
                else:
                    event.set()

    def reset_state(self):
        """Clear all per-investigation state (topology, agent snapshots, HITL
        queue, logs) so a brand new investigation starts from a clean slate
        instead of bleeding agent/findings/log data from whatever investigation
        ran previously. Use load_snapshot() instead when resuming an existing
        investigation, to restore its own saved state rather than wiping it."""
        with self._lock:
            self.cancel_pending_waits()
            self._init_topology_nodes()
            self.agent_states = {}
            self.pending_approvals = {}
            self.logs = []
            self.copilot_history = []

    def clear_logs(self):
        """Clear in-memory dashboard logs in a thread-safe manner and persist."""
        with self._lock:
            self.logs = []
            self.save_snapshot(force=True)

    def append_copilot_turn(self, user_message: str, assistant_reply: str) -> None:
        """Append one IAI Copilot exchange and cap history length, same
        pattern as the 2000-entry cap on self.logs."""
        with self._lock:
            self.copilot_history.append({"role": "user", "content": user_message})
            self.copilot_history.append({"role": "assistant", "content": assistant_reply})
            if len(self.copilot_history) > 40:
                self.copilot_history = self.copilot_history[-40:]
            self.save_snapshot(force=True)

    def clear_copilot_history(self) -> None:
        with self._lock:
            self.copilot_history = []
            self.save_snapshot(force=True)

    def _snapshot_path(self, staging_dir: str) -> Optional[str]:
        if (
            not staging_dir
            or not isinstance(staging_dir, str)
            or ".." in staging_dir
            or not _STAGING_DIR_RE.match(staging_dir)
        ):
            return None
        from db.database import get_project_root
        base_dir = os.path.join(get_project_root(), staging_dir)
        return os.path.join(base_dir, DASHBOARD_STATE_FILENAME)

    def save_snapshot(self, force: bool = False):
        """Persist the current topology/agent/log state into the active
        investigation's staging folder so it survives across stop/resume and
        server restarts. Best-effort: failures are logged but never raised,
        since this is a view-state cache, not the source of truth."""
        with self._lock:
            if not self.active_investigation_id:
                return
            now = time.time()
            if not force and (now - self._last_snapshot_save) < 1.0:
                return
            path = self._snapshot_path(self.active_investigation_id)
            snapshot_dir = os.path.dirname(path) if path else None
            if not path or not snapshot_dir or not os.path.isdir(snapshot_dir):
                return
            snapshot_payload = {
                "nodes": self.nodes,
                "agent_states": self.agent_states,
                "logs": self.logs,
                "copilot_history": self.copilot_history,
            }
            # Write to a unique temp file in the same directory and atomically
            # swap it in, so concurrent saves or crashes can never leave a
            # truncated/invalid snapshot.
            tmp_path = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=snapshot_dir,
                    prefix=".dashboard_state_",
                    suffix=".tmp",
                    delete=False,
                ) as f:
                    tmp_path = f.name
                    json.dump(snapshot_payload, f)
                os.replace(tmp_path, path)
                self._last_snapshot_save = now
            except Exception as e:
                print(
                    f"[HITL_BRIDGE][ERROR] Failed to save dashboard snapshot '{path}': {type(e).__name__}: {e}",
                    file=sys.stderr,
                    flush=True,
                )
                if tmp_path:
                    try:
                        if os.path.exists(tmp_path):
                            os.remove(tmp_path)
                    except OSError:
                        pass

    def load_snapshot(self, staging_dir: str):
        """Restore a previously-saved dashboard snapshot for staging_dir, so
        resuming/choosing an existing investigation shows exactly the
        topology/findings/logs it was left with. Falls back to a clean reset
        if no snapshot exists yet (e.g. a folder that was never run)."""
        with self._lock:
            path = self._snapshot_path(staging_dir)
            if not path or not os.path.isfile(path):
                self.reset_state()
                return
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if not isinstance(data, dict):
                    raise ValueError("Snapshot root must be a JSON object")

                raw_nodes = data.get("nodes")
                if raw_nodes is not None and not isinstance(raw_nodes, dict):
                    raise ValueError("Snapshot 'nodes' must be a JSON object")

                raw_agent_states = data.get("agent_states")
                if raw_agent_states is not None and not isinstance(raw_agent_states, dict):
                    raise ValueError("Snapshot 'agent_states' must be a JSON object")

                raw_logs = data.get("logs")
                if raw_logs is not None and not isinstance(raw_logs, list):
                    raise ValueError("Snapshot 'logs' must be a JSON list")

                raw_copilot_history = data.get("copilot_history")
                if raw_copilot_history is not None and not isinstance(raw_copilot_history, list):
                    raise ValueError("Snapshot 'copilot_history' must be a JSON list")

                self._init_topology_nodes()
                if isinstance(raw_nodes, dict):
                    for node_id, node_val in raw_nodes.items():
                        if not isinstance(node_id, str) or not isinstance(node_val, dict):
                            continue
                        state = node_val.get("state")
                        if node_id in self.nodes:
                            if isinstance(state, str) and state in _VALID_NODE_STATES:
                                self.nodes[node_id]["state"] = state
                        elif (
                            isinstance(node_val.get("id"), str)
                            and isinstance(node_val.get("label"), str)
                            and isinstance(node_val.get("type"), str)
                            and isinstance(state, str)
                            and state in _VALID_NODE_STATES
                            and "parent" in node_val
                        ):
                            self.nodes[node_id] = dict(node_val)

                self.agent_states = (
                    {k: v for k, v in raw_agent_states.items() if isinstance(k, str) and isinstance(v, dict)}
                    if isinstance(raw_agent_states, dict)
                    else {}
                )
                self.logs = [entry for entry in raw_logs if isinstance(entry, dict)] if isinstance(raw_logs, list) else []
                # Resume the seq counter above any restored entry's seq
                # (older snapshots predating this field have none, hence the
                # default) so newly-logged entries can never collide with a
                # restored one -- a client's cached "since seq X" cursor from
                # before a restart/resume must never see a duplicate seq.
                restored_max_seq = max((e.get("seq", 0) for e in self.logs), default=0)
                self._log_seq_counter = max(self._log_seq_counter, restored_max_seq)
                self.copilot_history = (
                    [entry for entry in raw_copilot_history if isinstance(entry, dict)]
                    if isinstance(raw_copilot_history, list) else []
                )
                self.pending_approvals = {}
                self.cancel_event.clear()
            except Exception as e:
                msg = (
                    f"Dashboard snapshot {path} is corrupt or unreadable ({type(e).__name__}: {e}) -- "
                    f"previously saved topology/findings/log state for this investigation could NOT be "
                    f"restored; resetting dashboard state to a clean slate."
                )
                print(f"[HITL_BRIDGE][ERROR] {msg}", file=sys.stderr, flush=True)
                self.reset_state()
                # Append directly rather than via log_event(): log_event() triggers
                # save_snapshot() against whatever active_investigation_id is still
                # set, which may be a different investigation at this point.
                self.logs.append({
                    "timestamp": time.strftime("%H:%M:%S"),
                    "iso_timestamp": datetime.now(timezone.utc).isoformat(),
                    "source": "SYSTEM",
                    "message": msg,
                    "level": "ERROR",
                    "raw_data": None,
                })

    def set_agent_state(self, agent_name: str, state: Dict[str, Any]) -> None:
        with self._lock:
            self.agent_states[agent_name] = state

    def pop_pending_approval(self, agent_name: str) -> Dict[str, Any]:
        with self._lock:
            return self.pending_approvals.pop(agent_name, {})

    def log_event(self, source: str, message: str, level: str = "INFO", raw_data: Optional[Any] = None):
        # Resolve to the same human-readable label topology/findings already
        # show (e.g. "Artifacts Sub-Master" instead of the raw internal id
        # "Master_Execution_Artifacts_Analyzer") -- non-agent sources like
        # "SYSTEM"/"RETENTION" have no node and just pass through unchanged.
        source_label = self.nodes.get(source, {}).get("label", source)
        with self._lock:
            self._log_seq_counter += 1
            entry = {
                "seq": self._log_seq_counter,
                "timestamp": time.strftime("%H:%M:%S"),
                "iso_timestamp": datetime.now(timezone.utc).isoformat(),
                "source": source,
                "source_label": source_label,
                "message": message,
                "level": level,
                "raw_data": raw_data
            }
            self.logs.append(entry)
            if len(self.logs) > 2000:
                self.logs = self.logs[-2000:]
            self.save_snapshot()

    def update_node_state(self, agent_name: str, state: str):
        with self._lock:
            if agent_name in self.nodes:
                self.nodes[agent_name]["state"] = state
                parent_id = self.nodes[agent_name].get("parent")
                if parent_id and parent_id in self.nodes:
                    if state in ["GREEN", "YELLOW"]:
                        self.nodes[parent_id]["state"] = "GREEN"
                    elif state in ["BLUE", "RED"]:
                        # AUTOMATIC mode jumps leaves straight GRAY -> BLUE (or RED
                        # on a failed analysis) with no YELLOW step; a child that
                        # is done means its parent chain is no longer idle, so
                        # promote any GRAY ancestors to GREEN (never downgrade a
                        # non-GRAY one).
                        ancestor_id = parent_id
                        seen = set()
                        while ancestor_id and ancestor_id in self.nodes and ancestor_id not in seen:
                            seen.add(ancestor_id)
                            if self.nodes[ancestor_id].get("state") == "GRAY":
                                self.nodes[ancestor_id]["state"] = "GREEN"
                            ancestor_id = self.nodes[ancestor_id].get("parent")
                self.save_snapshot(force=True)

    def mark_subtree_skipped(self, root_agent_name: str) -> None:
        """Mark root_agent_name and every descendant (via the 'parent' chain)
        as SKIPPED, but only nodes still at the default GRAY state -- used
        when an investigation's scope (MEMORY/WINDOWS/FILE) excludes a whole
        father-agent subtree, so the live progress percentage (which counts
        SKIPPED as finished, same as BLUE/RED) reflects real completion
        instead of permanently counting untouched out-of-scope nodes against
        the denominator."""
        with self._lock:
            if root_agent_name not in self.nodes:
                return
            children_by_parent: Dict[str, List[str]] = {}
            for node_id, node in self.nodes.items():
                parent_id = node.get("parent")
                if parent_id:
                    children_by_parent.setdefault(parent_id, []).append(node_id)

            stack = [root_agent_name]
            while stack:
                node_id = stack.pop()
                node = self.nodes.get(node_id)
                if node is None:
                    continue
                if node.get("state") == "GRAY":
                    node["state"] = "SKIPPED"
                stack.extend(children_by_parent.get(node_id, []))
            self.save_snapshot(force=True)

    def register_hitl_pause(self, agent_name: str, raw_data_parsed: Any, ai_analysis: Dict) -> asyncio.Event:
        loop = asyncio.get_running_loop()
        event = asyncio.Event()

        with self._lock:
            if self.cancel_event.is_set():
                raise asyncio.CancelledError("Investigation cancelled")
            self.pending_approvals[agent_name] = {
                "agent_name": agent_name,
                "raw_data_parsed": raw_data_parsed,
                "ai_analysis": ai_analysis,
                "status": "PENDING_APPROVAL",
                "timestamp": time.strftime("%H:%M:%S"),
                "event": event,
                "decision": None,
                "loop": loop
            }

            self.update_node_state(agent_name, "YELLOW")
            self.log_event(agent_name, f"Agent paused: Awaiting analyst HITL verification", level="HITL")
        return event

    def submit_hitl_decision(self, agent_name: str, action: str, feedback: Optional[str] = None) -> bool:
        if not isinstance(action, str):
            return False
        normalized_action = action.strip().upper()
        if normalized_action not in _VALID_HITL_ACTIONS:
            return False

        with self._lock:
            if agent_name not in self.pending_approvals:
                return False

            record = self.pending_approvals[agent_name]
            record["decision"] = {"action": normalized_action, "feedback": feedback}

            ai_analysis = record.get("ai_analysis")
            analysis_failed = isinstance(ai_analysis, dict) and ai_analysis.get("status") == "ERROR"

            if normalized_action == "APPROVE" and analysis_failed:
                # Acknowledging a failed (LLM error) analysis must not render it
                # as an approved/clean result.
                self.update_node_state(agent_name, "RED")
                self.log_event(agent_name, f"Analyst acknowledged FAILED analysis -- no findings recorded.", level="ERROR")
            elif normalized_action == "APPROVE":
                self.update_node_state(agent_name, "BLUE")
                self.log_event(agent_name, f"Analyst APPROVED findings.", level="HITL")
            else:
                self.update_node_state(agent_name, "GREEN")
                self.log_event(agent_name, f"Analyst requested REVISION: {feedback}", level="HITL")

            event: asyncio.Event = record["event"]
            loop = record.get("loop")

        if loop and loop.is_running():
            try:
                loop.call_soon_threadsafe(event.set)
            except RuntimeError:
                pass
        else:
            event.set()

        return True

    _SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

    def get_all_findings(self, include_deleted: bool = False, include_excluded: bool = False) -> List[Dict[str, Any]]:
        """Aggregate every ForensicAnomaly out of every agent's latest ai_analysis
        plus any manually-added findings for the active investigation, tagged
        with its agent and current approval state, layered with any persisted
        overlay (status/assignment/tags/confidence/cluster), sorted most-severe
        first.

        Approval is read from the node's topology state (BLUE = analyst approved)
        rather than agent_states[...]['status'], since the AgentResponse stored in
        agent_states is snapshotted at PENDING_APPROVAL time and never mutated in
        place once the analyst actually approves -- the node color is the only
        place the post-approval state actually lives.

        Each derived finding gets a stable finding_id (content hash) so overlay
        rows, comments, locks, and IOC/report exports have something durable to
        key on even though the underlying finding itself is recomputed fresh
        every call.
        """
        from db.database import get_session
        from db.models import FindingOverlay, ManualFinding

        findings: List[Dict[str, Any]] = []
        with self._lock:
            agent_states_snapshot = list(self.agent_states.items())
            nodes_snapshot = {k: dict(v) for k, v in self.nodes.items()}
            active_inv_id = self.active_investigation_id

        for agent_id, state in agent_states_snapshot:
            node = nodes_snapshot.get(agent_id, {})
            ai_analysis = state.get("ai_analysis") or {}
            anomalies = ai_analysis.get("anomalies_found") or []
            if not isinstance(anomalies, list):
                continue
            for anomaly in anomalies:
                if not isinstance(anomaly, dict):
                    continue
                filepath = anomaly.get("filepath")
                anomaly_type = anomaly.get("anomaly_type")
                justification = anomaly.get("justification")
                severity = anomaly.get("severity")
                findings.append({
                    "finding_id": compute_finding_id(agent_id, filepath, anomaly_type, justification),
                    "source": "agent",
                    "agent_id": agent_id,
                    "agent_label": node.get("label", agent_id),
                    "approved": node.get("state") == "BLUE",
                    "node_state": node.get("state", "GRAY"),
                    "filepath": filepath,
                    "anomaly_type": anomaly_type,
                    "severity": severity,
                    "justification": justification,
                    "recommended_action": anomaly.get("recommended_action"),
                    "cluster_key": compute_cluster_key(filepath, anomaly_type),
                })

        with get_session() as session:
            manual_rows = session.query(ManualFinding).filter(
                ManualFinding.case_staging_dir == active_inv_id
            ).all() if active_inv_id else []
            for m in manual_rows:
                findings.append({
                    "finding_id": m.finding_id,
                    "source": "manual",
                    "agent_id": "manual",
                    "agent_label": m.agent_label,
                    "approved": True,
                    "node_state": "BLUE",
                    "filepath": m.filepath,
                    "anomaly_type": m.anomaly_type,
                    "severity": m.severity,
                    "justification": m.justification,
                    "recommended_action": m.recommended_action,
                    "cluster_key": compute_cluster_key(m.filepath, m.anomaly_type),
                    "created_by": m.created_by,
                    "created_at": m.created_at,
                    "artifact_note": m.artifact_note,
                })

            from core.exclusion_engine import get_matcher
            matcher = get_matcher()
            if matcher.rules:
                kept: List[Dict[str, Any]] = []
                for f in findings:
                    excluded, rule_id, reason, action = matcher.evaluate(f)
                    if excluded and action == "hide_completely":
                        continue  # never surfaced, not even in an "include_excluded" view
                    f["excluded"] = excluded
                    f["excluded_by_rule_id"] = rule_id
                    f["excluded_reason"] = reason
                    kept.append(f)
                findings = kept
            else:
                for f in findings:
                    f["excluded"] = False
                    f["excluded_by_rule_id"] = None
                    f["excluded_reason"] = None

            overlays = {
                o.finding_id: o for o in session.query(FindingOverlay).filter(
                    FindingOverlay.finding_id.in_([f["finding_id"] for f in findings])
                ).all()
            } if findings else {}

            for f in findings:
                o = overlays.get(f["finding_id"])
                f["status"] = o.status if o else "new"
                f["assigned_to"] = o.assigned_to if o else None
                f["tags"] = (o.tags or []) if o else []
                f["mitre_techniques"] = (o.mitre_techniques or []) if o else []
                f["confidence"] = o.confidence if (o and o.confidence is not None) else default_confidence_for_severity(f.get("severity"))
                f["dismissed_by"] = o.dismissed_by if o else None
                f["dismissed_reason"] = o.dismissed_reason if o else None
                f["dismissed_at"] = o.dismissed_at if o else None
                if o and o.cluster_id:
                    f["cluster_key"] = o.cluster_id

        # "deleted" (permanent delete, as opposed to soft dismiss/false_positive)
        # is excluded unconditionally -- there is no "show deleted" view, by
        # design. See web/routes.py's /api/findings/delete.
        findings = [f for f in findings if f["status"] != "deleted"]
        if not include_deleted:
            findings = [f for f in findings if f["status"] not in ("dismissed", "false_positive")]
        if not include_excluded:
            findings = [f for f in findings if not f.get("excluded")]

        findings.sort(key=lambda f: self._SEVERITY_RANK.get(str(f.get("severity") or "").strip().upper(), 99))
        return findings

    def get_finding_by_id(self, finding_id: str) -> Optional[Dict[str, Any]]:
        for f in self.get_all_findings(include_deleted=True, include_excluded=True):
            if f["finding_id"] == finding_id:
                return f
        return None

    def get_topology(self) -> Dict[str, Any]:
        with self._lock:
            nodes_list = [dict(n) for n in self.nodes.values()]
        links = []
        for n in nodes_list:
            if n.get("parent"):
                links.append({"source": n["parent"], "target": n["id"]})
        return {"nodes": nodes_list, "links": links}

    def _sync_pause_event(self):
        """Bring pause_event in line with is_paused. Runs on the pipeline
        loop's thread (dispatched via call_soon_threadsafe) whenever that loop
        is running; reads self.pause_event at call time so it always targets
        the current event."""
        with self._lock:
            if self.is_paused:
                self.pause_event.clear()
            else:
                self.pause_event.set()

    async def wait_if_paused(self):
        if self.cancel_event.is_set():
            raise asyncio.CancelledError("Investigation cancelled")
        loop = asyncio.get_running_loop()
        with self._lock:
            if self.cancel_event.is_set():
                raise asyncio.CancelledError("Investigation cancelled")
            if self._pipeline_loop is not loop:
                # Capture the pipeline's real running loop for set_pause_state().
                # Each investigation runs under its own asyncio.run() loop, and an
                # asyncio.Event that already waited under a previous loop stays
                # bound to it, so start a fresh event for the new loop.
                self._pipeline_loop = loop
                self.pause_event = asyncio.Event()
            self._sync_pause_event()
            paused = self.is_paused
            event = self.pause_event
        if paused:
            self.log_event("SYSTEM", "Pipeline execution paused by analyst. Waiting for resume...", level="WARN")
            await event.wait()
            if self.cancel_event.is_set():
                raise asyncio.CancelledError("Investigation cancelled")

    def set_pause_state(self, pause: bool, announce: bool = True):
        """Pause/resume the pipeline. Safe to call from any thread (e.g. Flask
        request threads): if the pipeline's loop is running, the pause_event
        change is dispatched onto it via call_soon_threadsafe rather than
        touching the asyncio.Event cross-thread. With announce=False only the
        pause flag/event is updated (no pipeline_status change, no log entry),
        for internal resets such as starting/stopping an investigation."""
        with self._lock:
            self.is_paused = pause

            loop = self._pipeline_loop
            dispatched = False
            if loop is not None and not loop.is_closed() and loop.is_running():
                try:
                    loop.call_soon_threadsafe(self._sync_pause_event)
                    dispatched = True
                except RuntimeError:
                    # Loop closed between the check and the dispatch.
                    dispatched = False
            if not dispatched:
                # No pipeline loop running, so nothing can be awaiting the event.
                self._sync_pause_event()

            if not announce:
                return
            if pause:
                self.pipeline_status = "PAUSED"
            else:
                self.pipeline_status = "RUNNING"

        if pause:
            self.log_event("SYSTEM", "Investigation execution PAUSED.", level="WARN")
        else:
            self.log_event("SYSTEM", "Investigation execution RESUMED.", level="WARN")

    def get_available_drives(self) -> List[Dict[str, Any]]:
        drives = []
        if sys.platform == 'win32':
            import ctypes
            import string
            bitmask = ctypes.cdll.kernel32.GetLogicalDrives()
            for letter in string.ascii_uppercase:
                if bitmask & 1:
                    drive_path = f"{letter}:\\"
                    drives.append({"letter": letter, "path": drive_path, "exists": os.path.exists(drive_path)})
                bitmask >>= 1
        else:
            drives.append({"letter": "ROOT", "path": "/", "exists": True})
        return drives

    def get_existing_investigations(self, search_root=".") -> List[Dict[str, Any]]:
        try:
            folders = [Path(p) for p in glob.glob(os.path.join(search_root, "investigation_staging_*"))]
        except OSError:
            return []

        valid_folders = []
        for f in folders:
            try:
                if f.is_dir():
                    valid_folders.append((f, f.stat().st_mtime))
            except OSError:
                continue

        results = []
        for f, mtime in sorted(valid_folders, key=lambda x: x[1], reverse=True):
            try:
                raw_files = list(f.glob("**/raw/*"))
                meta_files = list(f.glob("**/metadata/*"))
                reports = list(f.glob("*.json"))
                results.append({
                    "folder_name": f.name,
                    "full_path": str(f.resolve().as_posix()),
                    "mtime": datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S"),
                    "raw_count": len(raw_files),
                    "meta_count": len(meta_files),
                    "has_master_report": any("Master" in r.name for r in reports)
                })
            except OSError:
                continue
        return results


bridge = WebHITLBridge()
