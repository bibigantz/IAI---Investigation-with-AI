"""
LNK & Container Analyzer -- Pure Automation (zero LLM tokens).

Child of the Document & Script Sub-Master. Targets the intake
`shortcut_container` route: Windows shortcuts (.lnk) and archives / disk
images (ZIP, 7z, RAR, CAB, GZIP, ISO9660, UDF, VHD/VHDX).

Shortcuts -- a self-contained [MS-SHLLINK] parser (works on LNKs from any
category, including ones the intake step pulled out of an ISO/ZIP, which
the collector's LECmd pass never sees):
  ShellLinkHeader (flags, ShowCommand), LinkTargetIDList (skipped),
  LinkInfo (LocalBasePath / network share), StringData (NAME_STRING,
  RELATIVE_PATH, WORKING_DIR, COMMAND_LINE_ARGUMENTS, ICON_LOCATION) and
  ExtraData's TrackerDataBlock (0xA0000003 -> NetBIOS MachineID of the
  machine the LNK was BUILT on -- a strong attribution/clustering pivot) and
  EnvironmentVariableDataBlock (0xA0000001).
  Behaviours: LOLBin target (cmd/powershell/mshta/rundll32/...), long or
  whitespace-padded arguments (hiding the real command from the Properties
  dialog -- ZDI-CAN-25373), hidden/minimised window, document icon on an
  executable target (T1036), UNC targets (T1187), plus the shared ATT&CK
  keyword table + script_analysis.deobfuscate() over the arguments.

Containers -- listing and lure-pattern scoring. The intake step already
extracted ZIP/ISO members so they are analysed by the right agent; here the
container itself is judged: MOTW-bypass disk images (T1553.005), encrypted
archives carrying executables (T1027.013), the "LNK + hidden DLL/script"
ISO layout used by Qakbot/IcedID/Bumblebee-era campaigns.
"""
import asyncio
import re
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.base_agent import BaseHITLAgent
from core.models import (
    BehaviorIndicator, ContainerAnalysisReport, FileIntakeManifest, FileIntakeRecord, ShortcutAnalysisReport,
)
from core.utils import locate_staging_directory
from . import file_common as fc
from .script_analysis import deobfuscate

AGENT_NAME = "LNK_Container_Analyzer"
MAX_ITEMS = 120

_LOLBINS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe",
    "regsvr32.exe", "msiexec.exe", "certutil.exe", "bitsadmin.exe", "conhost.exe", "forfiles.exe",
    "schtasks.exe", "curl.exe", "wmic.exe", "msbuild.exe", "installutil.exe", "regasm.exe", "regsvcs.exe",
    "odbcconf.exe", "pcalua.exe", "explorer.exe", "hh.exe", "control.exe", "cmstp.exe", "finger.exe", "tar.exe",
}
_DOC_ICON_RE = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|rtf)\b|imageres\.dll|shell32\.dll|moricons\.dll", re.I)
_SHOW_CMD = {1: "SW_SHOWNORMAL", 3: "SW_SHOWMAXIMIZED", 7: "SW_SHOWMINNOACTIVE"}

# LinkFlags
_HAS_IDLIST, _HAS_LINKINFO, _HAS_NAME, _HAS_RELPATH, _HAS_WORKDIR, _HAS_ARGS, _HAS_ICON, _IS_UNICODE = (
    0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80)


def parse_lnk(data: bytes) -> Dict[str, Any]:
    """[MS-SHLLINK] parser. Raises ValueError/struct.error on garbage."""
    if len(data) < 0x4C or struct.unpack_from("<I", data, 0)[0] != 0x4C:
        raise ValueError("not a shell link")
    flags = struct.unpack_from("<I", data, 0x14)[0]
    show_cmd = struct.unpack_from("<I", data, 0x3C)[0]
    out: Dict[str, Any] = {"flags": flags, "show_command": _SHOW_CMD.get(show_cmd, str(show_cmd))}
    pos = 0x4C
    if flags & _HAS_IDLIST:
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    if flags & _HAS_LINKINFO:
        li_size = struct.unpack_from("<I", data, pos)[0]
        li = data[pos:pos + li_size]
        if len(li) >= 0x1C:
            li_flags = struct.unpack_from("<I", li, 8)[0]
            local_off = struct.unpack_from("<I", li, 0x10)[0]
            net_off = struct.unpack_from("<I", li, 0x14)[0]
            suffix_off = struct.unpack_from("<I", li, 0x18)[0]
            if li_flags & 1 and local_off:
                out["local_base_path"] = li[local_off:].split(b"\x00", 1)[0].decode("latin-1", errors="ignore")
            if li_flags & 2 and net_off and net_off + 0x14 <= len(li):
                share_off = struct.unpack_from("<I", li, net_off + 8)[0]
                out["network_share"] = li[net_off + share_off:].split(b"\x00", 1)[0].decode("latin-1", errors="ignore")
            if suffix_off:
                suffix = li[suffix_off:].split(b"\x00", 1)[0].decode("latin-1", errors="ignore")
                if suffix:
                    out["common_path_suffix"] = suffix
        pos += li_size
    unicode = bool(flags & _IS_UNICODE)
    for flag, key in ((_HAS_NAME, "description"), (_HAS_RELPATH, "relative_path"), (_HAS_WORKDIR, "working_dir"),
                      (_HAS_ARGS, "arguments"), (_HAS_ICON, "icon_location")):
        if flags & flag:
            count = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            nbytes = count * 2 if unicode else count
            raw = data[pos:pos + nbytes]
            out[key] = raw.decode("utf-16le" if unicode else "latin-1", errors="ignore")
            pos += nbytes
    # ExtraData blocks (trailing malformed blocks must not discard parsed LNK fields)
    try:
        while pos + 8 <= len(data):
            size = struct.unpack_from("<I", data, pos)[0]
            if size < 8:
                break
            sig = struct.unpack_from("<I", data, pos + 4)[0]
            block = data[pos:pos + size]
            if sig == 0xA0000003 and len(block) >= 32:  # TrackerDataBlock
                out["machine_id"] = block[16:32].split(b"\x00", 1)[0].decode("latin-1", errors="ignore")
            elif sig == 0xA0000001 and len(block) >= 788:  # EnvironmentVariableDataBlock
                out["env_target"] = block[268:788].decode("utf-16le", errors="ignore").split("\x00", 1)[0]
            pos += size
    except struct.error:
        pass
    return out


def analyze_lnk(record: FileIntakeRecord) -> ShortcutAnalysisReport:
    data = fc.read_target_bytes(record, 5_000_000)
    report = ShortcutAnalysisReport(filepath=record.relative_path)
    try:
        parsed = parse_lnk(data)
    except (ValueError, struct.error) as e:
        report.behaviors.append(BehaviorIndicator(keyword="Malformed LNK", severity="Medium", technique_id="T1027",
                                                  description=f"Shortcut structure could not be parsed ({e}) -- truncated or deliberately malformed."))
        report.risk_score, report.status = 10, "Clean"
        return report

    target = parsed.get("local_base_path") or parsed.get("env_target") or ""
    if parsed.get("local_base_path") and parsed.get("common_path_suffix"):
        target = parsed["local_base_path"].rstrip("\\") + "\\" + parsed["common_path_suffix"]
    if parsed.get("network_share"):
        target = parsed["network_share"] + ("\\" + parsed.get("common_path_suffix", "") if parsed.get("common_path_suffix") else "")
    if not target and parsed.get("relative_path"):
        target = parsed["relative_path"]
    report.target_path = target or None
    report.arguments = parsed.get("arguments")
    report.working_dir = parsed.get("working_dir")
    report.icon_location = parsed.get("icon_location")
    report.description = parsed.get("description")
    report.relative_path = parsed.get("relative_path")
    report.machine_id = parsed.get("machine_id")
    report.show_command = parsed.get("show_command")

    behaviors: List[BehaviorIndicator] = []
    target_name = re.split(r"[\\/]", (target or "").strip().strip('"'))[-1].lower()
    args = report.arguments or ""
    if target_name in _LOLBINS:
        behaviors.append(BehaviorIndicator(keyword=f"LOLBin target: {target_name}", technique_id="T1204.002",
                                           severity="High" if args.strip() else "Medium",
                                           description=f"Shortcut launches {target_name}" + (f" with arguments: {args.strip()[:200]}" if args.strip() else "")))
    if len(args) > 260:
        behaviors.append(BehaviorIndicator(keyword="Oversized LNK arguments", technique_id="T1027", severity="Medium",
                                           description=f"{len(args)}-character command line (Explorer only displays the first 260)."))
    if re.match(r"^[\s\x00-\x1f]{40,}", args) or re.search(r"(?<!\s)\s{80,}(?=\S)", args):
        behaviors.append(BehaviorIndicator(keyword="Whitespace-padded LNK arguments", technique_id="T1564", severity="High",
                                           description="Arguments padded with whitespace/newlines so the real command is invisible in the Properties dialog (ZDI-CAN-25373)."))
    if report.show_command == "SW_SHOWMINNOACTIVE" and target_name in _LOLBINS:
        behaviors.append(BehaviorIndicator(keyword="Minimised window", technique_id="T1564.003", severity="Medium",
                                           description="Target runs minimised/inactive to hide the console window."))
    if report.icon_location and _DOC_ICON_RE.search(report.icon_location) and (target_name in _LOLBINS or Path(target_name).suffix in fc.EXECUTABLE_EXTENSIONS):
        behaviors.append(BehaviorIndicator(keyword="Document icon on executable target", technique_id="T1036", severity="High",
                                           description=f"Icon '{report.icon_location[:150]}' disguises an executable/LOLBin target as a document."))
    if (target or "").startswith("\\\\"):
        behaviors.append(BehaviorIndicator(keyword="UNC target", technique_id="T1187", severity="Medium",
                                           description=f"Target on a remote share ({target[:150]}) -- remote payload execution / NTLM leak."))
    if re.search(r"\\(Temp|AppData|ProgramData|Users\\Public)\\", target or "", re.I):
        behaviors.append(BehaviorIndicator(keyword="Target in user-writable path", technique_id="T1204.002", severity="Medium",
                                           description=f"Target lives in a user-writable staging directory: {target[:150]}"))

    if args:
        expanded, layers = deobfuscate(args)
        seen = {b.keyword for b in behaviors}
        for hit in fc.scan_behaviors(f"{target} {expanded}", "lnk"):
            if hit["keyword"] not in seen:
                behaviors.append(BehaviorIndicator(**hit))
        if layers:
            behaviors.append(BehaviorIndicator(keyword="Obfuscated LNK command line", technique_id="T1027", severity="High",
                                               description=f"Decoded argument payload: {layers[-1].output_excerpt[:300]}"))
    report.behaviors = behaviors
    report.risk_score = fc.behavior_score(b.dict() for b in behaviors)
    report.status = fc.status_from_score(report.risk_score)
    return report


def analyze_container(record: FileIntakeRecord, manifest: FileIntakeManifest) -> ContainerAnalysisReport:
    report = ContainerAnalysisReport(filepath=record.relative_path, container_type=record.detected_type)
    entries: List[Dict[str, Any]] = []
    if record.detected_type.startswith(("ZIP", "Java", "Android APK")):
        try:
            with zipfile.ZipFile(record.staged_path) as zf:
                for info in zf.infolist()[:500]:
                    if info.is_dir():
                        continue
                    entries.append({"name": info.filename, "size": info.file_size, "encrypted": bool(info.flag_bits & 1)})
        except Exception as e:
            report.behaviors.append(BehaviorIndicator(keyword="Unreadable archive", severity="Low", description=str(e)[:200]))
    elif record.detected_type.startswith("ISO9660"):
        try:
            for e in fc.Iso9660Reader(Path(record.staged_path)).walk(max_entries=500):
                entries.append({"name": e["path"], "size": e["size"], "hidden": e.get("hidden", False)})
        except Exception as e:
            report.behaviors.append(BehaviorIndicator(keyword="Unreadable ISO", severity="Low", description=str(e)[:200]))
    else:
        report.behaviors.append(BehaviorIndicator(
            keyword="Contents not listed", severity="Low",
            description=f"{record.detected_type}: members are not enumerated by the built-in reader -- mount read-only or extract (7-Zip) and re-ingest the folder."))

    for e in entries:
        e["risky"] = Path(e["name"].lower()).suffix in fc.RISKY_MEMBER_EXTENSIONS
    report.entries = entries[:200]
    report.entry_count = len(entries)
    report.encrypted_entries = sum(1 for e in entries if e.get("encrypted"))
    report.risky_entries = [e["name"] for e in entries if e["risky"]][:50]
    report.extracted_members = sum(1 for r in manifest.records if r.parent_container == record.relative_path)

    names = [e["name"].lower() for e in entries]
    exts = {Path(n).suffix for n in names}
    is_image = record.type_family == "disk_image"
    behaviors = report.behaviors
    if is_image and report.risky_entries:
        behaviors.append(BehaviorIndicator(keyword="Disk image delivering executable content", technique_id="T1553.005", severity="High",
                                           description=f"{record.detected_type} contains {', '.join(report.risky_entries[:6])} -- files inside a mounted image do not inherit Mark-of-the-Web."))
    if ".lnk" in exts and (exts & (fc.EXECUTABLE_EXTENSIONS | set(fc.SCRIPT_EXTENSIONS))) and len(entries) <= 15:
        behaviors.append(BehaviorIndicator(keyword="LNK + payload lure layout", technique_id="T1204.002", severity="Critical",
                                           description="Small container holding a shortcut next to a DLL/EXE/script -- the classic 'click the document' LNK lure that side-loads the hidden payload."))
    if any(e.get("hidden") for e in entries):
        behaviors.append(BehaviorIndicator(keyword="Hidden members", technique_id="T1564.001", severity="High",
                                           description="Members flagged hidden so the victim only sees the lure shortcut/document."))
    if report.encrypted_entries and report.risky_entries:
        behaviors.append(BehaviorIndicator(keyword="Encrypted archive with executables", technique_id="T1027.013", severity="High",
                                           description="Password-protected archive carrying executable/script members -- evades gateway scanning."))
    nested = [n for n in names if Path(n).suffix in (".zip", ".iso", ".img", ".rar", ".7z", ".vhd", ".vhdx")]
    if nested:
        behaviors.append(BehaviorIndicator(keyword="Nested containers", technique_id="T1027", severity="Medium",
                                           description=f"Archive-in-archive nesting: {', '.join(nested[:5])}."))
    if is_image and not entries and record.size_bytes < 200_000_000:
        behaviors.append(BehaviorIndicator(keyword="Unlisted small disk image", technique_id="T1553.005", severity="Medium",
                                           description="Small mountable image whose contents could not be listed here."))
    report.risk_score = fc.behavior_score(b.dict() for b in behaviors)
    report.status = fc.status_from_score(report.risk_score)
    return report


class LnkContainerAnalyzerAgent(BaseHITLAgent):
    """Pure automation -- never calls execute_llm_analysis()."""

    def __init__(self):
        super().__init__(
            agent_name=AGENT_NAME,
            system_prompt="Deterministic automation agent -- this system prompt is unused. See agents/file_analysis/lnk_container_analysis.py.",
            include_event_context=False,
        )

    async def process_task(self, staging_root: Path, targets: Optional[List[FileIntakeRecord]] = None,
                           manifest: Optional[FileIntakeManifest] = None):
        staging_root = Path(staging_root)
        manifest = manifest or fc.ensure_intake_manifest(staging_root)
        if targets is None:
            targets = fc.targets_for(manifest, route="shortcut_container")
        targets = targets[:MAX_ITEMS]
        if not targets:
            response = await self.submit_skipped("No shortcuts, archives or disk images were routed by the File Intake Classifier.")
            response.ai_analysis.update({"_shortcut_reports": [], "_container_reports": []})
            return response

        shortcuts: List[Tuple[ShortcutAnalysisReport, FileIntakeRecord]] = []
        containers: List[Tuple[ContainerAnalysisReport, FileIntakeRecord]] = []
        for rec in targets:
            if rec.type_family == "lnk":
                shortcuts.append((await asyncio.to_thread(analyze_lnk, rec), rec))
            else:
                containers.append((await asyncio.to_thread(analyze_container, rec, manifest), rec))

        anomalies = []
        for rep, rec in shortcuts:
            prov = fc.describe(rec)
            for b in rep.behaviors:
                anomalies.append(fc.make_anomaly(rep.filepath, b.keyword, b.severity,
                                                 f"{b.description} (target: {rep.target_path or '?'}; machine_id: {rep.machine_id or '?'}; {b.technique_id or '-'}){prov}",
                                                 "Pivot on the LNK MachineID across other lures; hunt the target command line in process telemetry."))
        for rep, rec in containers:
            prov = fc.describe(rec)
            for b in rep.behaviors:
                if b.severity == "Low" and rep.status == "Clean":
                    continue
                anomalies.append(fc.make_anomaly(rep.filepath, b.keyword, b.severity,
                                                 f"{b.description} ({rep.entry_count} member(s), {rep.extracted_members} extracted for analysis; {b.technique_id or '-'}){prov}",
                                                 "Extracted members are analysed by the matching File Analysis agents in this same run."))
        statuses = [r.status for r, _ in shortcuts] + [r.status for r, _ in containers]
        machine_ids = sorted({r.machine_id for r, _ in shortcuts if r.machine_id})
        deterministic = {
            "agent_name": self.agent_name, "status": fc.max_status(*statuses), "anomalies_found": anomalies,
            "summary": (f"{len(shortcuts)} shortcut(s), {len(containers)} container(s) analysed"
                        + (f"; LNK builder MachineID(s): {', '.join(machine_ids)}" if machine_ids else "") + "."),
        }
        parsed = {"staging_root": str(staging_root),
                  "shortcuts": [r.dict() for r, _ in shortcuts], "containers": [r.dict() for r, _ in containers]}
        response = await self.run_automated_with_hitl(parsed, deterministic)
        response.ai_analysis["_shortcut_reports"] = [r.dict() for r, _ in shortcuts]
        response.ai_analysis["_container_reports"] = [r.dict() for r, _ in containers]
        return response


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    root = locate_staging_directory(explicit_path=explicit_path)
    asyncio.run(LnkContainerAnalyzerAgent().process_task(root))
