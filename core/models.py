from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class FileMetadataRecord(BaseModel):
    """Structured, schema-validated inventory record for one file found in a
    high-risk execution path (Downloads, Temp, AppData, Public, ...)."""
    filename: str
    full_path: str
    extension: str
    size_bytes: int = Field(ge=0)
    created_utc: Optional[str] = Field(default=None, description="ISO-8601 UTC creation timestamp")
    modified_utc: Optional[str] = Field(default=None, description="ISO-8601 UTC last-modified timestamp")
    accessed_utc: Optional[str] = Field(default=None, description="ISO-8601 UTC last-accessed timestamp")
    md5: Optional[str] = None
    sha256: Optional[str] = None
    is_executable: bool = False
    signature_status: str = Field(
        default="NotChecked",
        description="Signed-Valid, Signed-Invalid, Unsigned, NotApplicable, CheckFailed, or NotChecked",
    )
    signature_subject: Optional[str] = None
    content_read: bool = False
    content_preview: Optional[str] = None
    note: Optional[str] = None


class RegistryPersistenceEntry(BaseModel):
    """One extracted persistence-relevant registry value."""
    hive_file: str
    hive_type: str = Field(description="SYSTEM, SOFTWARE, or NTUSER")
    key_path: str
    value_name: Optional[str] = None
    value_type: Optional[str] = None
    value_data: Optional[str] = None
    persistence_category: str = Field(
        description="E.g. 'Run Key', 'RunOnce Key', 'Service ImagePath', 'Winlogon Shell/Userinit', 'AppInit_DLLs'"
    )
    mitre_technique: Optional[str] = Field(default=None, description="E.g. 'T1547.001'")
    details: Dict[str, Any] = Field(
        default_factory=dict,
        description="Extra context, e.g. LoadAppInit_DLLs for AppInit_DLLs or ServiceDll for services",
    )


class CorrelatedSecurityEvent(BaseModel):
    """One pre-filtered, high-value Windows Event Log / Sysmon event."""
    event_id: int
    provider: Optional[str] = Field(default=None, description="EVTX Provider Name, e.g. 'Microsoft-Windows-Sysmon'")
    time_created_utc: Optional[str] = None
    channel: Optional[str] = None
    computer: Optional[str] = None
    event_type_label: str = Field(description="Human label, e.g. 'Process Creation', 'Logon Failure'")
    key_fields: Dict[str, Any] = Field(default_factory=dict)
    source_file: Optional[str] = None


class TimelineEvent(BaseModel):
    """One normalized event on the unified super-timeline, regardless of
    origin (MFT, EVTX, Plaso L2T CSV/JSONL/SQLite, or raw file inventory)."""
    timestamp_utc: str = Field(description="ISO-8601 UTC timestamp")
    source: str = Field(description="'MFT', 'EVTX', 'Plaso', or 'FileInventory'")
    macb: Optional[str] = Field(default=None, description="Which of Modified/Accessed/Changed/Born this represents")
    description: str
    path: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class TimestompingCandidate(BaseModel):
    """A file whose $STANDARD_INFORMATION and $FILE_NAME MFT timestamps
    disagree by more than a noise threshold -- a classic timestomping tell."""
    full_path: str
    si_created_utc: Optional[str] = None
    fn_created_utc: Optional[str] = None
    discrepancy_seconds: Optional[float] = None
    reason: str


class ExecutionArtifact(BaseModel):
    """One normalized execution-evidence record from Prefetch, Amcache, or
    Shimcache -- a single schema shared across all three sources so they can
    be cross-referenced (e.g. an Amcache entry with no matching Prefetch run)."""
    source: str = Field(description="'Prefetch', 'Amcache', or 'Shimcache'")
    executable_name: str
    full_path: Optional[str] = None
    run_count: Optional[int] = None
    last_execution_utc: Optional[str] = None
    first_seen_utc: Optional[str] = None
    volume_serial: Optional[str] = None
    sha1: Optional[str] = None
    size_bytes: Optional[int] = None
    is_masquerade_suspect: bool = False
    masquerade_reason: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class ProcessAnomaly(BaseModel):
    """One flagged discrepancy/anomaly surfaced while cross-referencing
    pslist/pstree/psxview for a single process."""
    pid: int
    process_name: Optional[str] = None
    ppid: Optional[int] = None
    anomaly_type: str = Field(
        description="E.g. 'Hidden From PsList', 'PPID Spoofing', 'Masquerading Name', "
                    "'Unexpected Parent', 'Orphaned Process'"
    )
    detail: str = Field(description="What was actually observed across the plugin outputs")
    severity: str = Field(default="Medium", description="High, Medium, or Low")


class ProcessTreeFinding(BaseModel):
    """Process & Thread Mapper output: the reconstructed tree plus every
    pslist/pstree/psxview discrepancy and parent-child anomaly found."""
    total_processes: int = 0
    hidden_or_unlinked_pids: List[int] = Field(
        default_factory=list, description="Present in psxview (csrss/thread/etc scan) but absent from pslist"
    )
    anomalies: List[ProcessAnomaly] = Field(default_factory=list)
    anomaly_score: float = Field(default=0.0, description="0-100 heuristic severity score for the whole process tree")
    process_tree: List[Dict[str, Any]] = Field(default_factory=list, description="Flattened pid->children tree")


class MalwareHandoffPayload(BaseModel):
    """Everything a downstream Malware Analysis Agent (here: File_Analysis_Father_Agent's
    PeStudio/Strings agents, via ProgramDataList/raw/) needs to pick up an extracted
    injected-memory dump without re-deriving anything the memory analyzer already knows."""
    dumped_file_path: str = Field(description="Path to the extracted VAD/payload dump on disk")
    staged_for_analysis_path: Optional[str] = Field(
        default=None, description="Path once copied into ProgramDataList/raw/ for the File Analysis pipeline"
    )
    sha256: Optional[str] = None
    md5: Optional[str] = None
    source_pid: int
    source_process_name: Optional[str] = None
    virtual_address: str = Field(description="Hex VAD base address the payload was dumped from")
    region_size_bytes: Optional[int] = None
    protection: Optional[str] = Field(default=None, description="E.g. PAGE_EXECUTE_READWRITE")
    pe_header_detected: bool = False
    disassembly_highlights: List[str] = Field(
        default_factory=list, description="First few disassembled instructions/opcodes, if extracted"
    )


class InjectedMemoryRegion(BaseModel):
    """One malfind-flagged VAD region, after LLM triage for false positives
    (JIT engines, Mono/.NET/Java runtimes, legitimate self-modifying code)."""
    pid: int
    process_name: Optional[str] = None
    virtual_address: str
    protection: Optional[str] = None
    region_size_bytes: Optional[int] = None
    is_false_positive: bool = False
    false_positive_reason: Optional[str] = None
    injection_technique: Optional[str] = Field(
        default=None, description="E.g. 'Reflective DLL Injection', 'Process Hollowing', 'Shellcode Injection'"
    )
    confidence: str = Field(default="Medium", description="High, Medium, or Low")
    handoff: Optional[MalwareHandoffPayload] = None


class NetworkConnection(BaseModel):
    """One netscan row, normalized."""
    protocol: str = Field(description="TCP or UDP")
    local_addr: Optional[str] = None
    local_port: Optional[int] = None
    foreign_addr: Optional[str] = None
    foreign_port: Optional[int] = None
    state: Optional[str] = None
    pid: Optional[int] = None
    owner_process: Optional[str] = None
    created_utc: Optional[str] = None


class SocketAnomaly(BaseModel):
    connection: NetworkConnection
    reason: str = Field(description="Why this socket was flagged")
    severity: str = Field(default="Medium", description="High, Medium, or Low")


class SocketCorrelation(BaseModel):
    """Network Socket Correlator output."""
    total_connections: int = 0
    flagged_sockets: List[SocketAnomaly] = Field(default_factory=list)
    orphan_endpoints: List[NetworkConnection] = Field(
        default_factory=list, description="Connections whose owning PID no longer exists in pslist"
    )


class MalfindCorrelation(BaseModel):
    """One MALFIND Correlator output row -- a malfind hit deterministically
    cross-referenced against handles/threads/modules, with a rule-derived
    severity. No LLM tokens are spent producing this."""
    pid: int
    process_name: Optional[str] = None
    virtual_address: str
    protection: Optional[str] = None
    region_size_bytes: Optional[int] = None
    unbacked_vad: bool = Field(description="True if the VAD has no backing file (PrivateMemory, no mapped image)")
    thread_start_in_region: bool = Field(
        default=False, description="A thread's start address (windows.thrdscan.ThrdScan) falls inside this VAD"
    )
    remote_handle_present: bool = Field(
        default=False, description="Another process holds a PROCESS_VM_WRITE/PROCESS_CREATE_THREAD handle to this PID"
    )
    remote_handle_owner_pid: Optional[int] = None
    belongs_to_loaded_module: bool = Field(
        default=False, description="The VA falls inside a range windows.dlllist.DllList reports as a legitimate loaded module"
    )
    matched_rules: List[str] = Field(default_factory=list, description="Which deterministic rules fired, in order")
    confidence_score: int = Field(ge=0, le=100, description="0-100, derived purely from matched_rules")
    severity: str = Field(description="Critical, High, Medium, or Low -- derived purely from confidence_score")


class MemoryAnalysisReport(BaseModel):
    """Top-level Father Agent aggregate -- what Memory_Analysis_Master_Report.json holds."""
    orchestrator: str = "Memory_Analysis_Father_Agent"
    staging_root: str
    timestamp: str
    memory_image: Optional[str] = None
    process_tree: Optional[ProcessTreeFinding] = None
    injected_regions: List[InjectedMemoryRegion] = Field(default_factory=list)
    malfind_correlations: List[MalfindCorrelation] = Field(default_factory=list)
    socket_correlation: Optional[SocketCorrelation] = None
    total_anomalies_flagged: int = 0
    critical_findings: List[Dict[str, Any]] = Field(default_factory=list)
    handoffs_to_malware_analysis: List[MalwareHandoffPayload] = Field(default_factory=list)
    detailed_agent_reports: List[Dict[str, Any]] = Field(default_factory=list)


class FileHashSet(BaseModel):
    """Every identifying hash the File Analysis pipeline computes for one
    artifact -- exact (md5/sha1/sha256), fuzzy (ssdeep/TLSH, for near-duplicate/
    variant matching), and format-specific structure hashes (imphash and Rich
    header hash for PE, typehash for ELF's analogous "shape of imports")."""
    md5: Optional[str] = None
    sha1: Optional[str] = None
    sha256: Optional[str] = None
    ssdeep: Optional[str] = None
    tlsh: Optional[str] = None
    imphash: Optional[str] = Field(default=None, description="PE import-table hash")
    rich_header_hash: Optional[str] = Field(default=None, description="md5 of the decoded PE Rich header")
    typehash: Optional[str] = Field(default=None, description="ELF import/symbol-shape hash")


class MitreMapping(BaseModel):
    """One capability, mapped to ATT&CK -- from CAPA when available, otherwise
    from the built-in import/keyword heuristics (see `source`)."""
    capability: str = Field(description="CAPA rule name, e.g. 'inject thread into remote process'")
    technique_id: Optional[str] = Field(default=None, description="E.g. 'T1055.002'")
    technique_name: Optional[str] = None
    tactic: Optional[str] = Field(default=None, description="E.g. 'Defense Evasion', 'Persistence'")
    confidence: str = Field(default="Medium", description="High, Medium, or Low")
    matched_addresses: List[str] = Field(default_factory=list, description="Hex addresses CAPA matched at, if provided")
    source: str = Field(default="capa", description="'capa-cli', 'capa-mcp', or 'import-heuristic'")
    namespace: Optional[str] = Field(default=None, description="CAPA rule namespace, e.g. 'host-interaction/process/inject'")


class FileIntakeRecord(BaseModel):
    """One staged file as identified by the File Intake Classifier -- the
    routing contract every downstream File Analysis agent reads, so no agent
    re-derives file type/hashes/provenance on its own."""
    staged_path: str = Field(description="Absolute path of the copy inside the staging folder")
    relative_path: str = Field(description="Path relative to the staging root -- used as the anomalies_found join-key")
    original_path: Optional[str] = Field(default=None, description="Where the collector found it on the evidence drive (hash_manifest.csv)")
    source_category: str
    filename: str
    size_bytes: int = 0
    hashes: FileHashSet = Field(default_factory=FileHashSet)
    entropy: float = 0.0
    detected_type: str = Field(description="Human label from magic bytes, e.g. 'PE32+ DLL', 'OOXML (docm)', 'PDF 1.7'")
    type_family: str = Field(
        description="pe, elf, office_ole, office_ooxml, rtf, pdf, script, lnk, archive, disk_image, onenote, other"
    )
    analysis_route: str = Field(description="binary, document, script, shortcut_container, or none")
    script_language: Optional[str] = Field(default=None, description="powershell, javascript, vbscript, batch, hta, wsf, python, shell")
    extension_mismatch: bool = False
    mismatch_detail: Optional[str] = None
    has_motw: bool = Field(default=False, description="A Zone.Identifier ADS (Mark-of-the-Web) exists for the file")
    motw_details: Dict[str, str] = Field(default_factory=dict, description="ZoneId / HostUrl / ReferrerUrl when the stream was readable")
    handoff_source_agent: Optional[str] = Field(default=None, description="Set when another agent handed this file off (handoffs.json)")
    parent_container: Optional[str] = Field(default=None, description="relative_path of the archive/ISO this file was extracted from")
    duplicate_of: Optional[str] = Field(default=None, description="relative_path of the first file with the same sha256")
    indicators: List[Dict[str, Any]] = Field(default_factory=list)


class FileIntakeManifest(BaseModel):
    """File_Intake_Manifest.json -- the full routed inventory."""
    staging_root: str
    timestamp: str
    total_files_seen: int = 0
    unique_files: int = 0
    by_family: Dict[str, int] = Field(default_factory=dict)
    records: List[FileIntakeRecord] = Field(default_factory=list)
    skipped: List[Dict[str, Any]] = Field(default_factory=list, description="Files not analyzed, with reason")
    extracted_from_containers: int = 0


class StaticAnalysisReport(BaseModel):
    """PE/ELF Static Triage output -- pure automation, no LLM."""
    filepath: str
    file_type: str = Field(description="'PE', 'ELF', or 'Unknown'")
    hashes: FileHashSet
    overall_entropy: float = 0.0
    section_entropies: Dict[str, float] = Field(default_factory=dict)
    packing_suspected: bool = False
    suspicious_imports: Dict[str, List[str]] = Field(
        default_factory=dict, description="category -> ['dll.ApiName', ...], e.g. 'process_injection'"
    )
    capa_capabilities: List[MitreMapping] = Field(default_factory=list)
    pe_metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="compile time, subsystem, entry point section, ASLR/DEP, .NET, TLS callbacks, overlay, signature, version info",
    )
    indicators: List[Dict[str, Any]] = Field(default_factory=list, description="Raw deterministic indicator list")
    status: str = Field(description="Clean, Suspicious, or Critical")
    summary: str = ""


class DecodedStringArtifact(BaseModel):
    """One string that only became meaningful after automated decoding."""
    encoded: str
    decoded: str
    encoding: str = Field(description="E.g. 'single-byte-xor:0x5a', 'base64', 'floss-stack', 'floss-decoded'")
    offset: Optional[str] = Field(default=None, description="Hex file/VA offset, if known")
    looks_like: Optional[str] = Field(default=None, description="'PE header', 'URL', 'IP', 'config-blob', etc.")


class DecompiledFunctionFinding(BaseModel):
    """One Ghidra-decompiled function the automation step judged worth an
    LLM's attention, plus whatever the LLM concluded about it."""
    function_name: str
    address: str
    cyclomatic_complexity: int = 0
    is_high_priority: bool = False
    priority_reason: Optional[str] = None
    intent_summary: Optional[str] = None
    crypto_algorithm_identified: Optional[str] = Field(default=None, description="E.g. 'RC4', 'AES-128-CBC', 'Custom XOR'")
    c2_config_extracted: Optional[Dict[str, Any]] = None
    suggested_rename: Optional[str] = None
    anti_analysis_technique: Optional[str] = None


class ReverseEngineeringModel(BaseModel):
    """Reverse Engineering & String Analyzer output."""
    filepath: str
    ghidra_project: Optional[str] = None
    functions_total: int = 0
    functions_analyzed_by_llm: int = 0
    high_priority_functions: List[DecompiledFunctionFinding] = Field(default_factory=list)
    decoded_strings: List[DecodedStringArtifact] = Field(default_factory=list)
    extracted_c2_config: Optional[Dict[str, Any]] = None
    status: str = Field(description="Clean, Suspicious, or Critical")
    summary: str = ""


class ExtractedIOCSet(BaseModel):
    """Network/host indicators pulled out of a file's content (strings,
    decoded layers, macro source, PDF URIs...). Deduplicated, capped."""
    urls: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    ipv4: List[str] = Field(default_factory=list)
    emails: List[str] = Field(default_factory=list)
    registry_keys: List[str] = Field(default_factory=list)
    file_paths: List[str] = Field(default_factory=list)
    crypto_wallets: List[str] = Field(default_factory=list)


class BehaviorIndicator(BaseModel):
    """One suspicious keyword/construct found in a document macro or script,
    mapped to ATT&CK where a mapping is well-established."""
    keyword: str
    description: str
    technique_id: Optional[str] = None
    severity: str = Field(default="Medium", description="Critical, High, Medium, or Low")


class OfficeDocumentReport(BaseModel):
    """Office Macro Analyzer output (OLE2 .doc/.xls/.ppt, OOXML .docm/.xlsm/...,
    RTF)."""
    filepath: str
    container_format: str = Field(description="OLE2, OOXML, RTF, or Unknown")
    analyzer: str = Field(default="builtin", description="'oletools' or 'builtin' (reduced fallback)")
    has_vba_macros: bool = False
    has_xlm_macros: bool = False
    autoexec_triggers: List[str] = Field(default_factory=list)
    behaviors: List[BehaviorIndicator] = Field(default_factory=list)
    external_relationships: List[Dict[str, str]] = Field(
        default_factory=list, description="OOXML TargetMode=External rels (remote template injection, MSDT, oleObject links)"
    )
    embedded_objects: List[str] = Field(default_factory=list, description="OLE objects / ActiveX / RTF objdata class names")
    dde_links: List[str] = Field(default_factory=list)
    macro_source_excerpt: Optional[str] = Field(default=None, description="Deobfuscated (olevba reveal) source, truncated")
    iocs: ExtractedIOCSet = Field(default_factory=ExtractedIOCSet)
    risk_score: int = Field(default=0, ge=0, le=100)
    status: str = "Clean"


class PdfDocumentReport(BaseModel):
    """PDF Document Analyzer output -- pdfid-style keyword census plus
    JavaScript/URI/embedded-file extraction from decompressed streams."""
    filepath: str
    header_version: Optional[str] = None
    keyword_counts: Dict[str, int] = Field(default_factory=dict)
    obfuscated_names: int = Field(default=0, description="Count of '#xx'-hex-escaped PDF names (pdfid's obfuscation tell)")
    javascript_snippets: List[str] = Field(default_factory=list)
    launch_targets: List[str] = Field(default_factory=list)
    uris: List[str] = Field(default_factory=list)
    embedded_file_names: List[str] = Field(default_factory=list)
    encrypted: bool = False
    streams_decoded: int = 0
    behaviors: List[BehaviorIndicator] = Field(default_factory=list)
    iocs: ExtractedIOCSet = Field(default_factory=ExtractedIOCSet)
    risk_score: int = Field(default=0, ge=0, le=100)
    status: str = "Clean"


class DeobfuscationLayer(BaseModel):
    technique: str = Field(description="E.g. 'powershell -EncodedCommand', 'FromBase64String', '[char] join', 'backtick strip'")
    output_excerpt: str


class ScriptAnalysisReport(BaseModel):
    """Script Deobfuscation Analyzer output (PowerShell/JS/VBS/HTA/BAT/WSF)."""
    filepath: str
    language: str
    size_bytes: int = 0
    obfuscation_score: int = Field(default=0, ge=0, le=100, description="Heuristic: entropy, long lines, char-code density, concat density")
    deobfuscation_layers: List[DeobfuscationLayer] = Field(default_factory=list)
    behaviors: List[BehaviorIndicator] = Field(default_factory=list)
    iocs: ExtractedIOCSet = Field(default_factory=ExtractedIOCSet)
    risk_score: int = Field(default=0, ge=0, le=100)
    status: str = "Clean"


class ShortcutAnalysisReport(BaseModel):
    """One parsed Windows .lnk (MS-SHLLINK)."""
    filepath: str
    target_path: Optional[str] = None
    arguments: Optional[str] = None
    working_dir: Optional[str] = None
    icon_location: Optional[str] = None
    description: Optional[str] = None
    relative_path: Optional[str] = None
    machine_id: Optional[str] = Field(default=None, description="NetBIOS name from the TrackerDataBlock -- the machine the LNK was built on")
    show_command: Optional[str] = None
    behaviors: List[BehaviorIndicator] = Field(default_factory=list)
    risk_score: int = Field(default=0, ge=0, le=100)
    status: str = "Clean"


class ContainerAnalysisReport(BaseModel):
    """One archive / disk image (ZIP, ISO9660, IMG, VHD(X), 7z, RAR, CAB)."""
    filepath: str
    container_type: str
    entry_count: int = 0
    entries: List[Dict[str, Any]] = Field(default_factory=list, description="name, size, encrypted, risky")
    encrypted_entries: int = 0
    risky_entries: List[str] = Field(default_factory=list, description="Executable/script/LNK members")
    extracted_members: int = Field(default=0, description="Members the intake step extracted and routed for analysis")
    behaviors: List[BehaviorIndicator] = Field(default_factory=list)
    risk_score: int = Field(default=0, ge=0, le=100)
    status: str = "Clean"


class FileVerdict(BaseModel):
    """File Verdict Correlator output -- one per analyzed file, fusing every
    File Analysis agent's evidence about it into one auditable score."""
    filepath: str
    original_path: Optional[str] = None
    sha256: Optional[str] = None
    type_family: str
    score: int = Field(ge=0, le=100)
    verdict: str = Field(description="Critical, Suspicious, or Clean")
    contributing_agents: List[str] = Field(default_factory=list)
    reasons: List[str] = Field(default_factory=list, description="Each scored rule that fired, with its points")
    mitre_techniques: List[str] = Field(default_factory=list)
    iocs: ExtractedIOCSet = Field(default_factory=ExtractedIOCSet)
    handoff_source_agent: Optional[str] = None
    similar_files: List[str] = Field(default_factory=list, description="Other files sharing an imphash/rich-header hash")


class MalwareAnalysisReport(BaseModel):
    """Top-level File / Malware Analysis Father Agent aggregate -- what
    File_Analysis_Master_Report.json holds."""
    orchestrator: str = "File_Analysis_Father_Agent"
    staging_root: str
    timestamp: str
    intake_summary: Dict[str, Any] = Field(default_factory=dict)
    target_file: Optional[str] = Field(default=None, description="Highest-scoring file in this run")
    static: Optional[StaticAnalysisReport] = Field(default=None, description="Static report of target_file, if it is a binary")
    static_reports: List[StaticAnalysisReport] = Field(default_factory=list)
    capabilities_by_file: Dict[str, List[MitreMapping]] = Field(default_factory=dict)
    reverse_engineering: Optional[ReverseEngineeringModel] = None
    reverse_engineering_skipped_reason: Optional[str] = None
    office_reports: List[OfficeDocumentReport] = Field(default_factory=list)
    pdf_reports: List[PdfDocumentReport] = Field(default_factory=list)
    script_reports: List[ScriptAnalysisReport] = Field(default_factory=list)
    shortcut_reports: List[ShortcutAnalysisReport] = Field(default_factory=list)
    container_reports: List[ContainerAnalysisReport] = Field(default_factory=list)
    file_verdicts: List[FileVerdict] = Field(default_factory=list)
    aggregated_iocs: ExtractedIOCSet = Field(default_factory=ExtractedIOCSet)
    overall_verdict: str = "Clean"
    total_anomalies_flagged: int = 0
    critical_findings: List[Dict[str, Any]] = Field(default_factory=list)
    sub_agent_errors: Dict[str, str] = Field(default_factory=dict)
    detailed_agent_reports: List[Dict[str, Any]] = Field(default_factory=list)


class ForensicAnomaly(BaseModel):
    filepath: str = Field(description="The full path of the suspicious artifact")
    anomaly_type: str = Field(description="E.g., 'Double Extension', 'Unsigned Binary', 'Suspicious Path'")
    severity: str = Field(description="High, Medium, or Low")
    justification: str = Field(description="Why this was flagged based on the parsed data")
    recommended_action: str = Field(description="What the HITL analyst should investigate next")


class AgentAnalysisReport(BaseModel):
    agent_name: str
    status: str = Field(description="Clean, Suspicious, or Critical")
    anomalies_found: List[ForensicAnomaly] = []
    summary: str = Field(description="A brief overview of the findings")


class AgentResponse(BaseModel):
    agent_name: str
    raw_data_parsed: Any
    ai_analysis: Dict
    # PENDING_APPROVAL -> APPROVED, SKIPPED (nothing to analyze), or ERROR
    # (the LLM analysis itself failed -- NOT a clean result).
    status: str = "PENDING_APPROVAL"


class HumanFeedback(BaseModel):
    action: str
    feedback: Optional[str] = None
