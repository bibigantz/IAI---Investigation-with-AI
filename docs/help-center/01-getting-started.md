# Getting Started: Launch Hub & Topology

## Launching an investigation `#AgentConfiguration` {#launching-an-investigation}

The Launch Hub (`/`) is a single page with two states: the **Setup Hub**
(no investigation running) and the **Active Dashboard** (one is), toggled
automatically based on pipeline status.

### Step-by-step: starting a new investigation {#new-investigation-steps}

The Setup Hub uses a clean two-tab layout — **New Investigation** and **Existing Cases** — so launching a fresh run and resuming a prior staging folder stay uncluttered.

1. Pick a **scope**: Full System Analysis (all agents), Windows Forensics
   only, File/Malware Analysis only, or Volatility Memory Analysis only.
2. Pick a **target drive** to collect from, "Skip drive collection" if
   you're supplying files directly instead, or — if what you actually want
   analyzed is one specific folder rather than a whole drive — click
   **Browse…** next to "...or investigate a specific folder instead" to
   open an in-app folder picker. It starts at your drives and lets you
   click down into subfolders (however deeply nested — a folder named
   `test` three levels into a drive works fine); **Use This Folder** fills
   in the path for you, so you never have to type an absolute path by hand.
   Non-standard or unfamiliar folder layouts are automatically inspected by
   the **Adaptive AI Evidence Router** (`Generic_Evidence_Router_Agent`),
   which routes recognized Windows, Memory, or File artifacts to the right
   specialized agents and hands unknown log formats off to the **Generic
   Cyber Expert** (`Generic_Cyber_Expert_Agent`).
3. Depending on scope, one or more upload areas appear (with live upload
   progress bars and **no hardcoded 20,000-file ZIP limit** — archive limits
   default to `0 = Unlimited` and are configurable in System Management):
   - **File / Collector ZIP upload** (Full/File scope): `.exe`, `.dll`,
     `.sys`, `.zip`, `.rar`, `.7z`, including full ZIP64 archives produced
     by `IAI_Collector.exe`. Password-protected ZIPs are auto-extracted
     using the common malware analysis password `infected` automatically.
   - **Memory dump upload** (Full/Memory scope): `.raw`, `.dmp`, `.vmem`,
     `.mem`, `.lime` — or a Memory-Only collector ZIP (automatically routed
     to `MemoryDumps/raw/` and auto-switched to `MEMORY` scope when no disk
     artifacts are present).
   - **Deep file extraction** (Full/File scope): a separate "extract and
     stage for analysis" uploader for archives you want unpacked and fed
     straight into the File Analysis pipeline.
4. Optionally add **case context** — free text injected into every agent's
   system prompt (e.g. "Investigating a suspected phishing-delivered
   payload reported by the user around 14:00 on 2026-09-28").
5. Click **Launch AI Swarm Pipeline**.

![Launch Hub Setup view with Full System Analysis scope selected and all three upload areas visible](/static/img/help/launch-hub-setup.png)
*Figure 1: The Setup Hub with scope set to "Full system analysis (all tiers)," showing the drive selector and all three conditional upload areas expanded.*

> ✅ **Best Practice:** if you're doing a memory-only analysis and skipping
> drive collection, the memory-dump uploader is the only thing gating
> launch — you'll get a clear warning ("Memory Analysis scope requires a
> memory dump file...") if you try to launch without one.

### Stopping and resuming evidence collection {#stop-continue-collecting}

Collection (Phase 1 — copying artifacts off the target drive, before any AI
agent runs) can be genuinely interrupted and picked back up later, not just
aborted.

1. While the dashboard shows **"Collecting evidence..."**, click
   **Stop Collecting**. This isn't an instant kill — it finishes whatever
   single category or step it's mid-way through, saves exactly how far it
   got to `collection_progress.json` in the staging folder, and then exits.
2. The dashboard switches to **"Evidence collection stopped"**, showing how
   many categories and steps were already completed.
3. Click **Continue Collecting** whenever you're ready — same drive, same
   scope, same staging folder, automatically, because the collector
   remembered them. It skips every category and step already finished
   (nothing gets re-copied) and continues with whatever's left.
4. Once collection actually finishes (whether in one pass or several
   stop/continue cycles), it moves on to the AI agent swarm exactly as if it
   had never been interrupted.

> ℹ️ **Info:** This is specific to the *collection* phase. Once agents start
> analyzing (dashboard shows a normal pipeline status instead of a
> collection banner), the controls go back to the usual Pause/Resume/Stop
> Swarm — those are a separate mechanism (they gate the human-in-the-loop
> approval wait, not a running subprocess) and don't save/resume progress
> the way collection does.

> ✅ **Best Practice:** Stop Collecting is safe to use even on a whim —
> nothing already copied and hash-verified is ever redone or re-verified
> unnecessarily, and the hash-verification record for everything collected
> before the stop is preserved across the interruption, not overwritten.

### Step-by-step: resuming an existing investigation {#resuming-investigation-steps}

1. The Setup Hub's right panel lists every `investigation_staging_*` folder
   found in the project root — modified time, file counts, and whether a
   final report already exists.
2. Click a session to select it (the most recent is auto-selected).
3. Optionally add case context, then click **Resume Selected Session**.

> ⚠️ **Warning:** resuming always restarts the pipeline with scope **`ALL`**
> and no drive collection, regardless of what scope the session was
> originally launched with. If you started a Memory-only investigation and
> later resume it, you're not just re-running the memory tier — you're
> potentially kicking off Windows Forensics and File Analysis against
> whatever's already staged, too.

![Existing Staging Sessions list with one session showing a "Report ready" badge](/static/img/help/existing-sessions.png)
*Figure 2: The Existing Staging Sessions panel — a completed investigation folder showing "Report ready" next to a download and delete icon.*

### The Active Dashboard {#active-dashboard}

Once running: four KPI tiles (pipeline status, execution mode, pending
HITL approvals, total swarm nodes), live **progress bars** for every active
phase (Evidence Collection, AI Swarm Investigation, and File Uploads),
Pause/Resume, Stop Swarm (confirms before terminating), Download Report
(appears once the master report exists), a live log terminal (polls every
2 seconds) paired with the **All-in-One System AI Copilot**, a quick
case-context injection box that updates the *currently active*
investigation's context on the fly, and an **Add File** button right next
to it.

> ℹ️ **Info:** **Add File** lets you feed a new suspect file into a
> *running* or *completed* investigation without restarting it — click it,
> pick a file (or ZIP), and IAI immediately stages it into
> `ProgramDataList/raw/` and **automatically triggers the File & Malware
> Analysis agent** (`FileAnalysisMaster`) on the newly added file(s). New
> findings appear on the Findings page as soon as the pass finishes.

### All-in-One System AI Copilot {#ai-copilot}

Sitting right next to the Live Investigation Log Stream is the built-in
**AI Copilot** — an interactive assistant that has live, secret-free
visibility into the entire platform:

- **Live investigation awareness**: reads the active log stream, agent
  states, generated reports, and individual findings (ask it to explain a
  warning in the logs, summarize a specific agent's output, or dig into a
  finding).
- **Full system & tooling awareness**: knows your current server runtime,
  all 12 bundled forensic binaries, loaded YARA/Sigma rules (including the
  120 bundled SigmaHQ rules), installed Volatility 3 symbols, staged cases,
  and user/approval status — with API keys and password hashes strictly
  redacted.
- **Built-in documentation expertise**: knows the User Guide, SOP, and
  Help Center by heart, so you can ask how-to questions about any
  Management Console setting or triage workflow without leaving the
  dashboard.
- **Collapsible (`− Minimize`)**: click **−** in the Copilot header to
  collapse it into a compact bar when you want a full-width log terminal;
  your preference is saved in `localStorage`. Available to `viewer`
  accounts as well (read-only).

When something needs your decision, the **Pending HITL** badge in the
navbar turns into a flickering red pill so it's hard to miss even if
you're on a different page — it stops flickering the instant the last
pending approval is resolved.

> ℹ️ **Info:** The Agent Control Center, Topology, and Findings pages all
> live-update on the same 2-second poll as the Launch Hub — you don't need
> to reload the page to see a new pending approval or a state change while
> you're sitting on one of those pages.

### Execution mode: SUPERVISED vs. AUTOMATIC {#execution-mode}

Toggled from the navbar, applies platform-wide immediately:

- **SUPERVISED** (default): every agent pauses after producing its
  analysis and waits for you to Approve or Revise via the HITL queue.
- **AUTOMATIC**: every agent's output is auto-approved the instant it's
  produced — no human gate. Useful for a fast unattended first pass, but
  means nothing gets a second look before becoming a finding (and, for
  Memory Analysis specifically, means the Injected Code Analyzer's
  handoff to File Analysis fires automatically too, since approval is
  the trigger for that handoff).

![Mode toggle in the navbar switching from SUPERVISED to AUTOMATIC](/static/img/help/mode-toggle.png)
*Figure 3: The navbar mode badge showing "AUTOMATIC" after clicking Switch, with the "Execution mode set to AUTOMATIC." confirmation toast visible bottom-right.*

---

## Agent Control Center `#AgentConfiguration` {#agent-control-center}

`/agents` — a direct window into any single agent's raw parsed data and AI
analysis, plus the HITL approve/revise controls (the same underlying
`/api/hitl/approve` and `/api/hitl/revise` endpoints used by the Topology
page's node-click drawer).

![Agent Control Center with an agent selected, showing raw data and AI analysis side by side](/static/img/help/agent-control-center.png)
*Figure 4: The Agent Control Center — `CAPA_Capability_Mapper` selected, syntax-highlighted raw tool output on the left ("Raw parsed tool data"), the structured "Proposed AI analysis & anomalies" cards on the right, System Prompt Override box above.*

> ℹ️ **Info:** Saving a **System Prompt Override** on this page takes
> effect on the *next* run of that agent (it doesn't retroactively rewrite
> a prompt for an agent already mid-analysis) — see
> [System Management](06-system-management.md#agent-prompt-overrides).

---

## Topology View {#topology-view}

`/topology` — a live SVG diagram of every agent node (Master → Father →
Sub-master → Leaf), color-coded by state: **Gray** idle, **Green** active,
**Yellow** action required (HITL pending), **Blue** approved. Pan by
dragging, zoom with the on-canvas controls, maximize for a full-screen
view. Clicking any node opens the same detail drawer / approve-revise flow
as the Agent Control Center.

![Topology view showing the full agent tree with several nodes in different states](/static/img/help/topology-view.png)
*Figure 5: The Topology diagram mid-investigation — Master Analyst and File Analysis Father green (active), their already-finished leaf nodes blue (approved), Windows Forensics and Memory Analysis Father Agents still gray (idle, not yet started).*

---

## How the swarm actually orchestrates itself {#orchestration-details}

Useful for understanding *why* a run behaves the way it does, especially
under SUPERVISED mode where every approval click is a synchronization
point:

- **38-node topology with Adaptive AI Routing**: before the main Father
  Agents run, Stage 0 (`Generic_Evidence_Router_Agent`) inspects any
  non-standard or unknown uploaded folders, maps recognized artifacts to
  the appropriate Windows, Memory, or File staging paths, and dispatches
  unrecognized evidence formats (such as Linux logs, firewall/web/SIEM
  exports, or custom cloud dumps) to Stage 4's **Generic Cyber Expert
  Agent** (`Generic_Cyber_Expert_Agent`) so nothing is silently ignored.
- **Father Agent execution order is always Memory → Windows → File → Generic Cyber Expert** —
  deliberately, not alphabetical. File Analysis is the terminal handoff
  destination (from Memory Analysis's Injected Code Analyzer), so running
  it after Memory & Windows means same-run handoffs have already landed by
  the time File Analysis starts.
- **A failed Father Agent doesn't stop the others.** Each runs in its own
  try/except; a failure is recorded and logged, the master report still
  compiles at the end with whatever did complete, and the pipeline status
  reflects "completed with partial results" rather than a hard failure —
  unless *every* father agent failed, in which case the whole run is
  marked errored.
- **Only two places in the whole agent tree run sub-agents concurrently**:
  Memory Analysis's second stage (Injected Code Analyzer + Process/Thread
  Mapper + Network Socket Correlator run simultaneously via
  `asyncio.gather`), and File Analysis (Binary sub-master + Docs & Scripts
  sub-master + YARA run simultaneously, and the four document/script
  analyzers run concurrently inside their sub-master). Every other orchestrator level
  — including all of Windows Forensics's six leaf agents — runs strictly
  sequentially. In SUPERVISED mode, that means clicking Approve on one
  Windows Forensics finding is what unblocks the *next* one, one at a time.

---

## Field Collection Kit (`IAI_Collector.exe`) {#field-collection-kit}

For acquiring evidence on an air-gapped or Python-less Windows target
machine, use the standalone **`IAI_Collector.exe`** (included in the
release assets or built locally via `python build_collector_exe.py`). Run
it as Administrator on the target host in any of **three collection
modes**:

- **`--mode machine`** — collects host forensic artifacts only (Registry
  hives, EVTX/Sysmon logs, Prefetch, Amcache/Shimcache, MFT, Sysinternals
  Autoruns, Downloads, Temp, Startup, etc.).
- **`--mode full`** — collects **both** live physical RAM and host
  forensic artifacts, following strict **Order of Volatility** (captures
  RAM first via bundled WinPmem / DumpIt fallback before touching disk
  artifacts).
- **`--mode memory`** — captures a live physical RAM dump only, skipping
  disk artifact collection entirely.

`IAI_Collector.exe` packages its output into a **ZIP64** archive (no 4 GB
limit) with a live progress display and SHA-256 hash manifest. Upload that
ZIP directly on the Launch Hub (or copy the extracted
`investigation_staging_<timestamp>_<hostname>/` folder into the server's
data directory so it appears under **Existing Cases**).

> ℹ️ **Info:** `IAI_Collector.exe` is for *acquisition* only — analysis
> happens back on the main IAI server after you transfer the ZIP or
> staging folder. It never requires Python or internet access on the
> target machine.

---

## Collector scopes, precisely {#collector-scopes}

The four scope values (`ALL`, `WINDOWS`, `FILE`, `MEMORY`) aren't just an
agent filter — they also control what the **collector itself** gathers
before any agent runs:

- `MEMORY` scope **skips evidence collection entirely** — the whole point
  is "don't touch the disk, just analyze a memory image I'm supplying."
  You'll see a log line to that effect during launch.
- `WINDOWS` and `FILE` scopes collect only the artifact categories
  relevant to their respective agents, not everything `ALL` would.

---

## Light mode / dark mode {#light-dark-mode}

Click your username (top-right of the navbar) to open the dropdown, then
pick **Theme → ☀ / 🌙**. The choice is saved in your browser (not tied to
your account — it's per-browser, not per-user) and applies immediately, on
every page, without a reload.

> ℹ️ **Info:** Terminal-style panels — the live log stream, the raw
> data/AI analysis code viewers in the Agent Control Center and Topology
> drawers, the Help Center's code blocks — deliberately stay dark in both
> themes. That's a console aesthetic, not page chrome, and it reads as
> intentional rather than "the toggle missed something."
