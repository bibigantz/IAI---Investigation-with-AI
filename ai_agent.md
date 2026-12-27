# ai_agent.md — orientation for AI coding agents working in this repo

Read this first. It's the short map; the long maps are `ARCHITECTURE.md` (why it's built this way)
and `DEVELOPER_GUIDE.md` (what every file does, plus a "where do I add X" index at its end). Don't
duplicate their content back into chat — read the relevant section when you need it.

## What this is

IAI ("Investigate with AI") is a Windows DFIR platform: a Flask app + plain-JS dashboard that
collects forensic evidence from a drive/uploaded files/memory dump, then runs it through a tree of
~25 AI agents across three domains — **Windows Forensics**, **File/Malware Analysis**, **Memory
Analysis** — with a human approving or revising every agent's finding (HITL) before it's final.

```
collectors/collector.py (Phase 1: acquire + hash evidence)
        │
agents/  (Phase 2: Memory → Windows Forensics → File/Malware, in that order —
          lets a Windows/Memory finding hand a suspicious file to File Analysis
          within the same run)
        │
Master_Executive_Intelligence_Report.json
```

Single local process, in-memory live state (`bridge/hitl_bridge.py`'s `bridge` singleton), SQLite
for anything that outlives one investigation run (`db/`). No test suite exists in this repo.

## Where things live

- `app.py` — Flask entry point.
- `web/routes.py`, `web/auth.py`, `web/management_routes.py`, `web/help_routes.py` — all HTTP routes.
- `bridge/hitl_bridge.py` — the in-memory state hub: topology nodes, agent states, logs, pending HITL
  approvals (`asyncio.Event`s), case context. Everything the UI polls reads from here.
- `collectors/collector.py` — Phase 1 evidence acquisition (runs the Eric Zimmerman / Sysinternals /
  RegRipper binaries bundled in `tools/`).
- `core/` — shared agent foundation: `models.py` (Pydantic schemas, the data contract), `base_agent.py`
  (`BaseHITLAgent`), `llm_config.py` (LLM endpoint/key, OpenAI-compatible), `handoff.py` (cross-agent
  file handoff rules), `sigma_engine.py`/`yara_engine.py`/`exclusion_engine.py` (rule-based helpers).
- `agents/orchestrators/` — father/sub-master coordinators (`master_analyst.py` is the top).
- `agents/windows_forensics/`, `agents/malware_paths/`, `agents/memory_analysis/`, `agents/file_analysis/`
  — the leaf agents per domain.
- `db/` — SQLAlchemy models/session, for persistent (non-run-scoped) data: users, exclusion rules,
  sigma rules, retention policy.
- `static/js/app.js`, `templates/` — the dashboard frontend (2-second poll, no reload).

## Conventions that matter when fixing bugs or making adjustments

- **Leaf agent pattern**: subclass `BaseHITLAgent`. An LLM-backed agent's `process_task()` ends with
  `run_with_hitl(...)`; a deterministic (non-LLM) agent ends with
  `run_automated_with_hitl(parsed_tool_data, deterministic_analysis)` — see `malfind_correlator.py` or
  `pestudio_analysis.py` for that second pattern.
- **Concurrency is the exception, not the rule**: only `MemoryAnalysisMaster` and `FileAnalysisMaster`
  run their independent sub-modules via `asyncio.gather`. Every other orchestrator level awaits
  children strictly sequentially — a SUPERVISED run outside those two is fully serialized by human
  approval clicks. Don't assume parallelism elsewhere; don't add it carelessly (other orchestrators
  may share mutable state in ways that weren't audited for it).
- **Prompt overrides**: `BaseHITLAgent.__init__` reads `bridge.prompt_overrides` and uses it instead of
  the agent's default system prompt if set. Affects the *next* run of that agent, not one already in
  progress.
- **Cross-agent handoff**: don't hardcode handoff logic into individual leaf agents — extend
  `core/handoff.py`'s eligibility rules (`_HANDOFF_ELIGIBLE_EXTENSIONS`, `_WINDOWS_PATH_RE`); it's
  already invoked generically after every father agent.
- **New Pydantic schema** → `core/models.py`, grouped near its subsystem's other schemas.
- **New persistent DB feature** → model in `db/models.py` + a `core/` module for logic beyond CRUD +
  routes in `web/management_routes.py` if admin-facing. See `ExclusionRule`/`exclusion_engine.py` or
  `SigmaRule`/`sigma_engine.py` as the pattern to follow.
- **New topology node**: wire into the orchestrator's `self.sub_agents`/`self.direct_agents`, add a
  node in `bridge/hitl_bridge.py:_init_topology_nodes()`, add an `{x,y}` position in `app.js`'s
  `renderTopologyCanvas()`. Missing any one of these three leaves the UI inconsistent with the backend.
- **LLM calls**: every agent talks to an OpenAI-compatible endpoint configured via
  `core/llm_config.py`/the Management page — never hardcode a key or URL.

## Known rough edges (from ARCHITECTURE.md §10 — check there for current status before assuming)

- Live state (`bridge` singleton, `pending_approvals`) is in-memory, single-process: lost on
  restart/crash. `nodes`/`agent_states`/`logs` get a best-effort JSON cache (`dashboard_state.json`)
  per investigation, but writes are bare `try/except: pass` — a truncated write silently falls back to
  `reset_state()` with no error surfaced.
- `collectors/collector.py`'s `vssadmin list shadows` call uses `shell=True` with a list of args —
  flagged as an inconsistent/risky subprocess pattern.
- Sessions are server-side, signed, but have **no expiry/timeout**.
- `collectors/file_extractor.py` and `investigation_thread` in `web/routes.py` are dead code.
- Most orchestrator levels are fully sequential (see concurrency note above) — not itself a bug, but
  the reason a "pipeline feels frozen" report is often just a pending HITL approval, not a hang.

## Before changing code

1. Grep for the actual current behavior rather than trusting a doc summary verbatim — these docs are
   good but can drift from the code.
2. Check `bridge/hitl_bridge.py` state shape before touching anything UI-visible; most "the dashboard
   shows X wrong" bugs trace back to a mismatch between what a route reads and what an agent/orchestrator
   writes there.
3. No automated tests exist — verify fixes by running `python app.py` and exercising the affected flow
   in the browser (`http://127.0.0.1:5000/`), not just by reading code.
4. For anything touching more than one file in the "Where things live" list above, check
   `DEVELOPER_GUIDE.md`'s "Quick where do I add X index" first — it's the fastest way to find every
   place a given kind of change needs to land.
