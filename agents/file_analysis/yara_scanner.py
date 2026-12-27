"""
YARA Signature Scanner -- Pure Automation (zero LLM tokens).

Direct child of the File / Malware Analysis Father Agent (not under a
sub-master: YARA applies to EVERY file family -- binaries, documents,
scripts, extracted container members -- not just PE/ELF).

Rule sources, both optional, merged:
  1. The Management page's YARA tab (db.models.YaraRule, compiled and
     cached by core/yara_engine.py) -- unchanged contract.
  2. An offline rule-pack folder: YARA_RULES_DIR, else tools/yara_rules/ (ships
     with the YARA Forge "core" pack), e.g. a local
     checkout of Neo23x0/signature-base or YARA-Forge's packaged rules):
     every *.yar / *.yara file under it is compiled once per process; a file
     that fails to compile is skipped and reported instead of breaking the
     whole set (signature-base rules that need external variables such as
     `filename`/`filepath` get them defined here).

Severity comes from the rule's own `severity`/`score` meta when present
(score >= 80 -> Critical, >= 60 -> High, >= 40 -> Medium, else Low --
signature-base's convention), defaulting to High.
"""
import asyncio
import gzip
import os
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.base_agent import BaseHITLAgent
from core.models import FileIntakeRecord
from core.utils import get_all_tools_dirs, get_tools_dir, locate_staging_directory
from . import file_common as fc

AGENT_NAME = "YARA_Signature_Scanner"
MAX_YARA_FILES = 400
DEFAULT_RULES_DIR = get_tools_dir("yara_rules")  # kept for backwards compatibility
_DIR_RULES_LOCK = threading.Lock()
_DIR_RULES_CACHE: Dict[str, Tuple[Any, List[str]]] = {}
_DIR_RULES_GENERATION = 0
_EXTERNALS = {"filename": "", "filepath": "", "extension": "", "filetype": ""}


def _resolve_rules_dirs() -> List[str]:
    """Return every active YARA rules directory (YARA_RULES_DIR if explicitly set,
    plus all user-writable and bundled tools/yara_rules directories) so an empty
    IAI_DATA_DIR/tools/yara_rules never shadows the bundled YARA-Forge pack."""
    explicit = (os.getenv("YARA_RULES_DIR") or "").strip()
    if explicit:
        # Honor explicit override (used by tests and custom air-gapped mounts).
        return [explicit] if Path(explicit).is_dir() else []
    dirs: List[str] = []
    seen = set()
    for p in get_all_tools_dirs("yara_rules"):
        try:
            key = os.path.normcase(str(p.resolve()))
        except OSError:
            key = os.path.normcase(str(p))
        if key not in seen:
            seen.add(key)
            dirs.append(str(p))
    return dirs


def invalidate_dir_cache() -> None:
    """Clear compiled on-disk YARA pack cache after an admin uploads/deletes a pack."""
    global _DIR_RULES_GENERATION
    with _DIR_RULES_LOCK:
        _DIR_RULES_CACHE.clear()
        _DIR_RULES_GENERATION += 1


def _yara_module():
    try:
        import yara  # type: ignore
        return yara
    except Exception:
        return None


def _compile_rules_dirs(rules_dirs: List[str]) -> Tuple[Any, List[str]]:
    cache_key = "||".join(rules_dirs)
    with _DIR_RULES_LOCK:
        if cache_key in _DIR_RULES_CACHE:
            return _DIR_RULES_CACHE[cache_key]
        gen = _DIR_RULES_GENERATION
    yara = _yara_module()
    errors: List[str] = []
    compiled = None
    if yara is not None and rules_dirs:
        good_sources: Dict[str, str] = {}
        seen_files = set()
        for rdir in rules_dirs:
            if not Path(rdir).is_dir():
                continue
            for path in sorted(Path(rdir).rglob("*")):
                if not path.is_file():
                    continue
                low_name = path.name.lower()
                is_gz = low_name.endswith(".yar.gz") or low_name.endswith(".yara.gz")
                is_plain = path.suffix.lower() in (".yar", ".yara")
                if not (is_plain or is_gz):
                    continue
                try:
                    fkey = os.path.normcase(str(path.resolve()))
                except OSError:
                    fkey = os.path.normcase(str(path))
                if fkey in seen_files:
                    continue
                seen_files.add(fkey)
                try:
                    if is_gz:
                        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as gf:
                            src = gf.read()
                    else:
                        src = path.read_text(encoding="utf-8", errors="replace")
                    yara.compile(source=src, externals=_EXTERNALS, includes=False)
                    good_sources[f"dir_{len(good_sources)}_{path.stem}"] = src
                except Exception as e:
                    errors.append(f"{path.name}: {e}")
        if good_sources:
            try:
                compiled = yara.compile(sources=good_sources, externals=_EXTERNALS, includes=False)
            except Exception as e:
                errors.append(f"combined compile failed: {e}")
    with _DIR_RULES_LOCK:
        if _DIR_RULES_GENERATION == gen:
            if cache_key not in _DIR_RULES_CACHE:
                _DIR_RULES_CACHE[cache_key] = (compiled, errors)
            return _DIR_RULES_CACHE[cache_key]
    return compiled, errors


def _compile_rules_dir(rules_dir: str) -> Tuple[Any, List[str]]:
    return _compile_rules_dirs([rules_dir] if rules_dir else [])


def _db_rules():
    try:
        from core import yara_engine
        return yara_engine
    except Exception:
        return None


def _severity_from_meta(meta: Dict[str, Any]) -> str:
    sev = str(meta.get("severity", "")).capitalize()
    if sev in ("Critical", "High", "Medium", "Low"):
        return sev
    try:
        score = int(meta.get("score"))
        return "Critical" if score >= 80 else "High" if score >= 60 else "Medium" if score >= 40 else "Low"
    except (TypeError, ValueError):
        return "High"


def _log_scan_error(message: str) -> None:
    try:
        from bridge.hitl_bridge import bridge
        bridge.log_event(AGENT_NAME, message, level="WARN")
    except Exception:
        print(f"[{AGENT_NAME}][WARN] {message}")


def scan_record(record: FileIntakeRecord, dir_rules: Any) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Pure function: every YARA match (DB + folder rules) for one file, plus
    a list of scan errors (timeout / per-file failure). A non-empty error list
    means the scan was INCOMPLETE -- zero matches must not be read as clean."""
    matches: List[Dict[str, Any]] = []
    errors: List[str] = []
    engine = _db_rules()
    if engine is not None:
        try:
            try:
                db_matches = engine.scan_file(record.staged_path, raise_on_error=True)
            except TypeError:
                db_matches = engine.scan_file(record.staged_path)
            for m in db_matches:
                matches.append({"rule": m["rule_name"], "tags": m.get("tags", []), "meta": m.get("meta", {}), "source": "management-db"})
        except Exception as e:
            err = f"management-db scan failed: {type(e).__name__}: {str(e)[:200]}"
            errors.append(err)
            _log_scan_error(f"{record.relative_path}: {err}")
    if dir_rules is not None:
        externals = {"filename": record.filename, "filepath": record.original_path or record.staged_path,
                     "extension": Path(record.filename).suffix.lower(), "filetype": record.type_family}
        try:
            from core.utils import get_runtime_timeout
            for m in dir_rules.match(record.staged_path, timeout=get_runtime_timeout("yara_scan_timeout_seconds"), externals=externals):
                matches.append({"rule": m.rule, "tags": list(m.tags), "meta": dict(m.meta),
                                "source": f"rules-dir:{m.namespace}",
                                "strings": [str(getattr(s, "identifier", s))[:60] for s in list(m.strings)[:5]]})
        except Exception as e:
            err = f"rules-dir scan failed: {type(e).__name__}: {str(e)[:200]}"
            errors.append(err)
            _log_scan_error(f"{record.relative_path}: {err}")
    return matches, errors


class YaraSignatureScannerAgent(BaseHITLAgent):
    """Pure automation -- never calls execute_llm_analysis()."""

    def __init__(self):
        super().__init__(
            agent_name=AGENT_NAME,
            system_prompt="Deterministic automation agent -- this system prompt is unused. See agents/file_analysis/yara_scanner.py.",
            include_event_context=False,
        )

    async def process_task(self, staging_root: Path, targets: Optional[List[FileIntakeRecord]] = None):
        staging_root = Path(staging_root)
        if targets is None:
            targets = fc.targets_for(fc.ensure_intake_manifest(staging_root))
        targets = [t for t in targets if t.size_bytes <= fc.MAX_ANALYSIS_BYTES][:MAX_YARA_FILES]

        if _yara_module() is None:
            return await self.submit_skipped("yara-python is not installed -- YARA scanning unavailable.")
        rules_dirs = _resolve_rules_dirs()
        rules_dir = ";".join(rules_dirs) if rules_dirs else None
        dir_rules, dir_errors = await asyncio.to_thread(_compile_rules_dirs, rules_dirs) if rules_dirs else (None, [])
        engine = _db_rules()
        db_rules_present = False
        if engine is not None:
            try:
                db_rules_present = engine.get_compiled_rules()[0] is not None
            except Exception:
                db_rules_present = False
        if not db_rules_present and dir_rules is None:
            return await self.submit_skipped(
                "No active YARA rules (add rules on Management -> YARA, or point YARA_RULES_DIR at an offline rule pack).",
                parsed_tool_data={"rules_dir": rules_dir, "rules_dir_errors": dir_errors[:50]},
            )
        if not targets:
            return await self.submit_skipped("No files routed by the File Intake Classifier to scan.")

        anomalies, hits_by_file, scan_errors_by_file = [], {}, {}
        for record in targets:
            matches, scan_errors = await asyncio.to_thread(scan_record, record, dir_rules)
            if scan_errors:
                scan_errors_by_file[record.relative_path] = scan_errors
            if not matches:
                continue
            hits_by_file[record.relative_path] = matches
            for m in matches:
                meta = m.get("meta", {})
                desc = meta.get("description") or f"Matched YARA rule '{m['rule']}'"
                extras = []
                if m.get("tags"):
                    extras.append("tags: " + ", ".join(m["tags"]))
                if meta.get("author"):
                    extras.append(f"author: {meta['author']}")
                if meta.get("reference"):
                    extras.append(f"ref: {meta['reference']}")
                anomalies.append(fc.make_anomaly(
                    record.relative_path, f"YARA Match: {m['rule']}", _severity_from_meta(meta),
                    f"{desc} ({m['source']}{'; ' + '; '.join(extras) if extras else ''}){fc.describe(record)}",
                    "Review the matched rule's intent; a family-specific rule hit is strong attribution evidence.",
                ))

        sevs = [a["severity"] for a in anomalies]
        status = "Critical" if "Critical" in sevs else ("Suspicious" if anomalies else "Clean")
        deterministic = {
            "agent_name": self.agent_name,
            "status": status,
            "anomalies_found": anomalies,
            "summary": f"{len(targets)} file(s) scanned, {len(anomalies)} rule match(es) on {len(hits_by_file)} file(s)."
                       + (f" SCAN INCOMPLETE for {len(scan_errors_by_file)} file(s) (timeout/error) -- "
                          f"absence of matches there is not evidence of a clean file." if scan_errors_by_file else ""),
        }
        parsed = {"staging_root": str(staging_root), "rules_dir": rules_dir, "rules_dir_errors": dir_errors[:50],
                  "db_rules_active": db_rules_present, "matches_by_file": hits_by_file,
                  "scan_errors_by_file": scan_errors_by_file}
        return await self.run_automated_with_hitl(parsed_tool_data=parsed, deterministic_analysis=deterministic)


if __name__ == "__main__":
    explicit_path = sys.argv[1] if len(sys.argv) > 1 else None
    root = locate_staging_directory(explicit_path=explicit_path)
    asyncio.run(YaraSignatureScannerAgent().process_task(root))
