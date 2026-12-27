"""YARA rule compilation + execution against raw evidence files.

Rules are stored in the DB (db.models.YaraRule) and managed from the
Management page. Compiled ruleset is cached in memory (same pattern as
core/exclusion_engine.py) and invalidated on any rule CRUD -- compiling a
YARA ruleset per file scanned would be wasteful given a File Analysis pass
can touch dozens of binaries.
"""
import sys
import threading
from typing import Any, Dict, List, Optional

import yara

_lock = threading.Lock()
_cache = None  # (yara.Rules, {namespace: rule_id}) or None
_generation = 0


def invalidate():
    global _cache, _generation
    with _lock:
        _cache = None
        _generation += 1


def _compile_active_rules():
    from db.database import get_session
    from db.models import YaraRule

    with get_session() as session:
        rows = session.query(YaraRule).filter(YaraRule.is_active == True).all()  # noqa: E712
        sources = {}
        namespace_to_name = {}
        for row in rows:
            namespace = row.rule_id
            sources[namespace] = row.rule_text
            namespace_to_name[namespace] = row.name

    if not sources:
        return None, {}

    try:
        compiled = yara.compile(sources=sources, includes=False)
        return compiled, namespace_to_name
    except yara.Error as combined_error:
        # One bad rule shouldn't take down scanning for every other active
        # rule -- find and drop only the rule(s) that actually break the set,
        # recording the error on that row.
        print(f"[YARA] Combined compile of {len(sources)} active rule(s) failed ({combined_error}); "
              f"isolating the failing rule(s).", file=sys.stderr, flush=True)
        good_sources, errors = _isolate_compilable(sources)

        if errors:
            from db.database import get_session as _gs
            from db.models import YaraRule as _YR
            try:
                with _gs() as session:
                    for namespace, err in errors.items():
                        row = session.get(_YR, namespace)
                        if row:
                            row.last_error = err
            except Exception as e:
                print(f"[YARA] Could not record rule compile errors: {e}", file=sys.stderr, flush=True)
            for namespace, err in errors.items():
                print(f"[YARA] Excluding rule {namespace_to_name.get(namespace, namespace)!r} ({namespace}): {err}",
                      file=sys.stderr, flush=True)

        if not good_sources:
            return None, {}
        try:
            compiled = yara.compile(sources=good_sources, includes=False)
        except yara.Error as e:
            # Contract for "no rules available" is (None, {}); never let a
            # residual compile failure propagate out of get_compiled_rules()
            # / scan_file().
            print(f"[YARA] Recompile of the remaining {len(good_sources)} rule(s) still failed: {e} -- "
                  f"YARA scanning disabled until rules are fixed.", file=sys.stderr, flush=True)
            return None, {}
        return compiled, {ns: namespace_to_name[ns] for ns in good_sources}


def _compiles(sources: Dict[str, str]) -> Optional[str]:
    """Returns None if `sources` compiles as one set, else the error text."""
    try:
        yara.compile(sources=sources, includes=False)
        return None
    except yara.Error as e:
        return str(e)


def _isolate_compilable(sources: Dict[str, str]):
    """Split `sources` into (compilable_subset, {namespace: error}) without
    evicting a valid rule just because it fails *on its own*.

    A rule that fails alone with an "undefined identifier" error may only be
    referencing an identifier provided elsewhere in the set, so instead of
    being dropped it is retried *together with* the accepted rules (in
    repeated passes, so chains of references resolve). Only rules that fail
    for another reason alone, or still fail in the context of everything
    else that compiles, are excluded."""
    errors: Dict[str, str] = {}
    standalone_ok: List[str] = []
    needs_context: List[str] = []
    for namespace, source in sources.items():
        err = _compiles({namespace: source})
        if err is None:
            standalone_ok.append(namespace)
        elif "undefined identifier" in err.lower():
            needs_context.append(namespace)
            errors[namespace] = err  # provisional; cleared if it compiles in context
        else:
            errors[namespace] = err

    good: Dict[str, str] = {ns: sources[ns] for ns in standalone_ok}
    if good and _compiles(good) is not None:
        # Each compiles alone but not together (e.g. a conflict between
        # rows) -- build the set up incrementally, keeping each rule only if
        # the accumulated set still compiles with it.
        good = {}
        for ns in standalone_ok:
            err = _compiles({**good, ns: sources[ns]})
            if err is None:
                good[ns] = sources[ns]
            else:
                errors[ns] = f"Compiles on its own but conflicts with other active rules: {err}"

    progress = True
    while needs_context and progress:
        progress = False
        for ns in list(needs_context):
            err = _compiles({**good, ns: sources[ns]})
            if err is None:
                good[ns] = sources[ns]
                needs_context.remove(ns)
                errors.pop(ns, None)
                progress = True
            else:
                errors[ns] = err

    return good, errors


def get_compiled_rules():
    global _cache
    with _lock:
        if _cache is not None:
            return _cache
        gen = _generation
    # Perform DB reads and YARA compilation outside _lock, then swap atomically
    # only if invalidate() did not advance _generation in the meantime.
    compiled = _compile_active_rules()
    with _lock:
        if _cache is None and _generation == gen:
            _cache = compiled
            return _cache
        if _cache is not None:
            return _cache
    return compiled


def validate_rule_text(rule_text: str) -> Optional[str]:
    """Returns an error string if the rule fails to compile, else None."""
    try:
        yara.compile(source=rule_text, includes=False)
        return None
    except yara.Error as e:
        return str(e)


def scan_file(filepath: str, raise_on_error: bool = False, timeout: Optional[int] = None) -> List[Dict[str, Any]]:
    compiled, namespace_to_name = get_compiled_rules()
    if not compiled:
        return []
    if timeout is None:
        from core.utils import get_runtime_timeout
        timeout = get_runtime_timeout("yara_scan_timeout_seconds")
    try:
        matches = compiled.match(filepath, timeout=timeout)
    except (yara.TimeoutError, yara.Error, OSError) as exc:
        if raise_on_error:
            raise
        print(
            f"[YARA][WARN] Failed to scan '{filepath}': {type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return []

    results = []
    for m in matches:
        namespace = getattr(m, "namespace", None)
        results.append({
            "rule_id": namespace,
            "rule_name": namespace_to_name.get(namespace, m.rule),
            "match_rule": m.rule,
            "tags": list(m.tags),
            "meta": dict(m.meta),
        })
    return results
