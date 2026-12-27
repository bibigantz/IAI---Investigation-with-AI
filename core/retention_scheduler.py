"""Background retention policy checker.

Turns the Management page's "auto-archive" policy toggle from a stored-but-
inert checkbox into something that actually runs automatically: on a timer,
every category with auto_archive_enabled=True gets checked against its
policy, and a violation is logged (visible in the live log terminal and the
global audit log) the moment it's newly detected.

Deliberately does NOT delete anything automatically -- that stays a manual
preview-then-confirm action on the Retention page, on purpose. Automating
irreversible deletion of forensic evidence unattended is a different,
much riskier feature than "notice a policy violation automatically," and
this module only builds the latter.
"""
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Dict, Optional

_last_flagged_counts: Dict[str, int] = {}
_lock = threading.Lock()
_checker_thread: Optional[threading.Thread] = None
_checker_started = False


def check_policies_once(project_root: str) -> Dict[str, int]:
    """Runs one check pass; returns {category: newly-logged violation count}
    for whichever categories had a change worth logging. Exposed as its own
    function (rather than only the background loop) so it's directly
    testable without waiting for the timer."""
    from db.database import get_session
    from db.models import RetentionPolicy
    from bridge.hitl_bridge import bridge
    from . import retention

    with get_session() as session:
        policies = session.query(RetentionPolicy).filter(RetentionPolicy.auto_archive_enabled == True).all()  # noqa: E712
        policy_data = [(p.category, p.max_age_days, p.max_total_gb) for p in policies]

    # Perform filesystem walks outside _lock to avoid blocking other threads.
    sweep_results = []
    for category, max_age_days, max_total_gb in policy_data:
        if max_age_days is None and max_total_gb is None:
            continue
        candidates = retention.preview_sweep(project_root, category, max_age_days, max_total_gb)
        count = len(candidates)
        total_gb = sum(c["size_bytes"] for c in candidates) / (1024 ** 3) if count else 0.0
        sweep_results.append((category, count, total_gb))

    newly_logged: Dict[str, int] = {}
    to_log = []
    with _lock:
        for category, count, total_gb in sweep_results:
            previous = _last_flagged_counts.get(category)
            if count > 0 and count != previous:
                to_log.append((category, count, total_gb))
                newly_logged[category] = count
            _last_flagged_counts[category] = count

    for category, count, total_gb in to_log:
        message = (
            f"Auto-flag: {count} file(s) in '{category}' now violate the active retention policy "
            f"({total_gb:.2f} GB total). Review and confirm deletion from "
            f"Management -> Data Lifecycle & Retention -- nothing is deleted automatically."
        )
        bridge.log_event("RETENTION", message, level="WARN")
        # Also persist durably: bridge.log_event's buffer is in-memory, wiped
        # on reset_state()/restart and capped at 2000 entries -- retention
        # activity needs to survive both to show up under Management ->
        # Global Audit Log after the fact.
        try:
            from db.database import get_session
            from db.models import SystemAuditLog
            with get_session() as session:
                session.add(SystemAuditLog(
                    category="RETENTION",
                    actor="system",
                    detail=message,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                ))
        except Exception as exc:
            print(f"[RETENTION_SCHEDULER][ERROR] Failed to persist audit entry: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
    return newly_logged


def start_background_checker(project_root: str, interval_seconds: int = 600) -> threading.Thread:
    global _checker_thread, _checker_started
    with _lock:
        if _checker_started and _checker_thread is not None and _checker_thread.is_alive():
            return _checker_thread

        def loop():
            while True:
                try:
                    check_policies_once(project_root)
                except Exception as exc:
                    # A scheduler tick failing must never take the server down,
                    # but always log the error for visibility.
                    print(
                        f"[RETENTION_SCHEDULER][ERROR] Policy check failed: {type(exc).__name__}: {exc}",
                        file=sys.stderr,
                        flush=True,
                    )
                time.sleep(interval_seconds)

        _checker_thread = threading.Thread(target=loop, daemon=True, name="retention-policy-checker")
        _checker_started = True
        _checker_thread.start()
        return _checker_thread
