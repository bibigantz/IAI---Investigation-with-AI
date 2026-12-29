// Global top loading bar: a reference counter so overlapping in-flight
// requests don't hide it prematurely, triggered automatically for every
// mutating (non-GET) fetch -- i.e. every real async action (save a setting,
// launch/approve/revise, etc.) -- rather than the routine 2s GET polling,
// which would otherwise make it flicker constantly and mean nothing.
let _globalLoadingBarCount = 0;
let _globalLoadingBarHideTimer = null;
function _globalLoadingBarStart() {
    _globalLoadingBarCount++;
    const bar = document.getElementById("global-loading-bar");
    if (!bar) return;
    if (_globalLoadingBarHideTimer) { clearTimeout(_globalLoadingBarHideTimer); _globalLoadingBarHideTimer = null; }
    bar.classList.remove("done");
    // Force reflow so re-adding "active" after a recent "done" restarts the
    // width transition from its current value instead of skipping it.
    void bar.offsetWidth;
    bar.classList.add("active");
}
function _globalLoadingBarEnd() {
    _globalLoadingBarCount = Math.max(0, _globalLoadingBarCount - 1);
    if (_globalLoadingBarCount > 0) return;
    const bar = document.getElementById("global-loading-bar");
    if (!bar) return;
    bar.classList.remove("active");
    bar.classList.add("done");
    _globalLoadingBarHideTimer = setTimeout(() => { bar.classList.remove("done"); }, 600);
}

// Global CSRF-aware fetch wrapper: automatically attaches X-CSRFToken to
// every mutating same-origin request, drives the global loading bar above,
// and redirects on 401 session expiry.
(function () {
    const _origFetch = window.fetch.bind(window);
    window.fetch = function (input, init) {
        const opts = Object.assign({}, init || {});
        const method = (opts.method || "GET").toUpperCase();
        const isMutating = ["POST", "PUT", "PATCH", "DELETE"].includes(method);
        if (isMutating) {
            const meta = document.querySelector('meta[name="csrf-token"]');
            const token = meta ? meta.getAttribute("content") : "";
            if (token) {
                const headers = new Headers(opts.headers || {});
                if (!headers.has("X-CSRFToken")) {
                    headers.set("X-CSRFToken", token);
                }
                opts.headers = headers;
            }
            _globalLoadingBarStart();
        }
        const settle = () => { if (isMutating) _globalLoadingBarEnd(); };
        return _origFetch(input, opts).then(res => {
            settle();
            if (res.status === 401 && !window.location.pathname.startsWith("/login")) {
                window.location.href = "/login?next=" + encodeURIComponent(window.location.pathname);
            }
            return res;
        }, err => { settle(); throw err; });
    };
})();

// Global Platform State
let currentState = {
    execution_mode: "SUPERVISED",
    pipeline_status: "IDLE",
    is_paused: false,
    pending_approvals: [],
    agents: [],
    topology: { nodes: [], links: [] },
    selectedAgentId: null,
    selectedStagingDir: null
};

// Tracks whether the Setup Hub was visible on the previous fetchStatus() tick,
// so we know when it just became visible again and should refresh its
// existing-investigations list rather than only on initial page load.
let setupHubVisible = null;

// Canvas pan / zoom / maximize state
let viewportTransform = { x: 0, y: 0, scale: 1 };
let isPanning = false;
let panStart = { x: 0, y: 0 };
let isMaximized = false;

// Trusted, hand-authored inline icon fragments (never built from request/user data —
// safe to inject via innerHTML). Kept tiny and dependency-free.
const ICONS = {
    trash: '<svg class="icon" viewBox="0 0 24 24"><path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 13a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1l1-13"/></svg>',
    check: '<svg class="icon" viewBox="0 0 24 24"><polyline points="4 12 9 18 20 6"/></svg>',
    circle: '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8"/></svg>',
    warning: '<svg class="icon" viewBox="0 0 24 24"><path d="M12 3 22 20H2L12 3z"/><line x1="12" y1="9" x2="12" y2="13.5"/><circle cx="12" cy="16.5" r="0.9" fill="currentColor" stroke="none"/></svg>',
    info: '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="8" r="0.9" fill="currentColor" stroke="none"/><line x1="12" y1="11" x2="12" y2="16"/></svg>',
    error: '<svg class="icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><line x1="9" y1="9" x2="15" y2="15"/><line x1="15" y1="9" x2="9" y2="15"/></svg>',
    maximize: '<svg class="icon" viewBox="0 0 24 24"><path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/></svg>',
    minimize: '<svg class="icon" viewBox="0 0 24 24"><path d="M9 4v5H4M15 4v5h5M9 20v-5H4M15 20v-5h5"/></svg>',
    download: '<svg class="icon" viewBox="0 0 24 24"><path d="M12 3v12"/><polyline points="7 10 12 15 17 10"/><path d="M5 19h14"/></svg>'
};

// Initialize App
document.addEventListener("DOMContentLoaded", () => {
    // Deep-link support: /agents#<agent_id>
    if (window.location.hash) {
        try {
            const hashId = decodeURIComponent(window.location.hash.slice(1));
            if (hashId) currentState.selectedAgentId = hashId;
        } catch (e) {
            // Ignore malformed percent-encoding in URL hash
        }
    }

    const hasLogs = !!document.getElementById("terminal-stream");
    const hasTopology = !!document.getElementById("svg-dag") || !!document.getElementById("topology-canvas");
    const hasAgents = !!document.getElementById("agent-sidebar-list");
    // The full findings fetch+render only matters on the Findings page
    // itself -- the nav badge (present on every page) is served by the much
    // cheaper fetchFindingsBadge() below instead, so e.g. Topology no longer
    // pays for a full findings fetch+client-side filter pass every 2s just
    // to keep a number in the corner of the nav bar up to date.
    const hasFindings = !!document.getElementById("findings-list");
    const hasFindingsBadge = !!document.getElementById("nav-findings-badge");
    const hasSetup = !!document.getElementById("drive-selector") || !!document.getElementById("existing-sessions-list");

    // role="button" on a <div> doesn't get native keyboard activation for
    // free (Enter/Space) -- wire it up explicitly, same pattern as the
    // Volatility symbols dropzone's own keydown handler.
    const pendingChipEl = document.getElementById("pending-chip");
    if (pendingChipEl) {
        pendingChipEl.addEventListener("keydown", (e) => {
            if (e.key === "Enter" || e.key === " ") {
                e.preventDefault();
                goToPendingHitl();
            }
        });
    }

    fetchStatus();
    if (hasLogs) fetchLogs();
    if (hasTopology) fetchTopology();
    if (hasAgents) fetchAgents();
    if (hasFindings) {
        // Deep-link support: /findings#<finding_id> -- open its drawer once
        // the list (and the finding it needs to look up) has loaded.
        fetchFindings().then(() => {
            if (!window.location.hash) return;
            try {
                const hashId = decodeURIComponent(window.location.hash.slice(1));
                if (hashId && findFindingById(hashId)) openFindingDrawer(hashId);
            } catch (e) {
                // Ignore malformed percent-encoding in URL hash
            }
        });
    } else if (hasFindingsBadge) fetchFindingsBadge();
    if (hasSetup) loadSetupData();
    if (document.getElementById("host-investigation-zip-panel")) loadCollectorDownloadInfo();
    initCanvasInteraction();
    initFileHints();
    initLaunchModeTabs();
    initAddFileInput();
    onScopeChange();

    // Set up page-scoped polling loop every 2 seconds
    setInterval(() => {
        fetchStatus();
        if (hasLogs) fetchLogs();
        if (hasTopology) fetchTopology();
        if (hasAgents) fetchAgents();
        if (hasFindings) fetchFindings();
        else if (hasFindingsBadge) fetchFindingsBadge();
    }, 2000);
});

// ==========================================
// TOASTS + CONFIRM DIALOG (replace native alert()/confirm())
// ==========================================

function showToast(message, type = "info", duration = 4200) {
    const stack = document.getElementById("toast-stack");
    if (!stack) { console.log(`[${type}] ${message}`); return; }

    const toast = document.createElement("div");
    toast.className = `toast ${type}`;

    const icon = document.createElement("span");
    icon.innerHTML = ICONS[type] || ICONS.info;
    toast.appendChild(icon);

    const msg = document.createElement("span");
    msg.className = "toast-msg";
    msg.textContent = message; // textContent only -- never render server/user text as HTML
    toast.appendChild(msg);

    const close = document.createElement("button");
    close.className = "toast-close";
    close.setAttribute("aria-label", "Dismiss");
    close.innerHTML = ICONS.error;
    close.addEventListener("click", () => dismissToast(toast));
    toast.appendChild(close);

    stack.appendChild(toast);
    if (duration > 0) setTimeout(() => dismissToast(toast), duration);
}

function dismissToast(toast) {
    if (!toast || !toast.parentNode) return;
    toast.classList.add("leaving");
    setTimeout(() => toast.remove(), 200);
}

let confirmCleanupTimer = null;

function isViewerRole() {
    const meta = document.querySelector('meta[name="current-user-role"]');
    return (meta ? meta.getAttribute("content") : "") === "viewer";
}

function showConfirm(message, { title = "Please confirm", confirmLabel = "Confirm", tone = "warning" } = {}) {
    const overlay = document.getElementById("confirm-overlay");
    if (!overlay) return Promise.resolve(window.confirm(message));

    if (confirmCleanupTimer) {
        clearTimeout(confirmCleanupTimer);
        confirmCleanupTimer = null;
    }

    return new Promise((resolve) => {
        overlay.innerHTML = "";
        const box = document.createElement("div");
        box.className = "confirm-box";
        box.setAttribute("role", "dialog");
        box.setAttribute("aria-modal", "true");

        const titleEl = document.createElement("div");
        titleEl.className = "confirm-title";
        const icon = document.createElement("span");
        icon.innerHTML = tone === "danger" ? ICONS.error : ICONS.warning;
        titleEl.appendChild(icon);
        const titleText = document.createElement("span");
        titleText.textContent = title;
        titleEl.appendChild(titleText);
        box.appendChild(titleEl);

        const copy = document.createElement("div");
        copy.className = "confirm-copy";
        copy.textContent = message;
        box.appendChild(copy);

        const actions = document.createElement("div");
        actions.className = "confirm-actions";

        const cancelBtn = document.createElement("button");
        cancelBtn.className = "btn btn-outline";
        cancelBtn.dataset.confirmCancel = "true";
        cancelBtn.textContent = "Cancel";

        const okBtn = document.createElement("button");
        okBtn.className = tone === "danger" ? "btn btn-danger" : "btn btn-warning";
        okBtn.textContent = confirmLabel;

        let settled = false;
        const onOverlayClick = (e) => { if (e.target === overlay) finish(false); };

        const finish = (result) => {
            if (settled) return;
            settled = true;
            overlay.removeEventListener("click", onOverlayClick);
            overlay.classList.remove("open");
            confirmCleanupTimer = setTimeout(() => {
                overlay.innerHTML = "";
                confirmCleanupTimer = null;
            }, 180);
            resolve(result);
        };

        cancelBtn.addEventListener("click", () => finish(false));
        okBtn.addEventListener("click", () => finish(true));
        overlay.addEventListener("click", onOverlayClick);

        actions.appendChild(cancelBtn);
        actions.appendChild(okBtn);
        box.appendChild(actions);
        overlay.appendChild(box);

        requestAnimationFrame(() => overlay.classList.add("open"));
    });
}

// ==========================================
// NAVBAR USER MENU (Help / Management / Sign out dropdown)
// ==========================================

document.addEventListener("DOMContentLoaded", () => {
    document.addEventListener("click", (e) => {
        const trigger = document.getElementById("nav-user-trigger");
        const dropdown = document.getElementById("nav-user-dropdown");
        if (trigger && dropdown && !trigger.contains(e.target) && !dropdown.contains(e.target)) {
            closeUserMenu();
        }

        const reportTrigger = document.getElementById("btn-export-report-trigger");
        const reportMenu = document.getElementById("report-export-menu");
        if (reportTrigger && reportMenu && !reportTrigger.contains(e.target) && !reportMenu.contains(e.target)) {
            closeReportExportMenu();
        }

        const findingsActionsTrigger = document.getElementById("btn-findings-actions-trigger");
        const findingsActionsMenu = document.getElementById("findings-actions-menu");
        if (findingsActionsTrigger && findingsActionsMenu && !findingsActionsTrigger.contains(e.target) && !findingsActionsMenu.contains(e.target)) {
            closeFindingsActionsMenu();
        }

        const viewOptionsTrigger = document.getElementById("btn-findings-view-options-trigger");
        const viewOptionsMenu = document.getElementById("findings-view-options-menu");
        if (viewOptionsTrigger && viewOptionsMenu && !viewOptionsTrigger.contains(e.target) && !viewOptionsMenu.contains(e.target)) {
            closeFindingsViewOptionsMenu();
        }
    });
    document.addEventListener("keydown", handleGlobalEscape);
});

function handleGlobalEscape(e) {
    if (e.key !== "Escape") return;

    // 1. Confirm dialog (highest z-index: 2200)
    const confirmOverlay = document.getElementById("confirm-overlay");
    if (confirmOverlay && confirmOverlay.classList.contains("open")) {
        const cancelBtn = confirmOverlay.querySelector('[data-confirm-cancel="true"]');
        if (cancelBtn) cancelBtn.click();
        else confirmOverlay.classList.remove("open");
        return;
    }

    // 2. Folder browser dialog (z-index: 2200)
    const folderOverlay = document.getElementById("folder-browser-overlay");
    if (folderOverlay && folderOverlay.classList.contains("open")) {
        closeFolderBrowser();
        return;
    }

    // 3. Generic modal overlays (z-index: 2100)
    const openModals = document.querySelectorAll(".modal-overlay.open");
    if (openModals.length > 0) {
        openModals[openModals.length - 1].classList.remove("open");
        return;
    }

    // 4. Drawers (z-index: 1000)
    const findingDrawer = document.getElementById("finding-drawer");
    if (findingDrawer && findingDrawer.classList.contains("open")) {
        closeFindingDrawer();
        return;
    }
    const nodeModal = document.getElementById("node-modal");
    if (nodeModal && nodeModal.classList.contains("open")) {
        closeModal();
        return;
    }
    const exclusionDrawer = document.getElementById("exclusion-drawer");
    if (exclusionDrawer && exclusionDrawer.classList.contains("open")) {
        closeExclusionDrawer();
        return;
    }
    const yaraDrawer = document.getElementById("yara-drawer");
    if (yaraDrawer && yaraDrawer.classList.contains("open")) {
        closeYaraDrawer();
        return;
    }
    const sigmaDrawer = document.getElementById("sigma-drawer");
    if (sigmaDrawer && sigmaDrawer.classList.contains("open")) {
        closeSigmaDrawer();
        return;
    }

    // 5. Maximized topology canvas (z-index: 950)
    if (isMaximized) {
        toggleMaximize();
        return;
    }

    // 6. Navbar user dropdown / dashboard report-export dropdown / findings actions dropdown
    closeUserMenu();
    closeReportExportMenu();
    closeFindingsActionsMenu();
    closeFindingsViewOptionsMenu();
}

// Generic focus management for every dialog surface in the app (modals,
// drawers, the confirm dialog, the folder browser) -- moves keyboard focus
// into the surface when it opens and restores it to whatever element
// triggered it when it closes, instead of leaving focus wherever it was
// (often lost to <body>). Implemented once, generically, via a
// MutationObserver on the shared "open" class convention every one of
// these surfaces already uses (the same convention handleGlobalEscape()
// above relies on) -- so it covers all ~19 modal/drawer overlays without
// editing each of their individual open()/close() functions.
(function () {
    const DIALOG_SELECTOR = ".modal-overlay, .confirm-overlay, .drawer";
    let lastFocusedTrigger = null;

    function isVisible(el) {
        return !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
    }

    function getFocusable(container) {
        return Array.from(container.querySelectorAll(
            'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])'
        )).filter(isVisible);
    }

    function onDialogOpened(dialog) {
        lastFocusedTrigger = document.activeElement;
        const focusable = getFocusable(dialog);
        if (focusable.length > 0) {
            focusable[0].focus();
        } else {
            // Content may still be loading asynchronously (e.g. the folder
            // browser's first fetch) -- focus the dialog container itself
            // so keyboard focus is at least inside it, not lost to <body>.
            if (!dialog.hasAttribute("tabindex")) dialog.setAttribute("tabindex", "-1");
            dialog.focus();
        }
    }

    function onDialogClosed() {
        if (lastFocusedTrigger && typeof lastFocusedTrigger.focus === "function" && document.body.contains(lastFocusedTrigger)) {
            lastFocusedTrigger.focus();
        }
        lastFocusedTrigger = null;
    }

    const observer = new MutationObserver((mutations) => {
        for (const m of mutations) {
            if (m.type !== "attributes" || m.attributeName !== "class") continue;
            const el = m.target;
            if (!(el instanceof Element) || !el.matches(DIALOG_SELECTOR)) continue;
            const isOpen = el.classList.contains("open");
            const wasOpen = typeof m.oldValue === "string" && m.oldValue.split(/\s+/).includes("open");
            if (isOpen && !wasOpen) onDialogOpened(el);
            else if (!isOpen && wasOpen) onDialogClosed();
        }
    });

    document.addEventListener("DOMContentLoaded", () => {
        document.querySelectorAll(DIALOG_SELECTOR).forEach((el) => {
            observer.observe(el, { attributes: true, attributeFilter: ["class"], attributeOldValue: true });
        });
    });
})();

function toggleUserMenu(event) {
    event.stopPropagation();
    const trigger = document.getElementById("nav-user-trigger");
    const dropdown = document.getElementById("nav-user-dropdown");
    if (!trigger || !dropdown) return;
    const isOpen = dropdown.classList.toggle("open");
    trigger.setAttribute("aria-expanded", isOpen ? "true" : "false");
}

function closeUserMenu() {
    const trigger = document.getElementById("nav-user-trigger");
    const dropdown = document.getElementById("nav-user-dropdown");
    if (!dropdown || !dropdown.classList.contains("open")) return;
    dropdown.classList.remove("open");
    if (trigger) trigger.setAttribute("aria-expanded", "false");
}

// Dashboard "Export Report" dropdown -- collapses what used to be 3
// always-visible buttons (Raw JSON / AI Summary HTML / AI Summary PDF)
// into one, same open/close convention as the navbar user menu above.
function toggleReportExportMenu(event) {
    if (event) event.stopPropagation();
    const trigger = document.getElementById("btn-export-report-trigger");
    const menu = document.getElementById("report-export-menu");
    if (!trigger || !menu) return;
    const isOpen = menu.classList.toggle("open");
    trigger.setAttribute("aria-expanded", isOpen ? "true" : "false");
}

function closeReportExportMenu() {
    const trigger = document.getElementById("btn-export-report-trigger");
    const menu = document.getElementById("report-export-menu");
    if (!menu || !menu.classList.contains("open")) return;
    menu.classList.remove("open");
    if (trigger) trigger.setAttribute("aria-expanded", "false");
}

// Findings page "More" dropdown -- same convention, holds maintenance/rare
// actions (currently just Re-run YARA Scan) instead of a top-level button.
function toggleFindingsActionsMenu(event) {
    if (event) event.stopPropagation();
    const trigger = document.getElementById("btn-findings-actions-trigger");
    const menu = document.getElementById("findings-actions-menu");
    if (!trigger || !menu) return;
    const isOpen = menu.classList.toggle("open");
    trigger.setAttribute("aria-expanded", isOpen ? "true" : "false");
}

function closeFindingsActionsMenu() {
    const trigger = document.getElementById("btn-findings-actions-trigger");
    const menu = document.getElementById("findings-actions-menu");
    if (!menu || !menu.classList.contains("open")) return;
    menu.classList.remove("open");
    if (trigger) trigger.setAttribute("aria-expanded", "false");
}

// Findings "View options" dropdown -- holds the 4 rare view-state toggles
// (approved-only / show dismissed / show false positives / show excluded)
// that used to be 4 more always-visible chips next to the severity filter.
function toggleFindingsViewOptionsMenu(event) {
    if (event) event.stopPropagation();
    const trigger = document.getElementById("btn-findings-view-options-trigger");
    const menu = document.getElementById("findings-view-options-menu");
    if (!trigger || !menu) return;
    const isOpen = menu.classList.toggle("open");
    trigger.setAttribute("aria-expanded", isOpen ? "true" : "false");
}

function closeFindingsViewOptionsMenu() {
    const trigger = document.getElementById("btn-findings-view-options-trigger");
    const menu = document.getElementById("findings-view-options-menu");
    if (!menu || !menu.classList.contains("open")) return;
    menu.classList.remove("open");
    if (trigger) trigger.setAttribute("aria-expanded", "false");
}

// ==========================================
// THEME (light / dark)
// ==========================================
// The actual <html data-theme="..."> attribute is already set inline in
// <head>, before this file even loads, to avoid a flash of the wrong theme
// on page load (see the inline script in base.html/login.html/
// change_password.html). This section only handles switching it afterward
// and keeping the dropdown's toggle buttons in sync.

function setTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem("iai_theme", theme); } catch (e) { /* localStorage unavailable -- theme just won't persist */ }
    syncThemeToggleUI(theme);
}

// A single switch, not two separate icon buttons -- any click on it flips
// the theme, so there's no "wrong half" of the control to miss.
function toggleTheme() {
    const current = document.documentElement.getAttribute("data-theme") || "light";
    setTheme(current === "dark" ? "light" : "dark");
}

function syncThemeToggleUI(theme) {
    // "Dark Mode" row semantics: ON when dark mode is active, OFF
    // (light, the default) when it isn't.
    const btn = document.getElementById("theme-switch-btn");
    if (btn) {
        const isDark = theme === "dark";
        btn.setAttribute("aria-checked", isDark ? "true" : "false");
        btn.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
        btn.classList.toggle("is-on", isDark);
    }
}

document.addEventListener("DOMContentLoaded", () => {
    syncThemeToggleUI(document.documentElement.getAttribute("data-theme") || "light");
});

// ==========================================
// API FETCH & STATE UPDATE FUNCTIONS
// ==========================================

// In-flight guard: skip a poll tick if the previous /api/status request
// hasn't returned yet, so a slow response can't land after a newer one.
let fetchStatusInFlight = false;
async function goToPendingHitl() {
    // Make the "Pending HITL" nav badge directly actionable: route straight
    // to the oldest agent awaiting approval in the Agent Control Center,
    // instead of leaving the analyst to go find it manually. Inert (no
    // navigation) while there is nothing pending -- see the aria-disabled
    // toggle in fetchStatus().
    const chip = document.getElementById("pending-chip");
    if (chip && chip.getAttribute("aria-disabled") === "true") return;
    try {
        const res = await fetch("/api/hitl/pending");
        if (res.ok) {
            const data = await res.json();
            const pending = data.pending || [];
            if (pending.length > 0) {
                window.location.href = `/agents?focus=${encodeURIComponent(pending[0].agent_name)}`;
                return;
            }
        }
    } catch (e) {}
    window.location.href = "/agents";
}

async function fetchStatus() {
    if (fetchStatusInFlight) return;
    fetchStatusInFlight = true;
    try {
        const res = await fetch("/api/status");
        if (!res.ok) return;
        const data = await res.json();

        currentState.execution_mode = data.execution_mode;
        currentState.pipeline_status = data.pipeline_status;
        currentState.is_paused = data.is_paused;
        currentState.active_investigation_id = data.active_investigation_id;

        // Toggle Setup Hub vs Active Dashboard visibility
        const setupHub = document.getElementById("setup-hub");
        const activeDashboard = document.getElementById("active-dashboard");

        if (setupHub && activeDashboard) {
            const isIdle = data.pipeline_status === "IDLE";
            const justBecameVisible = !isIdle && setupHubVisible !== false;
            if (isIdle) {
                setupHub.style.display = "block";
                activeDashboard.style.display = "none";
            } else {
                setupHub.style.display = "none";
                activeDashboard.style.display = "block";
            }
            // Refresh the existing-investigations list whenever the hub
            // transitions from hidden to visible, so a just-finished
            // investigation shows up without requiring a manual page reload.
            if (isIdle && setupHubVisible === false) loadExistingInvestigations();
            // Re-measure the log/Copilot grid's available height whenever the
            // Active Dashboard (re)appears or a banner above it changes size
            // (vol-symbol/collection-status banners shift how much room is
            // actually left) -- it was 0-height / not-yet-visible at page load.
            if (typeof fitLogCopilotGridToViewport === "function") {
                requestAnimationFrame(() => {
                    fitLogCopilotGridToViewport();
                    // fetchLogs() may have already run (and rendered a big
                    // backlog) while this panel was still display:none -- its
                    // "scroll to bottom" was a no-op against a 0-height box
                    // then, so correct it now, after the grid above has set
                    // the panel's real height, not before (setting scrollTop
                    // first and resizing the box after would leave it stale
                    // again). Only on the hidden->visible transition, not
                    // every poll, so it never yanks the analyst's own scroll
                    // position while already active.
                    if (justBecameVisible) {
                        const terminalStream = document.getElementById("terminal-stream");
                        if (terminalStream) terminalStream.scrollTop = terminalStream.scrollHeight;
                    }
                });
            }
            setupHubVisible = isIdle;
        }

        // On the Topology / Agent Control Center / Findings pages, hide the
        // page body and show a "no investigation selected" banner instead of
        // an ambiguous empty/idle view when nothing has been chosen yet.
        const noInvBanner = document.getElementById("no-investigation-banner");
        const pageBody = document.getElementById("page-body");
        if (noInvBanner && pageBody) {
            const hasActive = !!data.active_investigation_id;
            noInvBanner.style.display = hasActive ? "none" : "block";
            pageBody.style.display = hasActive ? "" : "none";
        }

        // Update Navbar & KPI UI
        const modeText = document.getElementById("mode-text");
        const modeBtn = document.getElementById("btn-toggle-mode");
        if (modeText) modeText.textContent = data.execution_mode;
        if (modeBtn) {
            modeBtn.className = `mode-toggle-btn active ${data.execution_mode.toLowerCase()}`;
        }

        const navBadge = document.getElementById("nav-pending-badge");
        if (navBadge) navBadge.textContent = data.pending_count;

        const hasPending = (data.pending_count || 0) > 0;
        const pendingChip = document.getElementById("pending-chip");
        if (pendingChip) {
            pendingChip.classList.toggle("attention", hasPending);
            pendingChip.tabIndex = hasPending ? 0 : -1;
            pendingChip.setAttribute("aria-disabled", hasPending ? "false" : "true");
            pendingChip.title = hasPending ? "Go to the oldest agent awaiting your approval" : "No pending approvals";
        }

        // Update active dashboard missing Volatility 3 symbol banner
        if (typeof renderDashboardMissingSymbols === "function") {
            renderDashboardMissingSymbols(data.missing_vol_symbols || []);
        }

        // Update active dashboard play/pause button states
        const btnPause = document.getElementById("btn-pause-pipeline");
        const btnResume = document.getElementById("btn-resume-pipeline");
        if (btnPause && btnResume) {
            if (data.is_paused) {
                btnPause.style.display = "none";
                btnResume.style.display = "inline-flex";
            } else {
                btnPause.style.display = "inline-flex";
                btnResume.style.display = "none";
            }
        }

        const kpiPipeline = document.getElementById("kpi-pipeline");
        if (kpiPipeline) kpiPipeline.textContent = data.pipeline_status;

        const kpiMode = document.getElementById("kpi-mode");
        if (kpiMode) kpiMode.textContent = data.execution_mode;

        const kpiPending = document.getElementById("kpi-pending");
        if (kpiPending) kpiPending.textContent = data.pending_count;

        const pendingCard = document.getElementById("metric-card-pending");
        if (pendingCard) pendingCard.classList.toggle("attention", hasPending);

        const kpiNodes = document.getElementById("kpi-nodes");
        if (kpiNodes) kpiNodes.textContent = data.total_nodes;

        const kpiInv = document.getElementById("kpi-investigation");
        if (kpiInv) kpiInv.textContent = data.active_investigation_id || "No active investigation";

        const btnDownload = document.getElementById("btn-download-report");
        if (btnDownload) btnDownload.style.display = data.has_master_report ? "flex" : "none";

        // AI-Prettified summary is generated fresh from live findings/logs
        // (not the static report file), so it's available any time there's
        // an active investigation to summarize.
        const hasActiveInv = !!data.active_investigation_id;
        const btnAiHtml = document.getElementById("btn-download-ai-summary-html");
        const btnAiPdf = document.getElementById("btn-download-ai-summary-pdf");
        if (btnAiHtml) btnAiHtml.style.display = hasActiveInv ? "flex" : "none";
        if (btnAiPdf) btnAiPdf.style.display = hasActiveInv ? "flex" : "none";

        // The 3 report buttons above live inside one collapsed "Export Report"
        // dropdown (see dashboard.html) -- only show its trigger once at least
        // one of them has something to offer.
        const exportTrigger = document.getElementById("btn-export-report-trigger");
        if (exportTrigger) exportTrigger.style.display = (data.has_master_report || hasActiveInv) ? "inline-flex" : "none";

        updateCollectionPhaseUI(data);
        updatePipelineProgressUI(data);

    } catch (e) {
        console.error("Status fetch error:", e);
    } finally {
        fetchStatusInFlight = false;
    }
}

// Switches which control group shows in the Active Dashboard's steering
// panel based on pipeline_status: collecting evidence, stopped mid-
// collection, or the normal agent-phase controls (Pause/Resume/Stop Swarm) --
// these are mutually exclusive views of the same panel, not stacked.
function updatePipelineProgressUI(data) {
    const panel = document.getElementById("pipeline-progress-panel");
    if (!panel) return;
    const prog = data.progress;
    if (!prog || data.pipeline_status === "IDLE") {
        panel.style.display = "none";
        return;
    }
    panel.style.display = "block";
    const phaseEl = document.getElementById("pipeline-progress-phase");
    const countEl = document.getElementById("pipeline-progress-count");
    const pctEl = document.getElementById("pipeline-progress-pct");
    const fillEl = document.getElementById("pipeline-progress-fill");
    const stepEl = document.getElementById("pipeline-progress-step");

    const pct = Math.max(0, Math.min(100, Number(prog.percent || 0)));
    if (phaseEl) phaseEl.textContent = prog.phase_label || data.pipeline_status;
    if (countEl) {
        const unit = (data.pipeline_status === "COLLECTING" || data.pipeline_status === "COLLECTION_STOPPED") ? "steps" : "agents";
        countEl.textContent = prog.total > 0 ? `${prog.completed} / ${prog.total} ${unit}` : "";
    }
    if (pctEl) pctEl.textContent = `${pct}%`;
    if (stepEl) stepEl.textContent = prog.current_step || "";
    if (fillEl) {
        fillEl.style.width = `${pct}%`;
        fillEl.classList.remove("active", "completed", "paused", "error");
        if (data.pipeline_status === "COMPLETED") fillEl.classList.add("completed");
        else if (data.pipeline_status === "ERROR") fillEl.classList.add("error");
        else if (data.pipeline_status === "PAUSED" || data.pipeline_status === "COLLECTION_STOPPED") fillEl.classList.add("paused");
        else fillEl.classList.add("active");
    }
}

function updateCollectionPhaseUI(data) {
    const collectingControls = document.getElementById("collecting-controls");
    const stoppedControls = document.getElementById("collection-stopped-controls");
    const agentControls = document.getElementById("agent-phase-controls");
    const banner = document.getElementById("collection-status-banner");
    if (!banner) return; // not on the dashboard

    const status = data.pipeline_status;
    if (collectingControls) collectingControls.style.display = status === "COLLECTING" ? "flex" : "none";
    if (stoppedControls) stoppedControls.style.display = status === "COLLECTION_STOPPED" ? "flex" : "none";
    if (agentControls) agentControls.style.display = (status === "COLLECTING" || status === "COLLECTION_STOPPED") ? "none" : "flex";

    if (status === "COLLECTING" || status === "COLLECTION_STOPPED") {
        banner.style.display = "block";
        const title = document.getElementById("collection-status-title");
        const detail = document.getElementById("collection-status-detail");
        const cp = data.collection_progress;
        if (status === "COLLECTING") {
            title.textContent = "Collecting evidence...";
            detail.textContent = cp
                ? `${cp.completed_categories} categor${cp.completed_categories === 1 ? "y" : "ies"} and ${cp.completed_steps} collection step(s) completed so far.`
                : "Starting up...";
        } else {
            title.textContent = "Evidence collection stopped";
            detail.textContent = cp
                ? `${cp.completed_categories} categor${cp.completed_categories === 1 ? "y" : "ies"} already collected and saved. Click Continue Collecting to pick up where it left off -- nothing will be re-collected.`
                : "Click Continue Collecting to resume.";
        }
    } else {
        banner.style.display = "none";
    }
}

async function stopCollecting() {
    const ok = await showConfirm(
        "Stops evidence collection after the current step finishes. Everything collected so far is saved -- " +
        "you can pick up exactly where this left off with Continue Collecting.",
        { title: "Stop collecting evidence?", confirmLabel: "Stop Collecting", tone: "warning" }
    );
    if (!ok) return;
    try {
        const res = await fetch("/api/investigation/stop-collecting", { method: "POST" });
        const data = await res.json();
        if (data.success) {
            showToast("Stop requested -- will halt after the current step finishes.", "warning");
            fetchStatus();
        } else {
            showToast("Could not stop collecting: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        showToast("Stop request failed.", "error");
    }
}

async function continueCollecting() {
    try {
        const res = await fetch("/api/investigation/continue-collecting", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ staging_dir: currentState.active_investigation_id }),
        });
        const data = await res.json();
        if (data.success) {
            showToast("Resuming evidence collection.", "success");
            fetchStatus();
        } else {
            showToast("Could not resume collecting: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        showToast("Resume request failed.", "error");
    }
}

function fileWord(n) { return n === 1 ? "file" : "files"; }

function initFileHints() {
    [["file-uploader", "file-uploader-hint"],
     ["memory-uploader", "memory-uploader-hint"],
     ["extractor-uploader", "extractor-uploader-hint"]].forEach(([inputId, hintId]) => {
        const input = document.getElementById(inputId);
        const hint = document.getElementById(hintId);
        if (!input || !hint) return;
        input.addEventListener("change", () => {
            const n = input.files.length;
            hint.textContent = n > 0 ? `${n} ${fileWord(n)} selected` : "";
            hint.classList.toggle("has-files", n > 0);
        });
    });
}

function switchLaunchTab(tabName) {
    const zipPanel = document.getElementById("host-investigation-zip-panel");
    const localPanel = document.getElementById("local-investigation-panel");
    const isZip = tabName !== "local";
    if (zipPanel) zipPanel.style.display = isZip ? "block" : "none";
    if (localPanel) localPanel.style.display = isZip ? "none" : "block";
    document.querySelectorAll(".launch-mode-tab").forEach(btn => {
        const active = btn.dataset.launchTab === (isZip ? "host-zip" : "local");
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-selected", active ? "true" : "false");
        btn.setAttribute("tabindex", active ? "0" : "-1");
    });
}

function initLaunchModeTabs() {
    const tablist = document.querySelector(".launch-mode-tabs");
    if (!tablist) return;
    tablist.addEventListener("keydown", (e) => {
        if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
        const tabs = [...tablist.querySelectorAll(".launch-mode-tab")];
        if (tabs.length < 2) return;
        const idx = tabs.indexOf(document.activeElement);
        if (idx < 0) return;
        e.preventDefault();
        const nextIdx = e.key === "ArrowRight"
            ? (idx + 1) % tabs.length
            : (idx - 1 + tabs.length) % tabs.length;
        const nextTab = tabs[nextIdx];
        switchLaunchTab(nextTab.dataset.launchTab);
        nextTab.focus();
    });
}

function clearSelectedFolder() {
    const input = document.getElementById("folder-path-input");
    if (input) input.value = "";
}

async function loadSetupData() {
    // Load logical drives and existing investigations independently -- a
    // failure in one (e.g. drive enumeration) must not prevent the other
    // from rendering.
    try {
        const driveRes = await fetch("/api/drives");
        const driveData = await driveRes.json();
        const selector = document.getElementById("drive-selector");
        if (selector) {
            selector.innerHTML = "";
            const skipOpt = document.createElement("option");
            skipOpt.value = "SKIP";
            skipOpt.textContent = "Skip drive collection (use uploaded / pre-staged files)";
            selector.appendChild(skipOpt);

            (driveData.drives || []).forEach(drive => {
                const opt = document.createElement("option");
                opt.value = `${drive.letter}:`;
                opt.textContent = `${drive.letter}: drive (${drive.path})`;
                selector.appendChild(opt);
            });
        }
    } catch (e) {
        console.error("Load drives error:", e);
        showToast("Could not load available drives.", "error");
    }

    await loadExistingInvestigations();
}

async function loadExistingInvestigations(showFeedback = false) {
    const listContainer = document.getElementById("existing-sessions-list");
    if (!listContainer) return;

    try {
        listContainer.innerHTML = "";
        if (showFeedback) {
            const loading = document.createElement("div");
            loading.className = "empty-state";
            loading.textContent = "Searching for investigation folders...";
            listContainer.appendChild(loading);
        }

        const invRes = await fetch("/api/investigations/existing");
        const invData = await invRes.json();
        listContainer.innerHTML = "";

        if (!invData.investigations || invData.investigations.length === 0) {
            currentState.selectedStagingDir = null;
            const empty = document.createElement("div");
            empty.className = "empty-state";
            empty.textContent = "No previous investigations found.";
            listContainer.appendChild(empty);
            if (showFeedback) showToast("No investigation folders found.", "info");
            return;
        }

        invData.investigations.forEach((inv, index) => {
            if (index === 0) currentState.selectedStagingDir = inv.folder_name;
            listContainer.appendChild(buildSessionRow(inv, index === 0));
        });

        if (showFeedback) {
            const n = invData.investigations.length;
            showToast(`Found ${n} investigation ${n === 1 ? "session" : "sessions"}.`, "success");
        }
    } catch (e) {
        console.error("Load existing investigations error:", e);
        showToast("Could not load existing investigation sessions.", "error");
    }
}

function buildSessionRow(inv, checked) {
    const row = document.createElement("div");
    row.className = "session-row" + (checked ? " selected" : "");
    row.dataset.folder = inv.folder_name;

    const radio = document.createElement("input");
    radio.type = "radio";
    radio.name = "existing-session";
    radio.id = `session-${inv.folder_name}`;
    radio.value = inv.folder_name;
    radio.checked = checked;
    radio.addEventListener("change", () => selectStagingFolder(inv.folder_name));

    const info = document.createElement("div");
    info.className = "session-info";

    const name = document.createElement("div");
    name.className = "session-name";
    name.textContent = inv.folder_name;

    const meta = document.createElement("div");
    meta.className = "session-meta";

    const modified = document.createElement("span");
    modified.textContent = `Modified ${inv.mtime}`;
    const files = document.createElement("span");
    files.textContent = `${inv.raw_count + inv.meta_count} files`;
    const report = document.createElement("span");
    report.className = inv.has_master_report ? "report-yes" : "report-no";
    report.textContent = inv.has_master_report ? "Report ready" : "No report yet";

    meta.appendChild(modified);
    meta.appendChild(files);
    meta.appendChild(report);
    info.appendChild(name);
    info.appendChild(meta);

    if (inv.has_master_report) {
        const downloadBtn = document.createElement("button");
        downloadBtn.className = "btn btn-ghost btn-icon";
        downloadBtn.title = "Download report";
        downloadBtn.innerHTML = ICONS.download;
        downloadBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            window.location.href = `/api/investigation/report?staging_dir=${encodeURIComponent(inv.folder_name)}`;
        });
        row.appendChild(radio);
        row.appendChild(info);
        row.appendChild(downloadBtn);
    } else {
        row.appendChild(radio);
        row.appendChild(info);
    }

    if (!isViewerRole()) {
        const deleteBtn = document.createElement("button");
        deleteBtn.className = "btn btn-ghost btn-icon";
        deleteBtn.title = "Delete investigation";
        deleteBtn.innerHTML = ICONS.trash;
        deleteBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            deleteInvestigation(inv.folder_name);
        });
        row.appendChild(deleteBtn);
    }
    row.addEventListener("click", () => selectStagingFolder(inv.folder_name));

    return row;
}

function selectStagingFolder(folderName) {
    currentState.selectedStagingDir = folderName;
    const radio = document.getElementById(`session-${folderName}`);
    if (radio) radio.checked = true;
    document.querySelectorAll(".session-row").forEach(el => {
        el.classList.toggle("selected", el.dataset.folder === folderName);
    });
}

async function deleteInvestigation(folderName) {
    const ok = await showConfirm(
        `Delete investigation "${folderName}"? This cannot be undone.`,
        { title: "Delete investigation", confirmLabel: "Delete", tone: "danger" }
    );
    if (!ok) return;

    try {
        const res = await fetch("/api/investigations/delete", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ folder_name: folderName })
        });
        const data = await res.json();
        if (data.success) {
            showToast("Investigation deleted.", "success");
            loadExistingInvestigations();
        } else {
            showToast("Delete failed: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        console.error("Delete error:", e);
        showToast("Delete request failed.", "error");
    }
}

function onScopeChange() {
    const scopeSelector = document.getElementById("scope-selector");
    if (!scopeSelector) return;
    const scope = scopeSelector.value;
    const fileArea = document.getElementById("file-upload-area");
    const memoryArea = document.getElementById("memory-upload-area");
    const extractorArea = document.getElementById("extractor-upload-area");

    if (fileArea) fileArea.style.display = (scope === "ALL" || scope === "FILE") ? "block" : "none";
    if (memoryArea) memoryArea.style.display = (scope === "ALL" || scope === "MEMORY") ? "block" : "none";
    if (extractorArea) extractorArea.style.display = (scope === "ALL" || scope === "FILE") ? "block" : "none";
}

async function launchNewSwarm() {
    const driveLetter = document.getElementById("drive-selector").value;
    const folderPath = document.getElementById("folder-path-input").value.trim();
    const scope = document.getElementById("scope-selector").value;
    const contextText = document.getElementById("setup-case-context").value.trim();

    if (folderPath && scope === "MEMORY") {
        showToast("A custom folder path can't be used with the Memory Analysis scope -- upload a memory dump instead.", "warning");
        return;
    }

    // Validate required arguments based on scope
    if (driveLetter === "SKIP" && !folderPath && scope !== "MEMORY") {
        const fileUploader = document.getElementById("file-uploader");
        const extractorUploader = document.getElementById("extractor-uploader");
        const hasFiles = (fileUploader && fileUploader.files.length > 0)
            || (extractorUploader && extractorUploader.files.length > 0);
        if (scope === "FILE" && !hasFiles) {
            showToast("File / Malware Analysis scope requires a target drive, a custom folder, or file uploads.", "warning");
            return;
        }
        if (scope === "ALL" && !hasFiles) {
            showToast("Full System Analysis scope requires a target drive or a custom folder for collection.", "warning");
            return;
        }
        if (scope === "WINDOWS") {
            showToast("Windows Forensics scope requires a connected target drive.", "warning");
            return;
        }
    }
    if (scope === "MEMORY" && driveLetter === "SKIP") {
        const memoryUploader = document.getElementById("memory-uploader");
        const hasMemory = memoryUploader && memoryUploader.files.length > 0;
        if (!hasMemory) {
            showToast("Memory Analysis scope requires a memory dump file (.raw, .dmp, .vmem).", "warning");
            return;
        }
    }
    // Create new unique staging timestamp
    const stagingDir = "NEW";
    // Uploads can only start once the server has created the staging folder,
    // so ask it to hold analysis until we confirm they've all landed.
    const hasUploads = ["file-uploader", "memory-uploader", "extractor-uploader"].some(id => {
        const el = document.getElementById(id);
        return el && el.files && el.files.length > 0;
    });

    // 1. Submit Launch Configuration
    try {
        const res = await fetch("/api/investigation/start", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                staging_dir: stagingDir,
                scope: scope,
                drive_letter: driveLetter,
                target_folder: folderPath,
                context_text: contextText,
                wait_for_uploads: hasUploads
            })
        });
        const data = await res.json();
        if (data.success) {
            const actualStagingDir = data.staging_dir;

            // 2. Upload files if selected, then release the server-side gate
            // (always, even if an upload failed, so analysis isn't left waiting).
            try {
                await handleFileUploads(actualStagingDir);
            } finally {
                if (hasUploads) {
                    await fetch("/api/investigation/uploads-complete", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ staging_dir: actualStagingDir })
                    }).catch(() => {});
                }
            }

            showToast("Swarm pipeline launched.", "success");
            fetchStatus();
        } else {
            showToast("Error launching pipeline: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        console.error("New investigation error:", e);
        showToast("Could not reach the server to launch the pipeline.", "error");
    }
}

async function handleFileUploads(stagingDir) {
    const fileUploader = document.getElementById("file-uploader");
    const memoryUploader = document.getElementById("memory-uploader");
    const extractorUploader = document.getElementById("extractor-uploader");

    const uploadOne = async (url, formData, filename) => {
        const res = await fetch(url, { method: "POST", body: formData });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast(`Upload failed for ${filename}: ${data.error || "unknown error"}`, "error");
        }
    };

    if (fileUploader && fileUploader.files.length > 0) {
        for (let i = 0; i < fileUploader.files.length; i++) {
            const formData = new FormData();
            formData.append("category", "ProgramDataList");
            formData.append("staging_dir", stagingDir);
            formData.append("file", fileUploader.files[i]);
            await uploadOne("/api/upload/file", formData, fileUploader.files[i].name);
        }
    }

    if (memoryUploader && memoryUploader.files.length > 0) {
        for (let i = 0; i < memoryUploader.files.length; i++) {
            const formData = new FormData();
            formData.append("category", "MemoryDumps");
            formData.append("staging_dir", stagingDir);
            formData.append("file", memoryUploader.files[i]);
            await uploadOne("/api/upload/file", formData, memoryUploader.files[i].name);
        }
    }

    if (extractorUploader && extractorUploader.files.length > 0) {
        for (let i = 0; i < extractorUploader.files.length; i++) {
            const formData = new FormData();
            formData.append("staging_dir", stagingDir);
            formData.append("file", extractorUploader.files[i]);
            await uploadOne("/api/upload/extract", formData, extractorUploader.files[i].name);
        }
    }
}

// ==========================================
// FOLDER BROWSER (in-app "Explorer" for picking an investigation folder,
// backed by /api/browse-folder -- lets the analyst click through
// drives/subfolders on this machine instead of typing an absolute path)
// ==========================================

let folderBrowserCleanupTimer = null;

function openFolderBrowser() {
    if (folderBrowserCleanupTimer) {
        clearTimeout(folderBrowserCleanupTimer);
        folderBrowserCleanupTimer = null;
    }
    navigateFolderBrowser("");
    document.getElementById("folder-browser-overlay").classList.add("open");
}

function closeFolderBrowser() {
    const overlay = document.getElementById("folder-browser-overlay");
    if (!overlay) return;
    overlay.classList.remove("open");
    if (folderBrowserCleanupTimer) clearTimeout(folderBrowserCleanupTimer);
    folderBrowserCleanupTimer = setTimeout(() => {
        overlay.innerHTML = "";
        folderBrowserCleanupTimer = null;
    }, 180);
}

async function navigateFolderBrowser(path) {
    const overlay = document.getElementById("folder-browser-overlay");
    if (!overlay) return;

    const box = document.createElement("div");
    box.className = "confirm-box folder-browser-box";
    box.setAttribute("role", "dialog");
    box.setAttribute("aria-modal", "true");

    const title = document.createElement("div");
    title.className = "confirm-title";
    const titleIcon = document.createElement("span");
    titleIcon.innerHTML = '<svg class="icon" viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/></svg>';
    title.appendChild(titleIcon);
    const titleText = document.createElement("span");
    titleText.textContent = "Choose a folder to investigate";
    title.appendChild(titleText);
    box.appendChild(title);

    const pathBar = document.createElement("div");
    pathBar.className = "folder-browser-path";
    pathBar.textContent = path || "This computer";
    box.appendChild(pathBar);

    const list = document.createElement("div");
    list.className = "folder-browser-list";
    box.appendChild(list);

    overlay.innerHTML = "";
    overlay.appendChild(box);

    const loading = document.createElement("div");
    loading.className = "empty-state";
    loading.textContent = "Loading...";
    list.appendChild(loading);

    let browseData = null;
    try {
        const res = await fetch(`/api/browse-folder?path=${encodeURIComponent(path)}`);
        browseData = await res.json();
    } catch (e) {
        browseData = { success: false, error: "Could not reach the server." };
    }

    list.innerHTML = "";

    if (!browseData.success) {
        const err = document.createElement("div");
        err.className = "empty-state";
        err.textContent = browseData.error || "Could not list this folder.";
        list.appendChild(err);
    } else {
        if (browseData.parent !== null) {
            const backRow = document.createElement("button");
            backRow.type = "button";
            backRow.className = "folder-browser-row folder-browser-back";
            backRow.textContent = ".. (up one level)";
            backRow.addEventListener("click", () => navigateFolderBrowser(browseData.parent));
            list.appendChild(backRow);
        }
        if (!browseData.entries || browseData.entries.length === 0) {
            const empty = document.createElement("div");
            empty.className = "empty-state";
            empty.textContent = "No subfolders here.";
            list.appendChild(empty);
        } else {
            browseData.entries.forEach(entry => {
                const row = document.createElement("button");
                row.type = "button";
                row.className = "folder-browser-row";
                const icon = document.createElement("span");
                icon.innerHTML = '<svg class="icon" viewBox="0 0 24 24"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/></svg>';
                row.appendChild(icon);
                const name = document.createElement("span");
                name.textContent = entry.name;
                row.appendChild(name);
                row.addEventListener("click", () => navigateFolderBrowser(entry.path));
                list.appendChild(row);
            });
        }
    }

    const actions = document.createElement("div");
    actions.className = "confirm-actions";

    const cancelBtn = document.createElement("button");
    cancelBtn.className = "btn btn-outline";
    cancelBtn.textContent = "Cancel";
    cancelBtn.addEventListener("click", closeFolderBrowser);
    actions.appendChild(cancelBtn);

    if (path) {
        const selectBtn = document.createElement("button");
        selectBtn.className = "btn btn-primary";
        selectBtn.textContent = "Use This Folder";
        selectBtn.addEventListener("click", () => {
            document.getElementById("folder-path-input").value = path;
            closeFolderBrowser();
        });
        actions.appendChild(selectBtn);
    }

    box.appendChild(actions);
}

document.addEventListener("DOMContentLoaded", () => {
    const overlay = document.getElementById("folder-browser-overlay");
    if (overlay) {
        overlay.addEventListener("click", (e) => { if (e.target === overlay) closeFolderBrowser(); });
    }
});

function initAddFileInput() {
    const input = document.getElementById("add-file-input");
    if (!input) return;
    input.addEventListener("change", () => handleAddFileMidSession(input.files));
}

async function handleAddFileMidSession(files) {
    if (!files || files.length === 0) return;
    const stagingDir = currentState.active_investigation_id;
    if (!stagingDir) {
        showToast("No active investigation to add files to.", "warning");
        return;
    }

    let staged = 0;
    const stagedNames = [];
    for (let i = 0; i < files.length; i++) {
        const formData = new FormData();
        formData.append("staging_dir", stagingDir);
        formData.append("file", files[i]);
        try {
            const res = await fetch("/api/upload/extract", { method: "POST", body: formData });
            const data = await res.json();
            if (data.success) {
                staged++;
                stagedNames.push(files[i].name);
            }
        } catch (e) {
            console.error("Add file error:", e);
        }
    }

    document.getElementById("add-file-input").value = "";
    if (staged > 0) {
        try {
            const ar = await fetch("/api/investigation/analyze-files", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ staging_dir: stagingDir, filenames: stagedNames }),
            });
            const adata = await ar.json();
            if (ar.ok && adata.success) {
                showToast(`${staged} ${fileWord(staged)} added — File & Malware Analysis agent started!`, "success");
            } else {
                showToast(`${staged} ${fileWord(staged)} added to the investigation.`, "success");
            }
        } catch (e) {
            showToast(`${staged} ${fileWord(staged)} added to the investigation.`, "success");
        }
        fetchStatus();
        fetchLogs();
    } else {
        showToast("Could not add the file(s) to the investigation.", "error");
    }
}

async function resumeExistingStaging() {
    if (!currentState.selectedStagingDir) {
        showToast("Please select an existing staging folder first.", "warning");
        return;
    }
    const contextText = document.getElementById("existing-case-context").value.trim();

    try {
        // First save event context if provided
        if (contextText) {
            await fetch("/api/investigation/context", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    context_text: contextText,
                    staging_dir: currentState.selectedStagingDir
                })
            });
        }

        const res = await fetch("/api/investigation/start", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                staging_dir: currentState.selectedStagingDir,
                scope: "ALL",
                drive_letter: "SKIP",
                context_text: contextText
            })
        });
        const data = await res.json();
        if (data.success) {
            showToast("Resuming staged investigation.", "success");
            fetchStatus();
        } else {
            showToast("Error resuming: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        console.error("Resume staging error:", e);
        showToast("Could not reach the server to resume the session.", "error");
    }
}

// Incremental log polling: /api/logs?since_seq=<N> returns only entries
// newer than the last-seen seq instead of the entire (up to 2000-entry)
// buffer every 2s -- the common steady-state case (no new log lines since
// the last poll) now costs a near-empty response instead of a full
// re-fetch + full DOM rebuild. logsClearedAtSeq implements "Clear console"
// as a simple watermark instead of a full history diff. Both reset to 0 on
// every page load/navigation (this is a server-rendered multi-page app, not
// an SPA), which is correct: the next fetchLogs() call's since_seq=0 means
// "give me everything currently in the buffer."
let logsSinceSeq = 0;
let logsClearedAtSeq = 0;
let renderedLogRowCount = 0;
const MAX_RENDERED_LOG_ROWS = 800;

function buildLogRow(log) {
    const div = document.createElement("div");
    div.className = `log-line ${log.level || ""}`;

    const time = document.createElement("span");
    time.className = "log-time";
    time.textContent = log.timestamp;

    const source = document.createElement("span");
    source.className = "log-source";
    source.textContent = `[${log.source_label || log.source}]`;
    // The human-readable label is the primary display; keep the raw agent
    // id reachable as secondary metadata via a tooltip instead of dropping
    // it once a label exists.
    if (log.source_label && log.source_label !== log.source) {
        source.title = `Agent ID: ${log.source}`;
    }

    const msg = document.createElement("span");
    msg.className = "log-msg";
    msg.textContent = log.message;

    div.appendChild(time);
    div.appendChild(source);
    div.appendChild(msg);
    return div;
}

let fetchLogsInFlight = false;
async function fetchLogs() {
    if (fetchLogsInFlight) return;
    fetchLogsInFlight = true;
    try {
        const terminalStream = document.getElementById("terminal-stream");
        if (!terminalStream) return;

        const res = await fetch(`/api/logs?since_seq=${logsSinceSeq}`);
        const data = await res.json();
        if (typeof data.latest_seq === "number") logsSinceSeq = data.latest_seq;
        const newLogs = (data.logs || []).filter(l => (l.seq || 0) > logsClearedAtSeq);

        if (newLogs.length === 0) {
            if (renderedLogRowCount === 0 && !terminalStream.dataset.emptyShown) {
                terminalStream.innerHTML = "";
                const empty = document.createElement("div");
                empty.className = "terminal-empty";
                empty.textContent = "No log activity yet.";
                terminalStream.appendChild(empty);
                terminalStream.dataset.emptyShown = "1";
            }
            return;
        }

        // The "stick to bottom only if already near it" heuristic assumes
        // there was prior content to be near the bottom OF -- on the very
        // first render (e.g. loading the page into an already-running
        // investigation with a big log backlog), scrollTop starts at 0
        // while a large scrollHeight loads all at once, so the check reads
        // as "not near the bottom" and the view stays stuck at the oldest
        // entries. Always jump to the bottom on that first render.
        const isFirstRender = renderedLogRowCount === 0;
        const wasNearBottom = isFirstRender ||
            (terminalStream.scrollHeight - terminalStream.scrollTop - terminalStream.clientHeight) < 60;
        if (terminalStream.dataset.emptyShown) {
            terminalStream.innerHTML = "";
            delete terminalStream.dataset.emptyShown;
        }

        const frag = document.createDocumentFragment();
        newLogs.forEach(log => frag.appendChild(buildLogRow(log)));
        terminalStream.appendChild(frag);
        renderedLogRowCount += newLogs.length;

        // Cap the rendered DOM to the most recent MAX_RENDERED_LOG_ROWS rows
        // so a long chatty run can't grow the live panel's memory/DOM
        // footprint without bound (the full history is still on the server,
        // capped separately at 2000 entries).
        while (renderedLogRowCount > MAX_RENDERED_LOG_ROWS && terminalStream.firstChild) {
            terminalStream.removeChild(terminalStream.firstChild);
            renderedLogRowCount--;
        }

        if (wasNearBottom) {
            terminalStream.scrollTop = terminalStream.scrollHeight;
        }
    } catch (e) {
        console.error("Fetch logs error:", e);
    } finally {
        fetchLogsInFlight = false;
    }
}

function clearLogs() {
    logsClearedAtSeq = logsSinceSeq;
    renderedLogRowCount = 0;
    const terminalStream = document.getElementById("terminal-stream");
    if (terminalStream) {
        terminalStream.innerHTML = "";
        delete terminalStream.dataset.emptyShown;
    }
}

// ==========================================
// STEERING / PAUSE CONTROLS
// ==========================================

async function pausePipeline() {
    try {
        const res = await fetch("/api/investigation/pause", { method: "POST" });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not pause: " + (data.error || "unknown error"), "error");
            return;
        }
        showToast("Investigation paused.", "warning");
        fetchStatus();
    } catch (e) {
        console.error("Pause error:", e);
        showToast("Could not reach the server to pause the investigation.", "error");
    }
}

async function resumePipeline() {
    try {
        const res = await fetch("/api/investigation/resume", { method: "POST" });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not resume: " + (data.error || "unknown error"), "error");
            return;
        }
        showToast("Investigation resumed.", "success");
        fetchStatus();
    } catch (e) {
        console.error("Resume error:", e);
        showToast("Could not reach the server to resume the investigation.", "error");
    }
}

async function stopPipeline() {
    const ok = await showConfirm(
        "Stop and return to the Launch Hub? Active tasks will be terminated.",
        { title: "Stop swarm", confirmLabel: "Stop", tone: "danger" }
    );
    if (!ok) return;
    try {
        const res = await fetch("/api/investigation/stop", { method: "POST" });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not stop the investigation: " + (data.error || "unknown error"), "error");
            return;
        }
        location.reload();
    } catch (e) {
        console.error("Stop error:", e);
        showToast("Could not reach the server to stop the investigation.", "error");
    }
}

async function returnToHub() {
    const ok = await showConfirm(
        "Return to the Launch Hub? This will stop the active pipeline.",
        { title: "Return to Launch Hub", confirmLabel: "Return", tone: "danger" }
    );
    if (!ok) return;
    try {
        const res = await fetch("/api/investigation/stop", { method: "POST" });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast(data.error || "Could not stop the active pipeline.", "error");
            return;
        }
        location.reload();
    } catch (e) {
        console.error("Return to hub error:", e);
        showToast("Could not reach the server to return to the Launch Hub.", "error");
    }
}

async function injectQuickContext() {
    const input = document.getElementById("active-quick-context");
    const text = input ? input.value.trim() : "";
    if (!text) return;

    try {
        const res = await fetch("/api/investigation/context", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                context_text: text,
                staging_dir: currentState.active_investigation_id
            })
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not inject context: " + (data.error || "unknown error"), "error");
            return;
        }
        input.value = "";
        showToast("Case context injected into active investigation.", "success");
    } catch (e) {
        console.error("Inject context error:", e);
        showToast("Could not reach the server to inject context.", "error");
    }
}

async function toggleMode() {
    const newMode = currentState.execution_mode === "SUPERVISED" ? "AUTOMATIC" : "SUPERVISED";
    try {
        const res = await fetch("/api/mode", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ mode: newMode })
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not switch mode: " + (data.error || "unknown error"), "error");
            return;
        }
        showToast(`Execution mode set to ${newMode}.`, "info");
        fetchStatus();
    } catch (e) {
        console.error("Toggle mode error:", e);
        showToast("Could not reach the server to switch mode.", "error");
    }
}

// ==========================================
// TOPOLOGY DAG CANVAS RENDERING (HIGH SPACING)
// ==========================================

let fetchTopologyInFlight = false;
async function fetchTopology() {
    if (fetchTopologyInFlight) return;
    fetchTopologyInFlight = true;
    try {
        const res = await fetch("/api/topology");
        const data = await res.json();
        currentState.topology = data;
        renderTopologyCanvas(data);
    } catch (e) {
        console.error("Fetch topology error:", e);
    } finally {
        fetchTopologyInFlight = false;
    }
}

// Text equivalent for every state color (WCAG 1.4.1 -- color is never the
// only way a node's/agent's status is conveyed), matching the wording
// already used in the Topology legend.
const STATE_LABELS = {
    GRAY: "Idle",
    GREEN: "Active",
    YELLOW: "Action required",
    BLUE: "Approved",
    RED: "Analysis failed",
    SKIPPED: "Skipped (out of scope)"
};

function renderTopologyCanvas(data) {
    const svg = document.getElementById("svg-dag");
    if (!svg) return;

    // Use viewport group for pan/zoom transforms
    let viewport = document.getElementById("viewport");
    if (!viewport) {
        viewport = document.createElementNS("http://www.w3.org/2000/svg", "g");
        viewport.id = "viewport";
        svg.appendChild(viewport);
    }

    // Set wide high-spacing viewBox (2400 width x 1020 height) to prevent text label overlaps
    svg.setAttribute("viewBox", "0 0 2400 1020");

    // Position coordinates mapping for structured tree columns (min 180px same-row spacing)
    const positions = {
        // Master Level
        "Master_Analyst_Agent": { x: 1200, y: 70 },

        // Father Suite Levels
        "Windows_Forensics_Father_Agent": { x: 580, y: 195 },
        "File_Analysis_Father_Agent": { x: 1520, y: 195 },
        "Memory_Analysis_Father_Agent": { x: 2120, y: 195 },

        // Sub-Masters
        "Master_Execution_Artifacts_Analyzer": { x: 220, y: 320 },
        "Master_Execution_Paths_Analyzer": { x: 780, y: 320 },

        // Execution Artifacts sub-agents (wide x-spacing, staggered y)
        "Prefetch_Analyzer": { x: 100, y: 450 },
        "Amcache_Analyzer": { x: 210, y: 530 },
        "Shimcache_Analyzer": { x: 320, y: 450 },

        // Malware Paths sub-agents (wide x-spacing, staggered y)
        "Temp_Folder_Analyzer": { x: 500, y: 450 },
        "Downloads_Folder_Analyzer": { x: 595, y: 530 },
        "AppData_Public_Paths_Analyzer": { x: 690, y: 450 },
        "ProgramData_Analyzer": { x: 785, y: 530 },
        "Scheduled_Tasks_Analyzer": { x: 880, y: 450 },
        "Services_Analyzer": { x: 970, y: 530 },
        "Drivers_Analyzer": { x: 1060, y: 450 },
        "Autoruns_Analyzer": { x: 1150, y: 530 },

        // Windows Direct sub-agents (y-staggered below submasters)
        "EVTX_Sysmon_Correlator": { x: 460, y: 680 },
        "Registry_Hive_Miner": { x: 680, y: 760 },
        "Timeline_Anomaly_Detector": { x: 900, y: 680 },

        // File Analysis tree: direct children + two sub-masters (staggered)
        "File_Intake_Classifier": { x: 1220, y: 320 },
        "Binary_Analysis_SubMaster": { x: 1450, y: 320 },
        "Document_Script_SubMaster": { x: 1750, y: 320 },
        "PeStudio_Static_Triage_Analyzer": { x: 1280, y: 450 },
        "CAPA_Capability_Mapper": { x: 1380, y: 530 },
        "Ghidra_Reverse_Engineering_Agent": { x: 1480, y: 450 },
        "Office_Macro_Analyzer": { x: 1580, y: 530 },
        "PDF_Document_Analyzer": { x: 1680, y: 450 },
        "Script_Deobfuscation_Analyzer": { x: 1780, y: 530 },
        "LNK_Container_Analyzer": { x: 1870, y: 450 },
        "YARA_Signature_Scanner": { x: 1400, y: 680 },
        "File_Verdict_Correlator": { x: 1660, y: 750 },

        // Memory Analysis sub-agents (staggered)
        "PsTree_Process_Mapper": { x: 1990, y: 350 },
        "Network_Socket_Correlator": { x: 2090, y: 440 },
        "MalFind_Injected_Code_Analyzer": { x: 2210, y: 350 },
        "Malfind_Correlator": { x: 2300, y: 440 }
    };

    const nodes = data.nodes || [];
    const links = data.links || [];

    // The full wipe+rebuild (~150+ DOM nodes) is expensive and was previously
    // run on every 2s poll regardless of whether anything changed, causing
    // visible jank/low FPS. Only rebuild the DOM when the actual set of nodes
    // changes; on every other poll, just patch per-node state/label in place
    // below. Colors are never set directly here -- they come from theme-aware
    // CSS classes (.topo-node-ring/.topo-node-dot state-* in style.css) so a
    // live dark/light theme switch repaints instantly with zero JS re-render.
    const nodeSetKey = nodes.map(n => n.id).filter(id => positions[id]).sort().join(",");
    if (viewport.dataset.nodeSet !== nodeSetKey) {
        viewport.innerHTML = "";
        viewport.dataset.nodeSet = nodeSetKey;

        links.forEach(link => {
            const src = positions[link.source];
            const tgt = positions[link.target];
            if (!src || !tgt) return;
            const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
            line.setAttribute("x1", src.x);
            line.setAttribute("y1", src.y);
            line.setAttribute("x2", tgt.x);
            line.setAttribute("y2", tgt.y);
            line.setAttribute("class", "topo-edge");
            viewport.appendChild(line);
        });

        nodes.forEach(node => {
            const pos = positions[node.id];
            if (!pos) return;
            const radius = node.type === "master" ? 22 : (node.type === "father" ? 18 : 14);

            const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
            g.id = `topo-node-${node.id}`;
            g.setAttribute("transform", `translate(${pos.x}, ${pos.y})`);
            g.setAttribute("class", "topo-node");
            // The diagram is clickable but was keyboard-inert and color-only for
            // state -- make each node a real, labeled, keyboard-operable button
            // (WCAG 2.1.1 Keyboard + 1.4.1 Use of Color): a screen reader /
            // keyboard user gets "<label>, button, status: <state>" instead of
            // silently skipping the whole topology diagram.
            g.setAttribute("role", "button");
            g.setAttribute("tabindex", "0");
            g.addEventListener("click", () => openNodeModal(node.id));
            g.addEventListener("keydown", (e) => {
                if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    openNodeModal(node.id);
                }
            });

            const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
            circle.setAttribute("r", radius);
            circle.setAttribute("class", "topo-node-ring");
            g.appendChild(circle);

            const innerDot = document.createElementNS("http://www.w3.org/2000/svg", "circle");
            innerDot.setAttribute("r", radius / 2.5);
            innerDot.setAttribute("class", "topo-node-dot");
            g.appendChild(innerDot);

            const text = document.createElementNS("http://www.w3.org/2000/svg", "text");
            text.setAttribute("y", radius + 16);
            text.setAttribute("text-anchor", "middle");
            text.setAttribute("class", "topo-node-label");
            g.appendChild(text);

            viewport.appendChild(g);
        });
    }

    // Patch per-node mutable state every poll (cheap: attribute/text updates
    // on existing elements, no DOM churn).
    nodes.forEach(node => {
        const g = document.getElementById(`topo-node-${node.id}`);
        if (!g) return;
        const stateLabel = STATE_LABELS[node.state] || STATE_LABELS.GRAY;
        const ariaLabel = `${node.label} -- status: ${stateLabel}`;
        if (g.getAttribute("aria-label") !== ariaLabel) g.setAttribute("aria-label", ariaLabel);

        const stateSuffix = node.state || "GRAY";
        const ring = g.querySelector(".topo-node-ring");
        const dot = g.querySelector(".topo-node-dot");
        const text = g.querySelector(".topo-node-label");
        const ringClass = `topo-node-ring state-${stateSuffix}`;
        if (ring && ring.getAttribute("class") !== ringClass) ring.setAttribute("class", ringClass);
        const dotClass = `topo-node-dot state-${stateSuffix}`;
        if (dot && dot.getAttribute("class") !== dotClass) dot.setAttribute("class", dotClass);
        if (text && text.textContent !== node.label) text.textContent = node.label;
    });

    applyViewportTransform();
}

// ==========================================
// TOPOLOGY CANVAS: PAN / ZOOM / MAXIMIZE
// ==========================================

function applyViewportTransform() {
    const vp = document.getElementById("viewport");
    if (vp) vp.setAttribute("transform", `translate(${viewportTransform.x},${viewportTransform.y}) scale(${viewportTransform.scale})`);
}

function zoomIn() {
    viewportTransform.scale = Math.min(viewportTransform.scale * 1.2, 5);
    applyViewportTransform();
}

function zoomOut() {
    viewportTransform.scale = Math.max(viewportTransform.scale / 1.2, 0.2);
    applyViewportTransform();
}

function resetZoom() {
    viewportTransform = { x: 0, y: 0, scale: 1 };
    applyViewportTransform();
}

function toggleMaximize() {
    const canvas = document.getElementById("topology-canvas");
    const panel = canvas ? canvas.closest(".topology-panel") : null;
    const btn = document.getElementById("btn-maximize");
    if (!canvas || !panel) return;
    isMaximized = !isMaximized;
    panel.classList.toggle("maximized", isMaximized);
    if (btn) btn.innerHTML = isMaximized ? ICONS.minimize : ICONS.maximize;
}

// Drag-to-resize the Agent Control Center's sidebar/main split -- grab the
// handle between the two columns and drag left/right, like resizing a
// docked panel in a Windows app. Width is remembered across visits.
(function initAgentLayoutResize() {
    const MIN_SIDEBAR = 220;
    const MAX_SIDEBAR = 560;

    function applyWidth(px) {
        const layout = document.getElementById("agent-layout");
        if (layout) layout.style.gridTemplateColumns = `${px}px 6px 1fr`;
    }

    document.addEventListener("DOMContentLoaded", () => {
        const handle = document.getElementById("agent-layout-resize-handle");
        const layout = document.getElementById("agent-layout");
        if (!handle || !layout) return;

        let saved = null;
        try { saved = parseInt(localStorage.getItem("iai_agent_sidebar_width"), 10); } catch (e) {}
        if (saved && !isNaN(saved)) applyWidth(Math.min(MAX_SIDEBAR, Math.max(MIN_SIDEBAR, saved)));

        let dragging = false;

        handle.addEventListener("mousedown", (e) => {
            dragging = true;
            handle.classList.add("dragging");
            document.body.style.cursor = "ew-resize";
            document.body.style.userSelect = "none";
            e.preventDefault();
        });

        document.addEventListener("mousemove", (e) => {
            if (!dragging) return;
            const rect = layout.getBoundingClientRect();
            const width = Math.min(MAX_SIDEBAR, Math.max(MIN_SIDEBAR, e.clientX - rect.left));
            applyWidth(width);
        });

        document.addEventListener("mouseup", () => {
            if (!dragging) return;
            dragging = false;
            handle.classList.remove("dragging");
            document.body.style.cursor = "";
            document.body.style.userSelect = "";
            const currentWidth = parseInt(getComputedStyle(layout).gridTemplateColumns, 10);
            if (currentWidth) {
                try { localStorage.setItem("iai_agent_sidebar_width", String(currentWidth)); } catch (e) {}
            }
        });

        // Keyboard access: Left/Right arrows while the handle has focus.
        handle.setAttribute("tabindex", "0");
        handle.setAttribute("role", "separator");
        handle.setAttribute("aria-label", "Resize agent sidebar");
        handle.addEventListener("keydown", (e) => {
            const current = parseInt(getComputedStyle(layout).gridTemplateColumns, 10) || 300;
            if (e.key === "ArrowLeft") { applyWidth(Math.max(MIN_SIDEBAR, current - 20)); e.preventDefault(); }
            else if (e.key === "ArrowRight") { applyWidth(Math.min(MAX_SIDEBAR, current + 20)); e.preventDefault(); }
            else return;
            try { localStorage.setItem("iai_agent_sidebar_width", String(parseInt(getComputedStyle(layout).gridTemplateColumns, 10))); } catch (err) {}
        });
    });
})();

function initCanvasInteraction() {
    const svg = document.getElementById("svg-dag");
    if (!svg) return;

    svg.addEventListener("mousedown", (e) => {
        // Don't pan if clicking on a node group
        const clickedNode = e.target.closest("g[transform]");
        if (clickedNode && clickedNode.id !== "viewport") return;
        isPanning = true;
        panStart = { x: e.clientX - viewportTransform.x, y: e.clientY - viewportTransform.y };
        svg.style.cursor = "grabbing";
    });

    svg.addEventListener("mousemove", (e) => {
        if (!isPanning) return;
        viewportTransform.x = e.clientX - panStart.x;
        viewportTransform.y = e.clientY - panStart.y;
        applyViewportTransform();
    });

    svg.addEventListener("mouseup", () => { isPanning = false; svg.style.cursor = "grab"; });
    svg.addEventListener("mouseleave", () => { isPanning = false; svg.style.cursor = "grab"; });

    svg.addEventListener("wheel", (e) => {
        e.preventDefault();
        const delta = e.deltaY > 0 ? 0.9 : 1.1;
        viewportTransform.scale = Math.max(0.2, Math.min(5, viewportTransform.scale * delta));
        applyViewportTransform();
    }, { passive: false });

    svg.style.cursor = "grab";
}

// Node Modal Inspector Drawer
async function openNodeModal(agentId) {
    const overlay = document.getElementById("node-modal-overlay");
    const modal = document.getElementById("node-modal");
    if (!modal) return;

    currentState.selectedAgentId = agentId;
    const node = currentState.topology.nodes.find(n => n.id === agentId);

    const modalAgentName = document.getElementById("modal-agent-name");
    modalAgentName.textContent = node ? node.label : agentId;
    modalAgentName.title = (node && node.label && node.label !== agentId) ? `Agent ID: ${agentId}` : "";
    document.getElementById("modal-agent-role").textContent = node ? node.role : "Agent node";

    try {
        // Fetch details
        const res = await fetch("/api/agents");
        if (!res.ok) return;
        const data = await res.json();
        if (currentState.selectedAgentId !== agentId) return;
        const agentDetail = (data.agents || []).find(a => a.id === agentId);

        const aiViewer = document.getElementById("modal-ai-report");
        const rawViewer = document.getElementById("modal-raw-data");
        const hitlBanner = document.getElementById("modal-hitl-banner");
        const hitlControls = document.getElementById("modal-hitl-controls");

        if (agentDetail) {
            setViewerContent(aiViewer, agentDetail.ai_analysis, "No AI report available yet.", "ai");
            setViewerContent(rawViewer, agentDetail.raw_data_parsed, "No raw data available yet.", "raw");

            if (agentDetail.state === "YELLOW") {
                if (hitlBanner) hitlBanner.style.display = "flex";
                if (hitlControls) hitlControls.style.display = isViewerRole() ? "none" : "flex";
            } else {
                if (hitlBanner) hitlBanner.style.display = "none";
                if (hitlControls) hitlControls.style.display = "none";
            }
        }

        modal.classList.add("open");
        if (overlay) overlay.classList.add("open");
        loadAgentFindingsForModal(agentId);
    } catch (e) {
        console.error("Open node modal error:", e);
        showToast("Could not load agent details.", "error");
    }
}

// Every finding field rendered here (anomaly_type, severity) is LLM output
// describing a possibly-malicious artifact -- always via textContent, never
// innerHTML, same invariant as buildFindingCard().
async function loadAgentFindingsForModal(agentId) {
    const listEl = document.getElementById("modal-agent-findings-list");
    const countEl = document.getElementById("modal-agent-findings-count");
    if (!listEl) return;
    listEl.innerHTML = '<div class="form-hint">Loading findings...</div>';
    try {
        const res = await fetch("/api/findings?include_dismissed=true");
        if (!res.ok) return;
        const data = await res.json();
        if (currentState.selectedAgentId !== agentId) return; // stale response -- a different node was opened meanwhile
        const findings = (data.findings || []).filter(f => f.agent_id === agentId);

        if (countEl) {
            countEl.textContent = findings.length;
            countEl.style.display = findings.length > 0 ? "inline" : "none";
        }

        listEl.innerHTML = "";
        if (findings.length === 0) {
            const empty = document.createElement("div");
            empty.className = "form-hint";
            empty.textContent = "No findings from this agent yet.";
            listEl.appendChild(empty);
            return;
        }

        findings.forEach(f => {
            const sevRaw = (f.severity || "").toUpperCase();
            const sevClass = sevRaw === "MEDIUM" ? "medium" : (sevRaw === "LOW" ? "low" : "");

            const row = document.createElement("button");
            row.type = "button";
            row.className = "node-modal-finding-row";
            row.title = "Open this finding in Findings";
            row.addEventListener("click", () => {
                window.location.href = `/findings#${encodeURIComponent(f.finding_id)}`;
            });

            const sevBadge = document.createElement("span");
            sevBadge.className = `severity-badge ${sevClass}`;
            sevBadge.textContent = f.severity || "Unknown";
            row.appendChild(sevBadge);

            const title = document.createElement("span");
            title.className = "node-modal-finding-title";
            title.textContent = f.anomaly_type || "Anomaly";
            row.appendChild(title);

            const chevron = document.createElement("svg");
            chevron.setAttribute("class", "icon node-modal-finding-chevron");
            chevron.setAttribute("viewBox", "0 0 24 24");
            chevron.innerHTML = '<polyline points="9 6 15 12 9 18"/>';
            row.appendChild(chevron);

            listEl.appendChild(row);
        });
    } catch (e) {
        console.error("Load agent findings error:", e);
        listEl.innerHTML = '<div class="form-hint" style="color: var(--danger);">Failed to load findings for this agent.</div>';
    }
}

// Tokenizes a raw JSON string and wraps each token in a syntax-highlighting
// span. Every token AND every gap between tokens is escaped individually via
// escapeHtml() before being placed in the output -- this data can originate
// from analyzed malware artifacts, so it must never be interpreted as HTML.
function renderPrettyJsonHtml(value) {
    const json = typeof value === "string" ? value : JSON.stringify(value, null, 2);
    const tokenRegex = /"(?:\\.|[^"\\])*"(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    let html = "";
    let lastIndex = 0;
    let match;
    while ((match = tokenRegex.exec(json)) !== null) {
        if (match.index > lastIndex) {
            html += escapeHtml(json.slice(lastIndex, match.index));
        }
        const token = match[0];
        let cls;
        if (token.startsWith('"')) {
            cls = match[1] ? "json-key" : "json-string";
        } else if (token === "true" || token === "false") {
            cls = "json-bool";
        } else if (token === "null") {
            cls = "json-null";
        } else {
            cls = "json-num";
        }
        html += `<span class="${cls}">${escapeHtml(token)}</span>`;
        lastIndex = tokenRegex.lastIndex;
    }
    if (lastIndex < json.length) {
        html += escapeHtml(json.slice(lastIndex));
    }
    return html;
}

// Renders the common AgentResponse shape ({status, summary, anomalies_found})
// as readable cards instead of a raw JSON dump. Falls back to the generic
// pretty-printed/highlighted JSON renderer for anything else. Every
// interpolated value is escaped -- same security invariant as above.
function renderAiAnalysisHtml(value) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
        return renderPrettyJsonHtml(value);
    }
    const hasKnownShape = "status" in value || "anomalies_found" in value || "summary" in value;
    if (!hasKnownShape) {
        return renderPrettyJsonHtml(value);
    }

    let html = "";
    if (value.status) {
        const flagged = /anomal|suspicious|malicious|flag/i.test(String(value.status));
        html += `<div class="ai-viewer-status ${flagged ? "status-flag" : "status-ok"}">${escapeHtml(value.status)}</div>`;
    }
    if (value.summary) {
        html += `<p class="ai-viewer-summary">${escapeHtml(value.summary)}</p>`;
    }

    const anomalies = Array.isArray(value.anomalies_found) ? value.anomalies_found : [];
    if (anomalies.length) {
        html += `<div class="ai-viewer-anomalies">`;
        anomalies.forEach(a => {
            const severity = (a && a.severity ? String(a.severity) : "unknown").toLowerCase();
            html += `<div class="ai-anomaly-card severity-${escapeHtml(severity)}">`;
            html += `<div class="ai-anomaly-head"><span class="severity-badge ${escapeHtml(severity)}">${escapeHtml((a && a.severity) || "Unknown")}</span>`;
            if (a && a.type) html += `<span class="ai-anomaly-type">${escapeHtml(a.type)}</span>`;
            html += `</div>`;
            if (a && a.filepath) html += `<div class="ai-anomaly-path">${escapeHtml(a.filepath)}</div>`;
            if (a && a.justification) html += `<p class="ai-anomaly-justification">${escapeHtml(a.justification)}</p>`;
            if (a && a.recommended_action) html += `<p class="ai-anomaly-action"><strong>Recommended:</strong> ${escapeHtml(a.recommended_action)}</p>`;
            html += `</div>`;
        });
        html += `</div>`;
    }

    const knownKeys = new Set(["status", "summary", "anomalies_found"]);
    const extraKeys = Object.keys(value).filter(k => !knownKeys.has(k));
    if (extraKeys.length) {
        const extra = {};
        extraKeys.forEach(k => { extra[k] = value[k]; });
        html += `<pre class="ai-viewer-extra">${renderPrettyJsonHtml(extra)}</pre>`;
    }

    return html || renderPrettyJsonHtml(value);
}

// Renders parsed/AI output safely as highlighted/structured HTML (never raw
// textContent dumps) -- "ai" viewers get the structured AgentResponse
// renderer, "raw" viewers get syntax-highlighted pretty-printed JSON. All
// interpolated content is escaped inside the renderers above.
function setViewerContent(el, value, placeholder, kind) {
    if (!el) return;
    const isPlaceholder = !value;
    const fingerprint = isPlaceholder ? placeholder : JSON.stringify(value);
    if (el.dataset.contentFingerprint === fingerprint && el.classList.contains("placeholder") === isPlaceholder) {
        return;
    }
    el.dataset.contentFingerprint = fingerprint;
    el.classList.toggle("placeholder", isPlaceholder);
    if (isPlaceholder) {
        el.textContent = placeholder;
        return;
    }
    if (typeof value === "string") {
        el.textContent = value;
        return;
    }
    el.innerHTML = kind === "ai" ? renderAiAnalysisHtml(value) : renderPrettyJsonHtml(value);
}

function closeModal() {
    const overlay = document.getElementById("node-modal-overlay");
    const modal = document.getElementById("node-modal");
    if (modal) modal.classList.remove("open");
    if (overlay) overlay.classList.remove("open");
}

// Parses a fetch Response as JSON, returning {} if the body isn't valid JSON
// (e.g. an HTML error page) so callers can uniformly check data.success.
async function readJsonSafe(res) {
    try {
        return await res.json();
    } catch (e) {
        return {};
    }
}

// True when a mutation response indicates success: HTTP ok AND the JSON body
// doesn't explicitly report success: false.
function responseSucceeded(res, data) {
    return !!(res && res.ok) && !(data && data.success === false);
}

async function submitApproveFromModal() {
    if (isViewerRole() || !currentState.selectedAgentId) return;
    try {
        const res = await fetch("/api/hitl/approve", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ agent_name: currentState.selectedAgentId })
        });
        const data = await readJsonSafe(res);
        if (!res.ok || !data.success) {
            showToast(data.error || "This agent was already resolved.", "error");
            fetchStatus();
            fetchTopology();
            return;
        }
        showToast("Findings approved. Swarm resuming.", "success");
        closeModal();
        fetchStatus();
        fetchTopology();
    } catch (e) {
        console.error("Approve error:", e);
        showToast("Could not reach the server to approve.", "error");
    }
}

async function submitReviseFromModal() {
    if (isViewerRole() || !currentState.selectedAgentId) return;
    const input = document.getElementById("modal-feedback-input");
    const feedback = input ? input.value.trim() : "";
    if (!feedback) {
        showToast("Enter feedback instructions before requesting a revision.", "warning");
        return;
    }

    try {
        const res = await fetch("/api/hitl/revise", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ agent_name: currentState.selectedAgentId, feedback: feedback })
        });
        const data = await readJsonSafe(res);
        if (!res.ok || !data.success) {
            showToast(data.error || "This agent was already resolved.", "error");
            fetchStatus();
            fetchTopology();
            return;
        }
        input.value = "";
        showToast("Revision feedback sent to the agent.", "info");
        closeModal();
        fetchStatus();
        fetchTopology();
    } catch (e) {
        console.error("Revise error:", e);
        showToast("Could not reach the server to send revision feedback.", "error");
    }
}

// ==========================================
// AGENT CONTROL CENTER: GROUPS & TAB VIEW
// ==========================================

let fetchAgentsInFlight = false;
async function fetchAgents() {
    const sidebar = document.getElementById("agent-sidebar-list");
    if (!sidebar) return;
    if (fetchAgentsInFlight) return;
    fetchAgentsInFlight = true;

    try {
        const res = await fetch("/api/agents");
        if (!res.ok) return;
        const data = await res.json();
        currentState.agents = data.agents || [];

        const existingItems = [...sidebar.querySelectorAll(".agent-item")];
        const existingIds = existingItems.map(el => el.dataset.agentId);
        const incomingById = new Map(currentState.agents.map(a => [a.id, a]));
        const canUpdateInPlace = existingIds.length === currentState.agents.length
            && existingIds.length > 0
            && existingIds.every(id => incomingById.has(id));

        if (canUpdateInPlace) {
            existingItems.forEach(item => {
                const agent = incomingById.get(item.dataset.agentId);
                if (!agent) return;
                const dot = item.querySelector(".state-dot");
                const nextDotClass = `state-dot ${agent.state || "GRAY"}`;
                if (dot && dot.className !== nextDotClass) {
                    dot.className = nextDotClass;
                    dot.setAttribute("aria-label", `status: ${STATE_LABELS[agent.state] || STATE_LABELS.GRAY}`);
                }
            });
        } else {
            const prevScrollTop = sidebar.scrollTop;
            sidebar.innerHTML = "";

            // Define groupings by Father Agent/Suite
            const groupings = {
                "Orchestrator Node": [],
                "Windows Forensics Suite": [],
                "File Analysis Suite": [],
                "Memory Analysis Suite": []
            };

            currentState.agents.forEach(agent => {
                if (agent.type === "master" || agent.type === "father" || agent.type === "submaster") {
                    groupings["Orchestrator Node"].push(agent);
                } else if (agent.parent === "Master_Execution_Artifacts_Analyzer" ||
                           agent.parent === "Master_Execution_Paths_Analyzer" ||
                           agent.parent === "Windows_Forensics_Father_Agent") {
                    groupings["Windows Forensics Suite"].push(agent);
                } else if (agent.parent === "File_Analysis_Father_Agent" ||
                           agent.parent === "Binary_Analysis_SubMaster" ||
                           agent.parent === "Document_Script_SubMaster") {
                    groupings["File Analysis Suite"].push(agent);
                } else if (agent.parent === "Memory_Analysis_Father_Agent") {
                    groupings["Memory Analysis Suite"].push(agent);
                }
            });

            // Render grouped sidebar listing
            Object.keys(groupings).forEach(groupName => {
                const list = groupings[groupName];
                if (list.length === 0) return;

                const header = document.createElement("div");
                header.className = "agent-group-label";
                header.textContent = groupName;
                sidebar.appendChild(header);

                list.forEach(agent => {
                    sidebar.appendChild(buildAgentItem(agent));
                });
            });

            sidebar.scrollTop = prevScrollTop;
        }

        if (!currentState.selectedAgentId && data.agents.length > 0) {
            // Deep-link from the Pending HITL nav badge (goToPendingHitl()) --
            // ?focus=<agent_id> takes priority over the default "first agent".
            const focusId = new URLSearchParams(window.location.search).get("focus");
            const focusAgent = focusId && data.agents.find(a => a.id === focusId);
            selectAgentInControlCenter(focusAgent ? focusAgent.id : data.agents[0].id);
        } else if (currentState.selectedAgentId) {
            selectAgentInControlCenter(currentState.selectedAgentId);
        }
    } catch (e) {
        console.error("Fetch agents error:", e);
    } finally {
        fetchAgentsInFlight = false;
    }
}

function buildAgentItem(agent) {
    const div = document.createElement("button");
    div.type = "button";
    div.className = `agent-item ${currentState.selectedAgentId === agent.id ? "selected" : ""}`;
    div.dataset.agentId = agent.id;
    div.addEventListener("click", () => selectAgentInControlCenter(agent.id));

    const top = document.createElement("div");
    top.className = "agent-item-top";
    const name = document.createElement("div");
    name.className = "agent-item-name";
    name.textContent = agent.label;
    const dot = document.createElement("span");
    dot.className = `state-dot ${agent.state || "GRAY"}`;
    dot.setAttribute("aria-label", `status: ${STATE_LABELS[agent.state] || STATE_LABELS.GRAY}`);
    top.appendChild(name);
    top.appendChild(dot);

    const role = document.createElement("div");
    role.className = "agent-item-role";
    role.textContent = agent.role;

    div.appendChild(top);
    div.appendChild(role);
    return div;
}

function selectAgentInControlCenter(agentId) {
    currentState.selectedAgentId = agentId;
    const agent = currentState.agents.find(a => a.id === agentId);
    if (!agent) return;

    // Highlight item in sidebar
    const items = document.querySelectorAll(".agent-item");
    items.forEach(el => {
        el.classList.toggle("selected", el.dataset.agentId === agentId);
    });

    const title = document.getElementById("selected-agent-title");
    const role = document.getElementById("selected-agent-role");
    const stateBadge = document.getElementById("selected-agent-state-badge");
    const promptInput = document.getElementById("agent-system-prompt");
    const rawViewer = document.getElementById("agent-raw-viewer");
    const aiViewer = document.getElementById("agent-ai-viewer");
    const hitlArea = document.getElementById("agent-hitl-form-area");

    if (title) title.textContent = agent.label;
    if (role) role.textContent = agent.role;
    if (stateBadge) {
        stateBadge.innerHTML = "";
        const dot = document.createElement("span");
        dot.className = `state-dot ${agent.state || "GRAY"}`;
        stateBadge.appendChild(dot);
        stateBadge.appendChild(document.createTextNode(STATE_LABELS[agent.state] || STATE_LABELS.GRAY));
    }

    if (promptInput) {
        const agentChanged = promptInput.dataset.agentId !== agent.id;
        if (agentChanged || document.activeElement !== promptInput) {
            promptInput.value = agent.system_prompt || "";
            promptInput.dataset.agentId = agent.id;
        }
    }
    setViewerContent(rawViewer, agent.raw_data_parsed, "No raw tool data parsed yet.", "raw");
    setViewerContent(aiViewer, agent.ai_analysis, "No proposed AI analysis report yet.", "ai");

    if (hitlArea) {
        hitlArea.style.display = agent.state === "YELLOW" ? "block" : "none";
    }
}

async function savePromptOverride() {
    if (isViewerRole() || !currentState.selectedAgentId) return;
    const promptInput = document.getElementById("agent-system-prompt");
    const newPrompt = promptInput ? promptInput.value.trim() : "";
    if (!newPrompt) return;

    try {
        const res = await fetch(`/api/agents/${encodeURIComponent(currentState.selectedAgentId)}/prompt`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ system_prompt: newPrompt })
        });
        const data = await res.json();
        if (!res.ok || !data.success) {
            showToast(data.error || "Could not save the prompt override.", "error");
            return;
        }
        showToast("System prompt override saved.", "success");
    } catch (e) {
        console.error("Save prompt error:", e);
        showToast("Could not save the prompt override.", "error");
    }
}

async function submitApproveFromPage() {
    if (isViewerRole() || !currentState.selectedAgentId) return;
    try {
        const res = await fetch("/api/hitl/approve", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ agent_name: currentState.selectedAgentId })
        });
        const data = await readJsonSafe(res);
        if (!res.ok || !data.success) {
            showToast(data.error || "This agent was already resolved.", "error");
            fetchStatus();
            fetchAgents();
            return;
        }
        showToast("Findings approved. Swarm resuming.", "success");
        fetchStatus();
        fetchAgents();
    } catch (e) {
        console.error("Approve error:", e);
        showToast("Could not reach the server to approve.", "error");
    }
}

async function submitReviseFromPage() {
    if (isViewerRole() || !currentState.selectedAgentId) return;
    const input = document.getElementById("agent-user-feedback");
    const feedback = input ? input.value.trim() : "";
    if (!feedback) {
        showToast("Enter feedback instructions before requesting a revision.", "warning");
        return;
    }

    try {
        const res = await fetch("/api/hitl/revise", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ agent_name: currentState.selectedAgentId, feedback: feedback })
        });
        const data = await readJsonSafe(res);
        if (!res.ok || !data.success) {
            showToast(data.error || "This agent was already resolved.", "error");
            fetchStatus();
            fetchAgents();
            return;
        }
        input.value = "";
        showToast("Revision feedback sent to the agent.", "info");
        fetchStatus();
        fetchAgents();
    } catch (e) {
        console.error("Revise error:", e);
        showToast("Could not reach the server to send revision feedback.", "error");
    }
}

// ==========================================
// FINDINGS TRIAGE VIEW
// ==========================================

let findingsSeverityFilter = "ALL";
let findingsApprovedOnly = false;
let findingsShowDismissed = false;
let findingsShowFalsePositives = false;
let findingsShowExcluded = false;
let selectedFindingIds = new Set();
let expandedClusterKeys = new Set();
let keyboardModeOn = false;
let keyboardFocusIndex = -1;
let mitreLookupCache = null;
let currentDrawerFindingId = null;
let drawerLockInterval = null;
let enrichPollInterval = null;
let lastFindingsRenderFingerprint = "";
// Capped windowing for large findings lists: render only the first N rows
// by default (each row builds a multi-element finding-card DOM subtree) and
// reveal more on demand via the "Show more" control, instead of building
// potentially thousands of cards for one investigation on every re-render.
const FINDINGS_RENDER_PAGE_SIZE = 150;
let findingsRenderLimit = FINDINGS_RENDER_PAGE_SIZE;

function confidenceOf(f) {
    return (f.confidence !== undefined && f.confidence !== null) ? f.confidence : 50;
}

function getActorName() {
    const nameInput = document.getElementById("analyst-name-input");
    if (nameInput && nameInput.value && nameInput.value.trim()) {
        return nameInput.value.trim();
    }
    return localStorage.getItem("iai_analyst_name") || "Analyst";
}

function setAnalystName(name) {
    localStorage.setItem("iai_analyst_name", (name || "").trim() || "Analyst");
}

document.addEventListener("DOMContentLoaded", () => {
    const nameInput = document.getElementById("analyst-name-input");
    if (nameInput && !nameInput.readOnly && !nameInput.value) {
        nameInput.value = getActorName();
    }
    if (document.getElementById("saved-views-bar")) fetchSavedViews();
    document.addEventListener("keydown", handleTriageKeydown);
});

let fetchFindingsInFlight = false;
let fetchFindingsBadgeInFlight = false;
async function fetchFindingsBadge() {
    // Cheap counterpart to fetchFindings() for every page that only needs
    // the nav badge number (see /api/findings/count), not the full findings
    // list -- avoids fetching/filtering every finding just to update one
    // number in the corner of the nav bar.
    if (fetchFindingsBadgeInFlight) return;
    fetchFindingsBadgeInFlight = true;
    try {
        const res = await fetch("/api/findings/count");
        if (!res.ok) return;
        const data = await res.json();
        const navBadge = document.getElementById("nav-findings-badge");
        if (navBadge) {
            navBadge.textContent = data.active_count;
            navBadge.style.display = data.active_count > 0 ? "inline-flex" : "none";
        }
    } catch (e) {
        console.error("Fetch findings count error:", e);
    } finally {
        fetchFindingsBadgeInFlight = false;
    }
}

async function fetchFindings() {
    if (fetchFindingsInFlight) return;
    fetchFindingsInFlight = true;
    try {
        // Always fetch dismissed + false_positive findings too (the server's
        // include_dismissed flag bundles both statuses) -- "Show dismissed"
        // and "Show false positives" are independent client-side filters
        // over the same fetched set, same pattern as the severity chips.
        const res = await fetch(`/api/findings?include_dismissed=true&include_excluded=${findingsShowExcluded}`);
        if (!res.ok) return;
        const data = await res.json();
        currentState.findings = data.findings || [];
        currentState.findingsCounts = data.counts || {};

        const navBadge = document.getElementById("nav-findings-badge");
        if (navBadge) {
            const activeCount = currentState.findings.filter(
                f => f.status !== "dismissed" && f.status !== "false_positive" && !f.excluded
            ).length;
            navBadge.textContent = activeCount;
            navBadge.style.display = activeCount > 0 ? "inline-flex" : "none";
        }

        renderFindingsChips();
        renderFindingsList();
    } catch (e) {
        console.error("Fetch findings error:", e);
    } finally {
        fetchFindingsInFlight = false;
    }
}

function getChipScopeFindings() {
    let findings = currentState.findings || [];
    if (findingsApprovedOnly) {
        findings = findings.filter(f => f.approved);
    }
    if (!findingsShowDismissed) {
        findings = findings.filter(f => f.status !== "dismissed");
    }
    if (!findingsShowFalsePositives) {
        findings = findings.filter(f => f.status !== "false_positive");
    }
    return findings;
}

function renderFindingsChips() {
    // Only present on the /findings page -- no-op elsewhere.
    if (!document.getElementById("findings-filter-bar")) return;

    const scopeFindings = getChipScopeFindings();
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    scopeFindings.forEach(f => {
        const sev = (f.severity || "").toUpperCase();
        if (sev in counts) counts[sev]++;
    });
    const setCount = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
    setCount("chip-count-ALL", scopeFindings.length);
    setCount("chip-count-CRITICAL", counts.CRITICAL);
    setCount("chip-count-HIGH", counts.HIGH);
    setCount("chip-count-MEDIUM", counts.MEDIUM);
    setCount("chip-count-LOW", counts.LOW);

    document.querySelectorAll(".filter-chip[data-severity]").forEach(chip => {
        chip.classList.toggle("active", chip.dataset.severity === findingsSeverityFilter);
    });
}

function setFindingsSeverityFilter(severity) {
    findingsSeverityFilter = severity;
    renderFindingsChips();
    renderFindingsList();
}

function toggleFindingsApprovedOnly() {
    findingsApprovedOnly = !findingsApprovedOnly;
    const chip = document.getElementById("chip-approved-only");
    if (chip) chip.classList.toggle("active", findingsApprovedOnly);
    renderFindingsChips();
    renderFindingsList();
}

function toggleFindingsShowDismissed() {
    findingsShowDismissed = !findingsShowDismissed;
    const chip = document.getElementById("chip-dismissed");
    if (chip) chip.classList.toggle("active", findingsShowDismissed);
    renderFindingsChips();
    renderFindingsList();
}

function toggleFindingsShowFalsePositives() {
    findingsShowFalsePositives = !findingsShowFalsePositives;
    const chip = document.getElementById("chip-false-positive");
    if (chip) chip.classList.toggle("active", findingsShowFalsePositives);
    renderFindingsChips();
    renderFindingsList();
}

function toggleFindingsShowExcluded() {
    findingsShowExcluded = !findingsShowExcluded;
    const chip = document.getElementById("chip-excluded");
    if (chip) chip.classList.toggle("active", findingsShowExcluded);
    fetchFindings();
}

let findingsSmartQuery = "";

const _SMART_DFIR_SYNONYMS = {
    persistence: ["run key", "winlogon", "scheduled task", "service", "autorun", "startup", "t1547", "t1053", "t1543", "registry"],
    persist: ["run key", "winlogon", "scheduled task", "service", "autorun", "startup", "t1547", "t1053"],
    injection: ["malfind", "rwx", "page_execute_readwrite", "hollow", "vad", "shellcode", "t1055", "injected"],
    inject: ["malfind", "rwx", "page_execute_readwrite", "hollow", "vad", "t1055"],
    c2: ["beacon", "netscan", "callback", "outbound", "socket", "command and control", "t1071", "reverse shell"],
    beacon: ["c2", "netscan", "callback", "outbound", "t1071"],
    lateral: ["psexec", "wmi", "winrm", "rdp", "smb", "pass the hash", "t1021", "remote"],
    creds: ["lsass", "mimikatz", "sam", "ntds", "credential", "password", "dump", "t1003"],
    credential: ["lsass", "mimikatz", "sam", "ntds", "password", "t1003"],
    ransomware: ["vssadmin", "shadow", "encrypt", "wipe", "ransom", "t1486", "t1490"],
    macro: ["vba", "oletools", "docm", "xlsm", "office", "autoopen"],
    powershell: ["ps1", "encodedcommand", "-enc", "iex", "invoke-expression", "t1059.001"],
    privesc: ["sudo", "root", "uac", "system", "token", "privilege", "escalation", "t1548", "t1068"],
    bruteforce: ["failed password", "invalid user", "4625", "ssh", "logon failure", "t1110"],
};

function _boundedEditDistance(a, b, maxDist) {
    if (Math.abs(a.length - b.length) > maxDist) return maxDist + 1;
    let prev = new Array(b.length + 1);
    let curr = new Array(b.length + 1);
    for (let j = 0; j <= b.length; j++) prev[j] = j;
    for (let i = 1; i <= a.length; i++) {
        curr[0] = i;
        let rowMin = i;
        const ai = a.charCodeAt(i - 1);
        for (let j = 1; j <= b.length; j++) {
            const cost = ai === b.charCodeAt(j - 1) ? 0 : 1;
            let val = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
            if (i > 1 && j > 1 && ai === b.charCodeAt(j - 2) && a.charCodeAt(i - 2) === b.charCodeAt(j - 1)) {
                val = Math.min(val, prev[j - 2] + 1);
            }
            curr[j] = val;
            if (val < rowMin) rowMin = val;
        }
        if (rowMin > maxDist) return maxDist + 1;
        const tmp = prev; prev = curr; curr = tmp;
    }
    return prev[b.length];
}

function _fuzzyWordMatch(haystackLower, term) {
    if (!term) return false;
    if (haystackLower.includes(term)) return true;
    if (term.length < 4) return false;
    const maxDist = term.length >= 7 ? 2 : 1;
    const words = haystackLower.split(/[^a-z0-9_.\-]+/);
    for (let i = 0; i < words.length; i++) {
        const w = words[i];
        if (!w || Math.abs(w.length - term.length) > maxDist) continue;
        if (_boundedEditDistance(term, w, maxDist) <= maxDist) return true;
    }
    return false;
}

function _tokenizeSmartQuery(raw) {
    const tokens = [];
    const re = /(-?[a-zA-Z]+(?::|>=|<=|>|<)"[^"]*"|-?[a-zA-Z]+(?::|>=|<=|>|<)\S+|-"[^"]*"|"[^"]*"|\S+)/g;
    let m;
    while ((m = re.exec(raw)) !== null) {
        tokens.push(m[1]);
    }
    return tokens;
}

function _parseSmartFindingQuery(raw) {
    const tokens = _tokenizeSmartQuery((raw || "").trim());
    // Split into OR-branches (each branch is an AND list of clauses)
    const branches = [[]];
    for (const tok of tokens) {
        if (tok.toUpperCase() === "OR") {
            if (branches[branches.length - 1].length > 0) branches.push([]);
            continue;
        }
        let neg = false;
        let t = tok;
        if (t.startsWith("-") && t.length > 1) {
            neg = true;
            t = t.slice(1);
        }
        const cmpMatch = t.match(/^([a-zA-Z]+)(>=|<=|>|<|:)(.+)$/);
        if (cmpMatch) {
            const field = cmpMatch[1].toLowerCase();
            const op = cmpMatch[2];
            let val = cmpMatch[3];
            if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) val = val.slice(1, -1);
            branches[branches.length - 1].push({ type: "field", field, op, val: val.toLowerCase(), neg });
        } else {
            const exact = t.startsWith('"') && t.endsWith('"') && t.length >= 2;
            const val = (exact ? t.slice(1, -1) : t).toLowerCase();
            if (val) branches[branches.length - 1].push({ type: "text", val, exact, neg });
        }
    }
    return branches.filter(b => b.length > 0);
}

function _scoreFindingClause(f, clause) {
    if (clause.type === "field") {
        const { field, op, val } = clause;
        const vals = val.split(",").map(v => v.trim()).filter(Boolean);
        let ok = false;
        if (field === "sev" || field === "severity") {
            const sev = (f.severity || "").toLowerCase();
            ok = vals.some(v => sev === v || sev.startsWith(v));
        } else if (field === "agent") {
            const ag = `${f.agent_label || ""} ${f.agent_id || ""}`.toLowerCase();
            ok = vals.some(v => ag.includes(v));
        } else if (field === "mitre") {
            const ms = (f.mitre_techniques || []).map(x => x.toLowerCase());
            ok = vals.some(v => ms.some(m => m.includes(v)));
        } else if (field === "tag" || field === "tags") {
            const ts = (f.tags || []).map(x => x.toLowerCase());
            ok = vals.some(v => ts.some(t => t.includes(v)));
        } else if (field === "status") {
            const st = (f.status || "new").toLowerCase();
            ok = vals.some(v => st === v || st.includes(v));
        } else if (field === "path" || field === "file") {
            const fp = (f.filepath || "").toLowerCase();
            ok = vals.some(v => fp.includes(v));
        } else if (field === "ext") {
            const fp = (f.filepath || "").toLowerCase();
            ok = vals.some(v => {
                const dot = v.startsWith(".") ? v : `.${v}`;
                return fp.endsWith(dot) || fp.includes(`${dot} `) || fp.includes(`${dot}"`);
            });
        } else if (field === "assigned" || field === "assignee") {
            const asg = (f.assigned_to || "").toLowerCase();
            ok = vals.some(v => (v === "none" ? !asg : asg.includes(v)));
        } else if (field === "conf" || field === "confidence") {
            const num = parseFloat(val);
            const c = confidenceOf(f);
            if (!isNaN(num)) {
                if (op === ">=") ok = c >= num;
                else if (op === "<=") ok = c <= num;
                else if (op === ">") ok = c > num;
                else if (op === "<") ok = c < num;
                else ok = Math.round(c) === Math.round(num);
            }
        } else if (field === "has") {
            ok = vals.some(v => {
                if (v === "file") return !!(f.file_analysis_prompt && f.file_analysis_prompt.eligible);
                if (v === "mitre") return (f.mitre_techniques || []).length > 0;
                if (v === "tag" || v === "tags") return (f.tags || []).length > 0;
                if (v === "lock") return !!f.locked_by;
                return false;
            });
        } else {
            // Unknown field prefix: treat as plain text search
            const hay = `${f.anomaly_type || ""} ${f.filepath || ""} ${f.justification || ""}`.toLowerCase();
            ok = hay.includes(`${field}:${val}`);
        }
        if (clause.neg) return ok ? -1 : 1;
        return ok ? 10 : -1;
    }

    // Plain / fuzzy / synonym text clause
    const title = (f.anomaly_type || "").toLowerCase();
    const path = (f.filepath || "").toLowerCase();
    const agent = `${f.agent_label || ""} ${f.agent_id || ""}`.toLowerCase();
    const tags = (f.tags || []).join(" ").toLowerCase();
    const mitre = (f.mitre_techniques || []).join(" ").toLowerCase();
    const just = `${f.justification || ""} ${f.recommended_action || ""}`.toLowerCase();
    const fullHay = `${title} ${path} ${agent} ${tags} ${mitre} ${just}`;

    let score = -1;
    const term = clause.val;
    if (title.includes(term)) score = 15;
    else if (path.includes(term)) score = 14;
    else if (mitre.includes(term) || tags.includes(term)) score = 12;
    else if (agent.includes(term)) score = 10;
    else if (just.includes(term)) score = 8;
    else if (!clause.exact) {
        // Check DFIR synonyms
        const syns = _SMART_DFIR_SYNONYMS[term];
        if (syns && syns.some(s => fullHay.includes(s))) {
            score = 6;
        } else if (_fuzzyWordMatch(fullHay, term)) {
            score = 4;
        }
    }

    if (clause.neg) return score > 0 ? -1 : 1;
    return score;
}

function evaluateSmartFindingSearch(findings, rawQuery) {
    const branches = _parseSmartFindingQuery(rawQuery);
    if (branches.length === 0) return { results: findings, highlightTerms: [] };

    const hlTerms = [];
    branches.forEach(b => b.forEach(c => {
        if (!c.neg && c.type === "text" && c.val.length >= 2) hlTerms.push(c.val);
        if (!c.neg && c.type === "field" && ["path", "file", "agent", "mitre", "tag", "ext"].includes(c.field) && c.val.length >= 2) {
            c.val.split(",").forEach(v => { if (v.trim().length >= 2) hlTerms.push(v.trim()); });
        }
    }));

    const scored = [];
    for (const f of findings) {
        let bestScore = -1;
        for (const branch of branches) {
            let branchScore = 0;
            let allOk = true;
            for (const clause of branch) {
                const s = _scoreFindingClause(f, clause);
                if (s < 0) { allOk = false; break; }
                branchScore += s;
            }
            if (allOk && branchScore > bestScore) bestScore = branchScore;
        }
        if (bestScore >= 0) scored.push({ f, score: bestScore });
    }

    const sevRank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
    scored.sort((a, b) => {
        if (b.score !== a.score) return b.score - a.score;
        return (sevRank[(b.f.severity || "").toUpperCase()] || 0) - (sevRank[(a.f.severity || "").toUpperCase()] || 0);
    });
    return { results: scored.map(x => x.f), highlightTerms: [...new Set(hlTerms)] };
}

function _appendHighlightedText(el, text, terms) {
    const str = String(text || "");
    if (!terms || terms.length === 0) {
        el.textContent = str;
        return;
    }
    const escaped = terms.map(t => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).filter(Boolean);
    if (!escaped.length) { el.textContent = str; return; }
    const re = new RegExp(`(${escaped.join("|")})`, "gi");
    const parts = str.split(re);
    parts.forEach((part, idx) => {
        if (!part) return;
        if (idx % 2 === 1) {
            const mark = document.createElement("mark");
            mark.className = "smart-hl";
            mark.textContent = part;
            el.appendChild(mark);
        } else {
            el.appendChild(document.createTextNode(part));
        }
    });
}

let _smartSearchHighlightTerms = [];

function onFindingsSmartSearchInput(val) {
    findingsSmartQuery = val || "";
    const clearBtn = document.getElementById("btn-clear-smart-search");
    if (clearBtn) clearBtn.style.display = findingsSmartQuery.trim() ? "inline-flex" : "none";
    renderFindingsList(true);
}

function clearFindingsSmartSearch() {
    findingsSmartQuery = "";
    const input = document.getElementById("findings-smart-search");
    if (input) input.value = "";
    const clearBtn = document.getElementById("btn-clear-smart-search");
    if (clearBtn) clearBtn.style.display = "none";
    renderFindingsList(true);
}

function applySmartQuickQuery(q) {
    const input = document.getElementById("findings-smart-search");
    if (findingsSmartQuery.trim() === q.trim()) {
        clearFindingsSmartSearch();
        return;
    }
    findingsSmartQuery = q;
    if (input) {
        input.value = q;
        input.focus();
    }
    onFindingsSmartSearchInput(q);
}

function toggleSmartSearchHelp() {
    const el = document.getElementById("smart-search-help");
    if (el) el.style.display = el.style.display === "none" ? "block" : "none";
}

// Press '/' on Findings page to jump straight into Smart Search
document.addEventListener("keydown", (e) => {
    const input = document.getElementById("findings-smart-search");
    if (!input) return;
    if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes((document.activeElement?.tagName || "").toUpperCase())) {
        e.preventDefault();
        input.focus();
        input.select();
    } else if (e.key === "Escape" && document.activeElement === input) {
        if (input.value) {
            clearFindingsSmartSearch();
        } else {
            input.blur();
        }
    }
});

function getFilteredFindings() {
    let findings = currentState.findings || [];
    if (findingsSeverityFilter !== "ALL") {
        findings = findings.filter(f => (f.severity || "").toUpperCase() === findingsSeverityFilter);
    }
    if (findingsApprovedOnly) {
        findings = findings.filter(f => f.approved);
    }
    if (!findingsShowDismissed) {
        findings = findings.filter(f => f.status !== "dismissed");
    }
    if (!findingsShowFalsePositives) {
        findings = findings.filter(f => f.status !== "false_positive");
    }
    const baseCount = findings.length;
    if (findingsSmartQuery && findingsSmartQuery.trim()) {
        const res = evaluateSmartFindingSearch(findings, findingsSmartQuery);
        _smartSearchHighlightTerms = res.highlightTerms;
        findings = res.results;
    } else {
        _smartSearchHighlightTerms = [];
    }
    const countEl = document.getElementById("findings-search-count");
    if (countEl) {
        if (findingsSmartQuery && findingsSmartQuery.trim()) {
            countEl.textContent = `${findings.length} of ${baseCount}`;
            countEl.style.display = "inline-block";
        } else {
            countEl.style.display = "none";
        }
    }
    document.querySelectorAll(".smart-quick-chip").forEach(btn => {
        const onclickStr = btn.getAttribute("onclick") || "";
        const m = onclickStr.match(/applySmartQuickQuery\('([^']+)'\)/);
        btn.classList.toggle("active", !!(m && m[1] === findingsSmartQuery.trim()));
    });
    return findings;
}

// Groups findings sharing a non-null cluster_key (either auto-detected -- same
// filepath+anomaly_type flagged by more than one agent -- or an analyst-forced
// merge) into a single collapsible row, so the same underlying artifact isn't
// shown as N unrelated cards.
function groupFindingsByCluster(findings) {
    const byCluster = new Map();
    const singles = [];
    findings.forEach(f => {
        if (f.cluster_key) {
            if (!byCluster.has(f.cluster_key)) byCluster.set(f.cluster_key, []);
            byCluster.get(f.cluster_key).push(f);
        } else {
            singles.push({ primary: f, extra: [] });
        }
    });
    const grouped = [];
    byCluster.forEach(group => {
        if (group.length < 2) { singles.push({ primary: group[0], extra: [] }); return; }
        grouped.push({ primary: group[0], extra: group.slice(1) });
    });
    return [...grouped, ...singles];
}

function renderFindingsList(force = false) {
    const container = document.getElementById("findings-list");
    if (!container) return; // not on the findings page

    const findings = getFilteredFindings();

    // Reconcile the filtered count against the current triage scope so the
    // analyst can see how many of the total are hidden by active filters.
    const resultCountEl = document.getElementById("findings-result-count");
    if (resultCountEl) {
        const scopeTotal = getChipScopeFindings().length;
        resultCountEl.textContent = findings.length === scopeTotal
            ? `${scopeTotal} finding${scopeTotal === 1 ? "" : "s"}`
            : `${findings.length} of ${scopeTotal} findings`;
    }

    // Prune stale selections that are no longer in the current visible filtered list
    const visibleIds = new Set(findings.map(f => f.finding_id));
    for (const id of [...selectedFindingIds]) {
        if (!visibleIds.has(id)) selectedFindingIds.delete(id);
    }

    const fingerprint = findings.map(f =>
        `${f.finding_id}|${f.severity || ""}|${f.status || ""}|${f.approved ? 1 : 0}|${f.excluded ? 1 : 0}|${confidenceOf(f)}|${f.assigned_to || ""}|${f.locked_by || ""}|${f.cluster_key || ""}|${(f.tags || []).join(",")}|${(f.mitre_techniques || []).join(",")}|${(f.file_analysis_prompt && f.file_analysis_prompt.decision) || ""}`
    ).join(";") + `||exp:${[...expandedClusterKeys].sort().join(",")}||sel:${[...selectedFindingIds].sort().join(",")}`;

    if (!force && fingerprint === lastFindingsRenderFingerprint) {
        updateBulkBar();
        return;
    }
    lastFindingsRenderFingerprint = fingerprint;

    container.innerHTML = "";
    if (findings.length === 0) {
        const empty = document.createElement("div");
        empty.className = "empty-state";
        empty.textContent = "No findings match this filter yet.";
        container.appendChild(empty);
        updateBulkBar();
        return;
    }

    const rows = groupFindingsByCluster(findings);
    const visibleRows = rows.slice(0, findingsRenderLimit);
    visibleRows.forEach((row, idx) => container.appendChild(buildFindingCard(row.primary, row.extra, idx)));

    const remaining = rows.length - visibleRows.length;
    if (remaining > 0) {
        const moreBtn = document.createElement("button");
        moreBtn.type = "button";
        moreBtn.className = "btn btn-outline";
        moreBtn.style.cssText = "display:block; margin:1rem auto;";
        moreBtn.textContent = `Show ${Math.min(FINDINGS_RENDER_PAGE_SIZE, remaining)} more (${remaining} not shown)`;
        moreBtn.onclick = () => {
            findingsRenderLimit += FINDINGS_RENDER_PAGE_SIZE;
            renderFindingsList(true);
        };
        container.appendChild(moreBtn);
    }

    updateBulkBar();
    updateKeyboardFocusHighlight(false);
}

// Every field on `f` (filepath, justification, recommended_action, ...) is LLM
// output describing a possibly-malicious artifact -- untrusted content, so
// every value below goes in via textContent, never innerHTML.
function buildFindingCard(f, extra, rowIndex) {
    const sevRaw = (f.severity || "").toUpperCase();
    const sevClass = sevRaw === "MEDIUM" ? "medium" : (sevRaw === "LOW" ? "low" : "");
    const cardSevClass = sevRaw === "MEDIUM" ? "severity-medium" : (sevRaw === "LOW" ? "severity-low" : "");

    const card = document.createElement("div");
    card.className = `finding-card ${cardSevClass}`;
    card.dataset.findingId = f.finding_id;
    card.dataset.rowIndex = rowIndex;

    const head = document.createElement("div");
    head.className = "finding-head";

    if (!isViewerRole()) {
        const checkbox = document.createElement("input");
        checkbox.type = "checkbox";
        checkbox.className = "finding-checkbox";
        checkbox.checked = selectedFindingIds.has(f.finding_id);
        checkbox.addEventListener("click", (e) => e.stopPropagation());
        checkbox.addEventListener("change", () => toggleFindingSelection(f.finding_id, checkbox.checked));
        head.appendChild(checkbox);
    }

    const title = document.createElement("div");
    title.className = "finding-title";
    _appendHighlightedText(title, f.anomaly_type || "Anomaly", _smartSearchHighlightTerms);
    head.appendChild(title);

    const badgeGroup = document.createElement("div");
    badgeGroup.className = "flex gap-2";

    const sevBadge = document.createElement("span");
    sevBadge.className = `severity-badge ${sevClass}`;
    sevBadge.textContent = f.severity || "Unknown";
    badgeGroup.appendChild(sevBadge);

    const approvalBadge = document.createElement("span");
    approvalBadge.className = `finding-approval ${f.approved ? "approved" : "pending"}`;
    approvalBadge.textContent = f.approved ? "Approved" : "Pending review";
    badgeGroup.appendChild(approvalBadge);

    if (f.status && f.status !== "new") {
        const statusBadge = document.createElement("span");
        statusBadge.className = `finding-approval status-${f.status}`;
        statusBadge.textContent = f.status.replace("_", " ");
        badgeGroup.appendChild(statusBadge);
    }

    if (f.excluded) {
        const excludedBadge = document.createElement("span");
        excludedBadge.className = "excluded-badge";
        excludedBadge.textContent = "Excluded by rule";
        excludedBadge.title = f.excluded_reason || "";
        badgeGroup.appendChild(excludedBadge);
    }

    if (extra && extra.length > 0) {
        const clusterBadge = document.createElement("button");
        clusterBadge.className = "cluster-badge";
        clusterBadge.textContent = `${extra.length + 1} sources`;
        clusterBadge.addEventListener("click", (e) => {
            e.stopPropagation();
            if (expandedClusterKeys.has(f.cluster_key)) expandedClusterKeys.delete(f.cluster_key);
            else expandedClusterKeys.add(f.cluster_key);
            renderFindingsList();
        });
        badgeGroup.appendChild(clusterBadge);
    }

    if (f.locked_by) {
        const lockBadge = document.createElement("span");
        lockBadge.className = "lock-badge";
        lockBadge.textContent = `👁 ${f.locked_by}`;
        lockBadge.title = `${f.locked_by} currently has this finding open`;
        badgeGroup.appendChild(lockBadge);
    }

    head.appendChild(badgeGroup);
    card.appendChild(head);

    const meta = document.createElement("div");
    meta.className = "finding-meta";
    const agentSpan = document.createElement("span");
    agentSpan.textContent = f.agent_label || f.agent_id;
    if (f.agent_label && f.agent_label !== f.agent_id) {
        agentSpan.title = `Agent ID: ${f.agent_id}`;
    }
    meta.appendChild(agentSpan);
    if (f.filepath) {
        const pathSpan = document.createElement("span");
        pathSpan.className = "path";
        _appendHighlightedText(pathSpan, f.filepath, _smartSearchHighlightTerms);
        meta.appendChild(pathSpan);
    }
    const confSpan = document.createElement("span");
    confSpan.className = "confidence-inline";
    confSpan.textContent = `Confidence: ${Math.round(confidenceOf(f))}%`;
    meta.appendChild(confSpan);
    if (f.assigned_to) {
        const assignSpan = document.createElement("span");
        assignSpan.textContent = `Assigned: ${f.assigned_to}`;
        meta.appendChild(assignSpan);
    }
    card.appendChild(meta);

    if ((f.tags && f.tags.length) || (f.mitre_techniques && f.mitre_techniques.length)) {
        const chipRow = document.createElement("div");
        chipRow.className = "finding-chip-row";
        (f.tags || []).forEach(t => {
            const chip = document.createElement("span");
            chip.className = "tag-chip";
            chip.textContent = t;
            chipRow.appendChild(chip);
        });
        (f.mitre_techniques || []).forEach(t => {
            const chip = document.createElement("span");
            chip.className = "mitre-chip";
            chip.textContent = t;
            chipRow.appendChild(chip);
        });
        card.appendChild(chipRow);
    }

    if (!isViewerRole() && f.file_analysis_prompt && f.file_analysis_prompt.eligible) {
        const promptEl = buildFindingFileAnalysisPrompt(f);
        if (promptEl) card.appendChild(promptEl);
    }

    if (f.justification) {
        const desc = document.createElement("div");
        desc.className = "finding-desc";
        desc.textContent = f.justification;
        card.appendChild(desc);
    }

    if (f.recommended_action) {
        const action = document.createElement("div");
        action.className = "finding-action";
        const strong = document.createElement("strong");
        strong.textContent = "Recommended: ";
        action.appendChild(strong);
        action.appendChild(document.createTextNode(f.recommended_action));
        card.appendChild(action);
    }

    const footer = document.createElement("div");
    footer.className = "finding-footer";

    const detailBtn = document.createElement("button");
    detailBtn.className = "btn btn-outline";
    detailBtn.textContent = "Open detail";
    detailBtn.addEventListener("click", (e) => { e.stopPropagation(); openFindingDrawer(f.finding_id); });
    footer.appendChild(detailBtn);

    if (f.source === "agent") {
        const viewBtn = document.createElement("button");
        viewBtn.className = "btn btn-ghost";
        viewBtn.textContent = "View agent →";
        viewBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            window.location.href = `/agents#${encodeURIComponent(f.agent_id)}`;
        });
        footer.appendChild(viewBtn);
    }
    card.appendChild(footer);

    card.addEventListener("click", () => openFindingDrawer(f.finding_id));

    if (extra && extra.length && expandedClusterKeys.has(f.cluster_key)) {
        const extraWrap = document.createElement("div");
        extraWrap.className = "cluster-extra";
        extra.forEach(ef => {
            const line = document.createElement("div");
            line.className = "cluster-extra-line";
            line.textContent = `${ef.agent_label || ef.agent_id}: ${ef.justification || ""}`;
            line.addEventListener("click", (e) => { e.stopPropagation(); openFindingDrawer(ef.finding_id); });
            extraWrap.appendChild(line);
        });
        card.appendChild(extraWrap);
    }

    return card;
}

// ==========================================
// SELECTION + BULK ACTION BAR
// ==========================================

function toggleFindingSelection(findingId, checked) {
    if (checked) selectedFindingIds.add(findingId);
    else selectedFindingIds.delete(findingId);
    updateBulkBar();
}

function clearFindingsSelection() {
    selectedFindingIds.clear();
    renderFindingsList();
}

function updateBulkBar() {
    const bar = document.getElementById("bulk-action-bar");
    if (!bar) return;
    const n = selectedFindingIds.size;
    bar.style.display = n > 0 ? "flex" : "none";
    const countEl = document.getElementById("bulk-selected-count");
    if (countEl) countEl.textContent = `${n} selected`;
}

async function dismissFindingIds(ids, status, { clearSelection = false } = {}) {
    if (!ids || ids.length === 0) return;
    const reason = window.prompt(`Reason for marking ${ids.length} finding(s) as "${status}":`, "");
    if (reason === null) return;
    try {
        const res = await fetch("/api/findings/bulk-dismiss", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ finding_ids: ids, status, reason, actor: getActorName() })
        });
        const data = await res.json();
        if (data.success) {
            showToast(`${data.count} finding(s) updated.`, "success");
            if (clearSelection) {
                selectedFindingIds.clear();
            } else {
                ids.forEach(id => selectedFindingIds.delete(id));
            }
            fetchFindings();
        } else {
            showToast("Bulk update failed: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        showToast("Bulk update request failed.", "error");
    }
}

async function bulkDismissSelected(status) {
    if (selectedFindingIds.size === 0) return;
    return dismissFindingIds([...selectedFindingIds], status, { clearSelection: true });
}

async function bulkDeletePermanently() {
    if (selectedFindingIds.size === 0) return;
    const n = selectedFindingIds.size;
    const reason = window.prompt(`Optional: why are you permanently deleting ${n} finding(s)? (kept in the audit log)`, "");
    if (reason === null) return; // cancelled the prompt
    const ok = await showConfirm(
        `${n} finding(s) will be PERMANENTLY deleted -- gone forever, not just hidden. They will not appear ` +
        `under "Show dismissed" or any other filter, and there is no restore option. This cannot be undone.`,
        { title: `Permanently delete ${n} finding(s)?`, confirmLabel: "Delete Forever", tone: "danger" }
    );
    if (!ok) return;
    try {
        const res = await fetch("/api/findings/bulk-delete", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ finding_ids: [...selectedFindingIds], reason, actor: getActorName() })
        });
        const data = await res.json();
        if (data.success) {
            showToast(`${data.count} finding(s) permanently deleted.`, "warning");
            selectedFindingIds.clear();
            fetchFindings();
        } else {
            showToast("Delete failed: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        showToast("Delete request failed.", "error");
    }
}

async function clusterSelectedFindings() {
    if (selectedFindingIds.size < 2) {
        showToast("Select at least 2 findings to merge as duplicates.", "warning");
        return;
    }
    try {
        const res = await fetch("/api/findings/cluster", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ finding_ids: [...selectedFindingIds] })
        });
        const data = await res.json();
        if (data.success) {
            showToast("Findings merged as duplicates.", "success");
            selectedFindingIds.clear();
            fetchFindings();
        } else {
            showToast("Merge failed: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        showToast("Merge request failed.", "error");
    }
}

// ==========================================
// KEYBOARD TRIAGE MODE
// ==========================================

function toggleKeyboardMode() {
    keyboardModeOn = !keyboardModeOn;
    const stateEl = document.getElementById("keyboard-mode-state");
    if (stateEl) stateEl.textContent = keyboardModeOn ? "On" : "Off";
    const hintBar = document.getElementById("keyboard-hint-bar");
    if (hintBar) hintBar.style.display = keyboardModeOn ? "block" : "none";
    if (keyboardModeOn && keyboardFocusIndex < 0) keyboardFocusIndex = 0;
    updateKeyboardFocusHighlight(true);
}

function updateKeyboardFocusHighlight(shouldScroll = false) {
    document.querySelectorAll(".finding-card").forEach(el => el.classList.remove("keyboard-focused"));
    if (!keyboardModeOn) return;
    const cards = document.querySelectorAll(".finding-card");
    if (cards.length === 0) return;
    keyboardFocusIndex = Math.max(0, Math.min(keyboardFocusIndex, cards.length - 1));
    const focused = cards[keyboardFocusIndex];
    if (focused) {
        focused.classList.add("keyboard-focused");
        if (shouldScroll) focused.scrollIntoView({ block: "nearest" });
    }
}

function handleTriageKeydown(e) {
    if (!keyboardModeOn) return;
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (!document.getElementById("findings-list")) return;
    if (document.querySelector(".modal-overlay.open, #confirm-overlay.open, #finding-drawer.open")) return;
    if (["INPUT", "TEXTAREA", "SELECT", "BUTTON", "A"].includes(document.activeElement?.tagName)) return;

    const cards = [...document.querySelectorAll(".finding-card")];
    if (cards.length === 0) return;

    if (e.key === "j") { keyboardFocusIndex = Math.min(keyboardFocusIndex + 1, cards.length - 1); updateKeyboardFocusHighlight(true); }
    else if (e.key === "k") { keyboardFocusIndex = Math.max(keyboardFocusIndex - 1, 0); updateKeyboardFocusHighlight(true); }
    else if (e.key === "x") {
        if (isViewerRole()) return;
        const card = cards[keyboardFocusIndex];
        if (card) {
            const cb = card.querySelector(".finding-checkbox");
            if (cb) { cb.checked = !cb.checked; toggleFindingSelection(card.dataset.findingId, cb.checked); }
        }
    } else if (e.key === "a" || e.key === "d") {
        if (isViewerRole()) return;
        const card = cards[keyboardFocusIndex];
        if (card) {
            dismissFindingIds([card.dataset.findingId], e.key === "a" ? "acknowledged" : "dismissed");
        }
    } else if (e.key === "Enter") {
        const card = cards[keyboardFocusIndex];
        if (card) openFindingDrawer(card.dataset.findingId);
    }
}

// ==========================================
// SAVED VIEWS
// ==========================================

async function fetchSavedViews() {
    try {
        const res = await fetch("/api/saved-views");
        const data = await res.json();
        renderSavedViews(data.views || []);
    } catch (e) {
        console.error("Fetch saved views error:", e);
    }
}

function renderSavedViews(views) {
    const container = document.getElementById("saved-views-list");
    if (!container) return;
    container.innerHTML = "";
    views.forEach(v => {
        const group = document.createElement("div");
        group.className = "saved-view-chip-group";
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "saved-view-chip";
        chip.textContent = v.name;
        chip.addEventListener("click", () => applySavedView(v));
        group.appendChild(chip);
        if (!isViewerRole()) {
            const del = document.createElement("button");
            del.type = "button";
            del.className = "saved-view-delete";
            del.setAttribute("aria-label", `Delete saved view ${v.name}`);
            del.textContent = "✕";
            del.addEventListener("click", async () => {
                try {
                    const res = await fetch(`/api/saved-views/${encodeURIComponent(v.id)}`, { method: "DELETE" });
                    const data = await readJsonSafe(res);
                    if (!responseSucceeded(res, data)) {
                        showToast(data.error || "Could not delete saved view.", "error");
                        return;
                    }
                    fetchSavedViews();
                } catch (err) {
                    showToast("Could not delete saved view.", "error");
                }
            });
            group.appendChild(del);
        }
        container.appendChild(group);
    });
}

function applySavedView(view) {
    const f = view.filters || {};
    const prevShowExcluded = findingsShowExcluded;
    findingsSeverityFilter = f.severity || "ALL";
    findingsApprovedOnly = !!f.approved_only;
    findingsShowDismissed = !!f.show_dismissed;
    findingsShowFalsePositives = !!f.show_false_positives;
    findingsShowExcluded = !!f.show_excluded;

    const approvedChip = document.getElementById("chip-approved-only");
    if (approvedChip) approvedChip.classList.toggle("active", findingsApprovedOnly);
    const dismissedChip = document.getElementById("chip-dismissed");
    if (dismissedChip) dismissedChip.classList.toggle("active", findingsShowDismissed);
    const fpChip = document.getElementById("chip-false-positive");
    if (fpChip) fpChip.classList.toggle("active", findingsShowFalsePositives);
    const excludedChip = document.getElementById("chip-excluded");
    if (excludedChip) excludedChip.classList.toggle("active", findingsShowExcluded);

    if (findingsShowExcluded !== prevShowExcluded) {
        fetchFindings();
    } else {
        renderFindingsChips();
        renderFindingsList();
    }
}

async function saveCurrentView() {
    const name = window.prompt("Name this saved view:", "");
    if (!name) return;
    try {
        const res = await fetch("/api/saved-views", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                name, created_by: getActorName(),
                filters: {
                    severity: findingsSeverityFilter,
                    approved_only: findingsApprovedOnly,
                    show_dismissed: findingsShowDismissed,
                    show_false_positives: findingsShowFalsePositives,
                    show_excluded: findingsShowExcluded,
                }
            })
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not save view: " + (data.error || "unknown error"), "error");
            return;
        }
        showToast("Saved view created.", "success");
        fetchSavedViews();
    } catch (e) {
        showToast("Could not save view.", "error");
    }
}

// ==========================================
// ADD MANUAL FINDING
// ==========================================

function openManualFindingModal() {
    document.getElementById("manual-finding-modal-overlay").classList.add("open");
}
function closeManualFindingModal() {
    document.getElementById("manual-finding-modal-overlay").classList.remove("open");
}
async function submitManualFinding() {
    const anomalyType = document.getElementById("mf-anomaly-type").value.trim();
    const justification = document.getElementById("mf-justification").value.trim();
    if (!anomalyType || !justification) {
        showToast("Anomaly type and justification are required.", "warning");
        return;
    }
    try {
        const res = await fetch("/api/findings/manual", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                anomaly_type: anomalyType,
                severity: document.getElementById("mf-severity").value,
                filepath: document.getElementById("mf-filepath").value.trim(),
                justification,
                recommended_action: document.getElementById("mf-recommended").value.trim(),
                artifact_note: document.getElementById("mf-artifact-note").value.trim(),
                created_by: getActorName(),
            })
        });
        const data = await res.json();
        if (data.success) {
            showToast("Manual finding added.", "success");
            closeManualFindingModal();
            ["mf-anomaly-type", "mf-filepath", "mf-justification", "mf-recommended", "mf-artifact-note"]
                .forEach(id => { document.getElementById(id).value = ""; });
            fetchFindings();
        } else {
            showToast("Could not add finding: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

// ==========================================
// SAVE AS IOC
// ==========================================

function openSaveAsIocModal() {
    document.getElementById("ioc-modal-count").textContent = `${selectedFindingIds.size} finding(s) selected.`;
    document.getElementById("ioc-modal-overlay").classList.add("open");
}
function closeSaveAsIocModal() {
    document.getElementById("ioc-modal-overlay").classList.remove("open");
}
async function submitSaveAsIoc() {
    try {
        const res = await fetch("/api/findings/save-as-ioc", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                finding_ids: [...selectedFindingIds],
                tlp: document.getElementById("ioc-tlp").value,
                actor: getActorName(),
            })
        });
        const data = await res.json();
        if (data.success) {
            showToast(`Saved ${data.created_ioc_ids.length} IOC(s). View them in the IOC Library.`, "success");
            closeSaveAsIocModal();
        } else {
            showToast("Save as IOC failed: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

// ==========================================
// EXPORT TO REPORT
// ==========================================

async function rerunYaraScan() {
    const stagingDir = currentState.active_investigation_id;
    if (!stagingDir) {
        showToast("No active investigation to re-scan.", "warning");
        return;
    }
    try {
        const res = await fetch("/api/investigation/rerun-yara", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ staging_dir: stagingDir }),
        });
        const data = await readJsonSafe(res);
        if (responseSucceeded(res, data)) {
            showToast("YARA re-scan started -- check the live log and Findings.", "success");
        } else {
            showToast(data.error || "Could not start YARA re-scan.", "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

function openExportModal() {
    document.getElementById("export-modal-count").textContent =
        selectedFindingIds.size > 0 ? `${selectedFindingIds.size} finding(s) selected.` : "No selection -- exporting all visible findings.";
    document.getElementById("export-modal-overlay").classList.add("open");
}
function closeExportModal() {
    document.getElementById("export-modal-overlay").classList.remove("open");
}
async function submitExportReport() {
    const format = document.getElementById("export-format").value;
    const ids = selectedFindingIds.size > 0
        ? [...selectedFindingIds]
        : getFilteredFindings().map(f => f.finding_id);
    if (ids.length === 0) {
        showToast("No findings available to export.", "error");
        return;
    }
    try {
        const res = await fetch("/api/findings/export", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                finding_ids: ids,
                format,
                template: document.getElementById("export-template").value,
                redact_pii: document.getElementById("export-redact-pii").checked,
                include_chain_of_custody: document.getElementById("export-chain-of-custody").checked,
            })
        });
        if (!res.ok) {
            const data = await res.json().catch(() => ({}));
            showToast("Export failed: " + (data.error || "unknown error"), "error");
            return;
        }
        const blob = await res.blob();
        const ext = format === "csv" ? "csv" : (format === "json" ? "json" : "md");
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `findings_report.${ext}`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        closeExportModal();
    } catch (e) {
        showToast("Export request failed.", "error");
    }
}

// ==========================================
// BULK TAG
// ==========================================

function openBulkTagModal() {
    document.getElementById("bulk-tag-modal-overlay").classList.add("open");
}
function closeBulkTagModal() {
    document.getElementById("bulk-tag-modal-overlay").classList.remove("open");
}
async function submitBulkTag() {
    const raw = document.getElementById("bulk-tag-input").value;
    const tags = raw.split(",").map(t => t.trim()).filter(Boolean);
    if (tags.length === 0) { showToast("Enter at least one tag.", "warning"); return; }
    try {
        const res = await fetch("/api/findings/bulk-tag", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ finding_ids: [...selectedFindingIds], add_tags: tags })
        });
        const data = await res.json();
        if (data.success) {
            showToast(`Tagged ${data.count} finding(s).`, "success");
            document.getElementById("bulk-tag-input").value = "";
            closeBulkTagModal();
            fetchFindings();
        } else {
            showToast("Tagging failed: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

// ==========================================
// FINDING DETAIL DRAWER
// ==========================================

function findFindingById(findingId) {
    return (currentState.findings || []).find(f => f.finding_id === findingId);
}

async function openFindingDrawer(findingId) {
    const f = findFindingById(findingId);
    if (!f) return;
    // Switching directly from one finding's drawer to another (new card
    // click, cluster extra row, j/k+Enter) never goes through
    // closeFindingDrawer(), so release the previous finding's lock here.
    if (currentDrawerFindingId && currentDrawerFindingId !== findingId) {
        // Stop the old heartbeat and enrichment poller first so they can't update the new drawer.
        if (drawerLockInterval) { clearInterval(drawerLockInterval); drawerLockInterval = null; }
        if (enrichPollInterval) { clearInterval(enrichPollInterval); enrichPollInterval = null; }
        if (!isViewerRole()) {
            fetch(`/api/findings/${encodeURIComponent(currentDrawerFindingId)}/lock`, { method: "DELETE" }).catch(() => {});
        }
    }
    currentDrawerFindingId = findingId;

    const restoreBtn = document.getElementById("btn-fd-restore");
    if (restoreBtn) {
        restoreBtn.style.display = (f.status === "dismissed" || f.status === "false_positive") ? "inline-flex" : "none";
    }

    document.getElementById("fd-title").textContent = f.anomaly_type || "Finding";
    const fdSubtitle = document.getElementById("fd-subtitle");
    fdSubtitle.textContent = `${f.agent_label || f.agent_id} · ${f.finding_id}`;
    fdSubtitle.title = (f.agent_label && f.agent_label !== f.agent_id) ? `Agent ID: ${f.agent_id}` : "";
    document.getElementById("fd-justification").textContent = f.justification || "";
    document.getElementById("fd-recommended").textContent = f.recommended_action || "(none provided)";
    document.getElementById("fd-confidence-slider").value = Math.round(confidenceOf(f));
    document.getElementById("fd-confidence-value").textContent = Math.round(confidenceOf(f));
    document.getElementById("fd-tags-input").value = (f.tags || []).join(", ");
    document.getElementById("fd-assignee-input").value = f.assigned_to || "";
    document.getElementById("fd-enrich-group").style.display = f.source === "agent" ? "block" : "none";

    const faGroup = document.getElementById("fd-file-analysis-group");
    const faContainer = document.getElementById("fd-file-analysis-prompt");
    if (faGroup && faContainer) {
        if (!isViewerRole() && f.file_analysis_prompt && f.file_analysis_prompt.eligible) {
            faGroup.style.display = "block";
            faContainer.innerHTML = "";
            const el = buildFindingFileAnalysisPrompt(f);
            if (el) faContainer.appendChild(el);
        } else {
            faGroup.style.display = "none";
            faContainer.innerHTML = "";
        }
    }

    const badges = document.getElementById("fd-badges");
    badges.innerHTML = "";
    [["Severity", f.severity], ["Status", f.status], ["Source", f.source]].forEach(([label, val]) => {
        const b = document.createElement("span");
        b.className = "fd-badge";
        b.textContent = `${label}: ${val || "n/a"}`;
        badges.appendChild(b);
    });

    await ensureMitreLookup();
    if (currentDrawerFindingId !== findingId) return;
    const mitreSelect = document.getElementById("fd-mitre-select");
    mitreSelect.innerHTML = "";
    (mitreLookupCache || []).forEach(t => {
        const opt = document.createElement("option");
        opt.value = t.id;
        opt.textContent = `${t.id} -- ${t.name}`;
        if ((f.mitre_techniques || []).includes(t.id)) opt.selected = true;
        mitreSelect.appendChild(opt);
    });

    const pivotGroup = document.getElementById("fd-pivot-group");
    const pivotValue = f.filepath;
    if (pivotValue) {
        pivotGroup.style.display = "block";
        loadPivotLinks(pivotValue, findingId);
    } else {
        pivotGroup.style.display = "none";
    }

    document.getElementById("fd-enrich-status").textContent = "";
    document.getElementById("fd-timeline-context").textContent = "";

    loadFindingComments(findingId);
    loadFindingAuditLog(findingId);
    loadEnrichmentHistory(findingId);
    if (!isViewerRole()) {
        acquireFindingLock(findingId);
    } else {
        const banner = document.getElementById("fd-lock-banner");
        if (banner) banner.style.display = "none";
    }

    document.getElementById("finding-drawer-overlay").classList.add("open");
    document.getElementById("finding-drawer").classList.add("open");

    if (drawerLockInterval) clearInterval(drawerLockInterval);
    if (!isViewerRole()) {
        drawerLockInterval = setInterval(() => acquireFindingLock(findingId), 15000);
    }
}

function closeFindingDrawer() {
    document.getElementById("finding-drawer-overlay").classList.remove("open");
    document.getElementById("finding-drawer").classList.remove("open");
    if (drawerLockInterval) { clearInterval(drawerLockInterval); drawerLockInterval = null; }
    if (enrichPollInterval) { clearInterval(enrichPollInterval); enrichPollInterval = null; }
    if (currentDrawerFindingId && !isViewerRole()) {
        fetch(`/api/findings/${encodeURIComponent(currentDrawerFindingId)}/lock`, { method: "DELETE" }).catch(() => {});
    }
    currentDrawerFindingId = null;
}

// Drag-to-resize for every right-docked `.drawer` on the site (finding
// detail drawer, the Topology node inspector, ...) -- grab the handle on its
// left edge and drag, like resizing a docked Windows panel. Each drawer's
// width is remembered independently (keyed by its id) across visits. Wires
// up every `.drawer-resize-handle` found on the page, so adding the handle
// markup to a new drawer is all a future one needs to get this for free.
(function initDrawerResize() {
    const MIN_WIDTH = 380;
    const MAX_WIDTH = () => Math.round(window.innerWidth * 0.94);

    function applyWidth(drawer, px) {
        drawer.style.width = `${px}px`;
    }

    function wireHandle(handle) {
        const drawer = handle.closest(".drawer");
        if (!drawer || !drawer.id) return;
        const storageKey = `iai_drawer_width_${drawer.id}`;

        let saved = null;
        try { saved = parseInt(localStorage.getItem(storageKey), 10); } catch (e) {}
        if (saved && !isNaN(saved)) applyWidth(drawer, Math.min(MAX_WIDTH(), Math.max(MIN_WIDTH, saved)));

        let dragging = false;

        handle.addEventListener("mousedown", (e) => {
            dragging = true;
            handle.classList.add("dragging");
            document.body.style.cursor = "ew-resize";
            document.body.style.userSelect = "none";
            e.preventDefault();
        });

        document.addEventListener("mousemove", (e) => {
            if (!dragging) return;
            // The drawer is docked to the right edge, so its width is the
            // distance from the mouse to the right edge of the viewport.
            const width = Math.min(MAX_WIDTH(), Math.max(MIN_WIDTH, window.innerWidth - e.clientX));
            applyWidth(drawer, width);
        });

        document.addEventListener("mouseup", () => {
            if (!dragging) return;
            dragging = false;
            handle.classList.remove("dragging");
            document.body.style.cursor = "";
            document.body.style.userSelect = "";
            const currentWidth = drawer.getBoundingClientRect().width;
            try { localStorage.setItem(storageKey, String(Math.round(currentWidth))); } catch (e) {}
        });

        // Keyboard access: Left/Right arrows while the handle has focus.
        handle.setAttribute("tabindex", "0");
        handle.setAttribute("role", "separator");
        handle.setAttribute("aria-label", "Resize panel");
        handle.addEventListener("keydown", (e) => {
            const current = drawer.getBoundingClientRect().width;
            if (e.key === "ArrowLeft") { applyWidth(drawer, Math.min(MAX_WIDTH(), current + 20)); e.preventDefault(); }
            else if (e.key === "ArrowRight") { applyWidth(drawer, Math.max(MIN_WIDTH, current - 20)); e.preventDefault(); }
            else return;
            try { localStorage.setItem(storageKey, String(Math.round(drawer.getBoundingClientRect().width))); } catch (err) {}
        });
    }

    document.addEventListener("DOMContentLoaded", () => {
        document.querySelectorAll(".drawer-resize-handle").forEach(wireHandle);
    });
})();

async function acquireFindingLock(findingId) {
    if (isViewerRole()) return;
    try {
        const res = await fetch(`/api/findings/${encodeURIComponent(findingId)}/lock`, {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ actor: getActorName() })
        });
        if (currentDrawerFindingId !== findingId) return;
        const banner = document.getElementById("fd-lock-banner");
        if (res.status === 409) {
            const data = await res.json();
            if (currentDrawerFindingId !== findingId) return;
            banner.style.display = "block";
            banner.textContent = `${data.locked_by} is also viewing this finding right now.`;
        } else {
            banner.style.display = "none";
        }
    } catch (e) { /* best-effort presence indicator */ }
}

async function ensureMitreLookup() {
    if (mitreLookupCache) return;
    try {
        const res = await fetch("/api/findings/mitre-lookup");
        const data = await res.json();
        mitreLookupCache = data.techniques || [];
    } catch (e) {
        mitreLookupCache = [];
    }
}

async function loadPivotLinks(value, findingId) {
    const container = document.getElementById("fd-pivot-links");
    container.innerHTML = "Loading...";
    try {
        const res = await fetch(`/api/findings/pivot?value=${encodeURIComponent(value)}`);
        const data = await res.json();
        if (findingId && currentDrawerFindingId !== findingId) return;
        container.innerHTML = "";
        (data.links || []).forEach(link => {
            let safeUrl = null;
            if (link.url) {
                try {
                    const parsed = new URL(link.url, window.location.origin);
                    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
                        safeUrl = parsed.href;
                    }
                } catch (e) {
                    safeUrl = null;
                }
            }
            const a = document.createElement(safeUrl ? "a" : "span");
            a.className = "pivot-link" + (safeUrl ? "" : " pivot-link-disabled");
            a.textContent = link.label;
            if (safeUrl) { a.href = safeUrl; a.target = "_blank"; a.rel = "noopener noreferrer"; }
            if (link.note) a.title = link.note;
            container.appendChild(a);
        });
    } catch (e) {
        if (findingId && currentDrawerFindingId !== findingId) return;
        container.textContent = "Could not load pivot links.";
    }
}

async function onConfidenceSlide(value) {
    document.getElementById("fd-confidence-value").textContent = value;
    if (isViewerRole() || !currentDrawerFindingId) return;
    const findingId = currentDrawerFindingId;
    clearTimeout(window._confidenceDebounce);
    window._confidenceDebounce = setTimeout(async () => {
        try {
            const res = await fetch("/api/findings/confidence", {
                method: "POST", headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ finding_id: findingId, confidence: parseFloat(value) })
            });
            const data = await readJsonSafe(res);
            if (!responseSucceeded(res, data)) {
                showToast(data.error || "Could not update confidence.", "error");
                return;
            }
            fetchFindings();
        } catch (e) {
            showToast("Could not reach the server to update confidence.", "error");
        }
    }, 400);
}

async function applyTagsFromDrawer() {
    if (!currentDrawerFindingId) return;
    const tags = document.getElementById("fd-tags-input").value.split(",").map(t => t.trim()).filter(Boolean);
    try {
        const res = await fetch("/api/findings/tag", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ finding_id: currentDrawerFindingId, tags })
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not update tags: " + (data.error || "unknown error"), "error");
            return;
        }
        showToast("Tags updated.", "success");
        fetchFindings();
    } catch (e) {
        console.error("Update tags error:", e);
        showToast("Could not reach the server to update tags.", "error");
    }
}

async function applyMitreFromDrawer() {
    if (!currentDrawerFindingId) return;
    const selected = [...document.getElementById("fd-mitre-select").selectedOptions].map(o => o.value);
    try {
        const res = await fetch("/api/findings/mitre", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ finding_id: currentDrawerFindingId, mitre_techniques: selected })
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not update MITRE techniques: " + (data.error || "unknown error"), "error");
            return;
        }
        showToast("MITRE techniques updated.", "success");
        fetchFindings();
    } catch (e) {
        console.error("Update MITRE error:", e);
        showToast("Could not reach the server to update MITRE techniques.", "error");
    }
}

async function applyAssignmentFromDrawer() {
    if (!currentDrawerFindingId) return;
    const assignedTo = document.getElementById("fd-assignee-input").value.trim();
    try {
        const res = await fetch("/api/findings/assign", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ finding_id: currentDrawerFindingId, assigned_to: assignedTo, actor: getActorName() })
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not update assignment: " + (data.error || "unknown error"), "error");
            return;
        }
        showToast(assignedTo ? `Assigned to ${assignedTo}.` : "Assignment cleared.", "success");
        fetchFindings();
    } catch (e) {
        console.error("Update assignment error:", e);
        showToast("Could not reach the server to update the assignment.", "error");
    }
}

async function restoreFromDrawer() {
    if (isViewerRole() || !currentDrawerFindingId) return;
    try {
        const res = await fetch("/api/findings/restore", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ finding_id: currentDrawerFindingId, actor: getActorName() })
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not restore finding: " + (data.error || "unknown error"), "error");
            return;
        }
        showToast("Finding restored to New.", "success");
        closeFindingDrawer();
        fetchFindings();
    } catch (e) {
        console.error("Restore finding error:", e);
        showToast("Could not reach the server to restore the finding.", "error");
    }
}

async function dismissFromDrawer(status) {
    if (!currentDrawerFindingId) return;
    const reason = window.prompt(`Reason for marking this finding as "${status}":`, "");
    if (reason === null) return;
    try {
        const res = await fetch("/api/findings/dismiss", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ finding_id: currentDrawerFindingId, status, reason, actor: getActorName() })
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not update finding: " + (data.error || "unknown error"), "error");
            return;
        }
        showToast("Finding updated.", "success");
        closeFindingDrawer();
        fetchFindings();
    } catch (e) {
        console.error("Dismiss finding error:", e);
        showToast("Could not reach the server to update the finding.", "error");
    }
}

async function deletePermanentlyFromDrawer() {
    if (!currentDrawerFindingId) return;
    const reason = window.prompt("Optional: why are you permanently deleting this finding? (kept in the audit log)", "");
    if (reason === null) return; // cancelled the prompt
    const ok = await showConfirm(
        "This finding will be PERMANENTLY deleted -- gone forever, not just hidden. It will not appear under " +
        '"Show dismissed" or any other filter, and there is no restore option. This cannot be undone.',
        { title: "Permanently delete this finding?", confirmLabel: "Delete Forever", tone: "danger" }
    );
    if (!ok) return;
    try {
        const res = await fetch("/api/findings/delete", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ finding_id: currentDrawerFindingId, reason, actor: getActorName() })
        });
        const data = await res.json();
        if (data.success) {
            showToast("Finding permanently deleted.", "warning");
            closeFindingDrawer();
            fetchFindings();
        } else {
            showToast("Delete failed: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        showToast("Delete request failed.", "error");
    }
}

async function loadTimelineContext() {
    if (!currentDrawerFindingId) return;
    const findingId = currentDrawerFindingId;
    const container = document.getElementById("fd-timeline-context");
    container.textContent = "Loading...";
    try {
        const res = await fetch(`/api/findings/${encodeURIComponent(findingId)}/timeline-context`);
        const data = await res.json();
        if (currentDrawerFindingId !== findingId) return;
        if (!data.available) {
            container.textContent = data.note || "No timeline context available for this finding.";
            return;
        }
        container.textContent = `Created: ${data.created_utc} · Modified: ${data.modified_utc} · Accessed: ${data.accessed_utc}`;
        container.title = data.note || "";
    } catch (e) {
        if (currentDrawerFindingId !== findingId) return;
        container.textContent = "Could not load timeline context.";
    }
}

async function loadFindingComments(findingId) {
    const container = document.getElementById("fd-comments-list");
    container.textContent = "Loading...";
    try {
        const res = await fetch(`/api/findings/${encodeURIComponent(findingId)}/comments`);
        const data = await res.json();
        if (currentDrawerFindingId !== findingId) return;
        container.innerHTML = "";
        if (!data.comments || data.comments.length === 0) {
            container.textContent = "No comments yet.";
            return;
        }
        data.comments.forEach(c => {
            const row = document.createElement("div");
            row.className = "fd-comment";
            const meta = document.createElement("div");
            meta.className = "fd-comment-meta";
            meta.textContent = `${c.author} · ${c.created_at}`;
            const body = document.createElement("div");
            body.textContent = c.body;
            row.appendChild(meta);
            row.appendChild(body);
            container.appendChild(row);
        });
    } catch (e) {
        if (currentDrawerFindingId !== findingId) return;
        container.textContent = "Could not load comments.";
    }
}

async function submitFindingComment() {
    if (!currentDrawerFindingId) return;
    const input = document.getElementById("fd-comment-input");
    const body = input.value.trim();
    if (!body) return;
    const findingId = currentDrawerFindingId;
    try {
        const res = await fetch(`/api/findings/${encodeURIComponent(findingId)}/comments`, {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ body, author: getActorName() })
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast("Could not post comment: " + (data.error || "unknown error"), "error");
            return;
        }
        input.value = "";
        if (currentDrawerFindingId === findingId) loadFindingComments(findingId);
    } catch (e) {
        console.error("Post comment error:", e);
        showToast("Could not reach the server to post the comment.", "error");
    }
}

async function loadFindingAuditLog(findingId) {
    const container = document.getElementById("fd-audit-log");
    container.textContent = "Loading...";
    try {
        const res = await fetch(`/api/findings/${encodeURIComponent(findingId)}/audit-log`);
        const data = await res.json();
        if (currentDrawerFindingId !== findingId) return;
        container.innerHTML = "";
        if (!data.entries || data.entries.length === 0) {
            container.textContent = "No audit history yet.";
            return;
        }
        data.entries.forEach(e => {
            const row = document.createElement("div");
            row.className = "fd-audit-entry";
            row.textContent = `${e.timestamp} — ${e.actor} ${e.action}${e.reason ? ": " + e.reason : ""}`;
            container.appendChild(row);
        });
    } catch (e) {
        if (currentDrawerFindingId !== findingId) return;
        container.textContent = "Could not load audit log.";
    }
}

async function enrichFinding(action) {
    if (!currentDrawerFindingId) return;
    const findingId = currentDrawerFindingId;
    const statusEl = document.getElementById("fd-enrich-status");
    try {
        const res = await fetch(`/api/findings/${encodeURIComponent(findingId)}/enrich`, {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ action })
        });
        const data = await res.json();
        if (currentDrawerFindingId !== findingId) return;
        if (!data.success) {
            if (statusEl) statusEl.textContent = "Could not start enrichment: " + (data.error || "unknown error");
            return;
        }
        if (statusEl) statusEl.textContent = "Deep analysis running...";
        showToast("Agent enrichment started.", "info");
        if (enrichPollInterval) clearInterval(enrichPollInterval);
        enrichPollInterval = setInterval(() => pollEnrichmentJob(data.job_id, findingId), 2000);
    } catch (e) {
        if (currentDrawerFindingId !== findingId) return;
        if (statusEl) statusEl.textContent = "Enrichment request failed.";
    }
}

async function pollEnrichmentJob(jobId, findingId) {
    if (currentDrawerFindingId !== findingId) {
        clearInterval(enrichPollInterval);
        enrichPollInterval = null;
        return;
    }
    const statusEl = document.getElementById("fd-enrich-status");
    try {
        const res = await fetch(`/api/enrichment-jobs/${encodeURIComponent(jobId)}`);
        const data = await res.json();
        if (currentDrawerFindingId !== findingId) return;
        if (data.status === "queued" || data.status === "running") {
            if (statusEl) statusEl.textContent = `Deep analysis ${data.status}...`;
            return;
        }
        clearInterval(enrichPollInterval);
        enrichPollInterval = null;
        if (data.status === "succeeded") {
            if (statusEl) statusEl.textContent = `Completed: ${data.result_summary || "no summary"}`;
            showToast("Deep analysis completed.", "success");
            fetchFindings();
            loadEnrichmentHistory(findingId);
        } else {
            if (statusEl) statusEl.textContent = `Failed: ${data.error || "unknown error"}`;
            showToast("Deep analysis failed.", "error");
        }
    } catch (e) {
        clearInterval(enrichPollInterval);
        enrichPollInterval = null;
        if (currentDrawerFindingId !== findingId) return;
        if (statusEl) statusEl.textContent = "Lost track of enrichment job status.";
    }
}

async function loadEnrichmentHistory(findingId) {
    const container = document.getElementById("fd-enrich-history");
    try {
        const res = await fetch(`/api/findings/${encodeURIComponent(findingId)}/enrichment-jobs`);
        const data = await res.json();
        if (currentDrawerFindingId !== findingId) return;
        container.innerHTML = "";
        (data.jobs || []).forEach(j => {
            const row = document.createElement("div");
            row.className = "fd-enrich-job";
            row.textContent = `${j.submitted_at} · ${j.action} → ${j.status}${j.result_summary ? ": " + j.result_summary : ""}`;
            container.appendChild(row);
        });
    } catch (e) { /* non-critical */ }
}

// ==========================================
// IOC LIBRARY PAGE
// ==========================================

async function fetchIocs() {
    try {
        const res = await fetch("/api/iocs");
        const data = await res.json();
        renderIocs(data.iocs || []);
    } catch (e) {
        console.error("Fetch IOCs error:", e);
    }
}

function renderIocs(iocs) {
    const body = document.getElementById("ioc-table-body");
    const empty = document.getElementById("ioc-empty-state");
    if (!body) return;
    body.innerHTML = "";
    if (empty) empty.style.display = iocs.length === 0 ? "block" : "none";
    iocs.forEach(ioc => {
        const tr = document.createElement("tr");
        [ioc.ioc_type, ioc.value, ioc.tlp, ioc.source_finding_id || "-", ioc.added_by, ioc.added_at].forEach(val => {
            const td = document.createElement("td");
            td.textContent = val;
            tr.appendChild(td);
        });
        const actionsTd = document.createElement("td");
        if (!isViewerRole()) {
            const delBtn = document.createElement("button");
            delBtn.className = "btn btn-ghost btn-sm";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {
                try {
                    const res = await fetch(`/api/iocs/${encodeURIComponent(ioc.ioc_id)}`, { method: "DELETE" });
                    const data = await readJsonSafe(res);
                    if (!responseSucceeded(res, data)) {
                        showToast(data.error || "Could not delete IOC.", "error");
                        return;
                    }
                    fetchIocs();
                } catch (e) {
                    showToast("Could not delete IOC.", "error");
                }
            });
            actionsTd.appendChild(delBtn);
        }
        tr.appendChild(actionsTd);
        body.appendChild(tr);
    });
}

async function exportIocs(format) {
    try {
        const res = await fetch(`/api/iocs/export?format=${encodeURIComponent(format)}`);
        if (!res.ok) {
            const data = await readJsonSafe(res);
            showToast(data.error || "No IOCs to export", "error");
            return;
        }
        const blob = await res.blob();
        const disp = res.headers.get("Content-Disposition") || "";
        const match = disp.match(/filename="?([^";]+)"?/i);
        const fallbackExt = format === "csv" ? "csv" : "json";
        const filename = match ? match[1] : `iai_iocs_${format}.${fallbackExt}`;
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
    } catch (e) {
        showToast("IOC export request failed.", "error");
    }
}

// ==========================================
// REPORT EXPORT
// ==========================================

function downloadActiveReport() {
    if (!currentState.active_investigation_id) return;
    window.location.href = `/api/investigation/report?staging_dir=${encodeURIComponent(currentState.active_investigation_id)}`;
}

function downloadAiSummaryReport(format) {
    if (!currentState.active_investigation_id) return;
    showToast("Generating AI-prettified summary -- this calls the LLM and may take a moment...", "info");
    window.location.href = `/api/investigation/report/ai-summary?format=${encodeURIComponent(format)}`;
}

// ==========================================
// SYSTEM MANAGEMENT
// ==========================================

document.addEventListener("DOMContentLoaded", () => {
    if (document.getElementById("server-status-cards")) {
        loadServerOverview();
        setInterval(loadServerOverview, 5000);
    }
    if (document.getElementById("mgmt-logs-viewer")) {
        loadMgmtLogs();
        setInterval(() => { if (mgmtLogsAutoRefresh) loadMgmtLogs(); }, 3000);
    }
    if (document.getElementById("mgmt-pending-users-badge")) {
        refreshPendingUsersBadge();
    }
    if (document.getElementById("mgmt-missing-symbols-badge")) {
        refreshMissingSymbolsBadge();
    }
    if (document.getElementById("vol-symbol-dropzone")) {
        initVolSymbolsDropzone();
        loadVolSymbols();
    }
    if (document.getElementById("mgmt-vol-timeout-seconds")) {
        loadVolatilitySettings();
    }
    if (document.getElementById("exclusions-table-body")) fetchExclusions();
    if (document.getElementById("yara-packs-table-body")) fetchYaraPacks();
    if (document.getElementById("yara-table-body")) fetchYaraRules();
    if (document.getElementById("sigma-table-body")) fetchSigmaRules();
    if (document.getElementById("mgmt-iocs-table-body")) fetchMgmtIocs();
    if (document.getElementById("baselines-sections-container")) fetchBaselineHashes();
    if (document.getElementById("llm-provider-label")) fetchLlmConfig();
    if (document.getElementById("mgmt-ghidra-panel")) fetchGhidraConfig();
    if (document.getElementById("retention-summary-cards")) { fetchRetentionSummary(); fetchRetentionPolicies(); }
    if (document.getElementById("users-table-body")) { fetchUsers(); fetchGlobalAuditLog(); }
});

let mgmtLogsAutoRefresh = true;
let mgmtMaintenanceEnabled = false;

function formatUptime(sec) {
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    const parts = [];
    if (d) parts.push(`${d}d`);
    if (h || d) parts.push(`${h}h`);
    parts.push(`${m}m`);
    parts.push(`${s}s`);
    return parts.join(" ");
}

async function refreshPendingUsersBadge() {
    try {
        const res = await fetch("/api/management/server-status");
        if (!res.ok) return;
        const data = await res.json();
        const badge = document.getElementById("mgmt-pending-users-badge");
        if (badge && data.users) {
            badge.textContent = String(data.users.pending || 0);
            badge.style.display = data.users.pending > 0 ? "inline-block" : "none";
        }
    } catch (e) {}
}

async function loadUploadLimits() {
    const fEl = document.getElementById("mgmt-max-zip-files");
    const gEl = document.getElementById("mgmt-max-zip-gb");
    if (fEl && gEl) {
        try {
            const res = await fetch("/api/management/upload-limits");
            if (res.ok) {
                const d = await res.json();
                fEl.value = String(d.max_host_zip_files ?? 0);
                gEl.value = String(d.max_host_zip_gb ?? 0);
            }
        } catch (e) {}
    }
    const uncEl = document.getElementById("mgmt-unc-allowlist");
    if (uncEl) {
        try {
            const res = await fetch("/api/management/unc-allowlist");
            if (res.ok) {
                const d = await res.json();
                uncEl.value = (d.allowed_unc_roots || []).join("\n");
            }
        } catch (e) {}
    }
    if (document.getElementById("rt-yara_scan_timeout_seconds")) {
        loadRuntimeTimeouts();
    }
}

const RUNTIME_TIMEOUT_KEYS = [
    "yara_scan_timeout_seconds", "authenticode_timeout_seconds", "autoruns_timeout_seconds",
    "ez_tool_parse_timeout_seconds", "regripper_timeout_seconds", "ram_acquisition_timeout_seconds",
    "collector_overall_timeout_seconds",
];

async function loadRuntimeTimeouts() {
    try {
        const res = await fetch("/api/management/runtime-timeouts");
        if (!res.ok) return;
        const d = await res.json();
        for (const key of RUNTIME_TIMEOUT_KEYS) {
            const el = document.getElementById(`rt-${key}`);
            if (el && d.timeouts && d.timeouts[key] !== undefined) el.value = String(d.timeouts[key]);
        }
    } catch (e) {}
}

async function saveRuntimeTimeouts() {
    const timeouts = {};
    for (const key of RUNTIME_TIMEOUT_KEYS) {
        const el = document.getElementById(`rt-${key}`);
        if (el) timeouts[key] = parseInt(el.value, 10) || 1;
    }
    try {
        const res = await fetch("/api/management/runtime-timeouts", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ timeouts }),
        });
        const data = await readJsonSafe(res);
        if (responseSucceeded(res, data)) {
            showToast("Runtime timeouts saved.", "success");
        } else {
            showToast(data.error || "Failed to save runtime timeouts.", "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

async function saveUncAllowlist() {
    const uncEl = document.getElementById("mgmt-unc-allowlist");
    if (!uncEl) return;
    try {
        const res = await fetch("/api/management/unc-allowlist", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ allowed_unc_roots: uncEl.value.split("\n") }),
        });
        const data = await readJsonSafe(res);
        if (responseSucceeded(res, data)) {
            showToast("Allowed network shares saved.", "success");
        } else {
            showToast(data.error || "Failed to save allowed network shares.", "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

async function saveUploadLimits() {
    const fEl = document.getElementById("mgmt-max-zip-files");
    const gEl = document.getElementById("mgmt-max-zip-gb");
    if (!fEl || !gEl) return;
    try {
        const res = await fetch("/api/management/upload-limits", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                max_host_zip_files: parseInt(fEl.value, 10) || 0,
                max_host_zip_gb: parseFloat(gEl.value) || 0,
            }),
        });
        const data = await readJsonSafe(res);
        if (responseSucceeded(res, data)) {
            showToast("Upload & archive limits saved.", "success");
        } else {
            showToast(data.error || "Failed to save limits.", "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

async function loadVolatilitySettings() {
    const tEl = document.getElementById("mgmt-vol-timeout-seconds");
    if (!tEl) return;
    try {
        const res = await fetch("/api/management/volatility-settings");
        if (!res.ok) return;
        const d = await res.json();
        tEl.value = String(d.volatility_timeout_seconds ?? 300);
    } catch (e) {}
}

async function saveVolatilitySettings() {
    const tEl = document.getElementById("mgmt-vol-timeout-seconds");
    if (!tEl) return;
    try {
        const res = await fetch("/api/management/volatility-settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ volatility_timeout_seconds: parseInt(tEl.value, 10) || 300 }),
        });
        const data = await readJsonSafe(res);
        if (responseSucceeded(res, data)) {
            showToast("Volatility settings saved.", "success");
        } else {
            showToast(data.error || "Failed to save Volatility settings.", "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

async function loadServerOverview() {
    loadUploadLimits();
    const cardsEl = document.getElementById("server-status-cards");
    const detailsEl = document.getElementById("server-status-details");
    if (!cardsEl) return;
    try {
        const res = await fetch("/api/management/server-status");
        if (!res.ok) return;
        const d = await res.json();
        mgmtMaintenanceEnabled = !!d.maintenance_mode;

        const maintBtn = document.getElementById("btn-toggle-maintenance");
        if (maintBtn) {
            maintBtn.textContent = mgmtMaintenanceEnabled ? "Disable Maintenance Mode (Active)" : "Enable Maintenance Mode";
            maintBtn.className = mgmtMaintenanceEnabled ? "btn btn-danger btn-sm" : "btn btn-outline btn-sm";
        }

        const badge = document.getElementById("mgmt-pending-users-badge");
        if (badge && d.users) {
            badge.textContent = String(d.users.pending || 0);
            badge.style.display = d.users.pending > 0 ? "inline-block" : "none";
        }

        const cards = [
            { label: "Server Status", value: mgmtMaintenanceEnabled ? "MAINTENANCE" : "ONLINE", sub: `Uptime: ${formatUptime(d.uptime_seconds)} · PID ${d.pid}` },
            { label: "Pipeline State", value: d.pipeline_status || "IDLE", sub: `${d.execution_mode} · ${d.investigations_count} case(s) · ${d.pending_hitl} HITL` },
            { label: "User Access", value: `${d.users.approved} active`, sub: `${d.users.pending} pending · ${d.users.disabled} disabled` },
            { label: "System RAM", value: `${d.memory.percent}%`, sub: d.memory.total_bytes ? `${humanBytes(d.memory.used_bytes)} / ${humanBytes(d.memory.total_bytes)}` : "Unavailable" },
            { label: "Disk Usage", value: `${d.storage.disk_percent}%`, sub: `${humanBytes(d.storage.disk_free_bytes)} free · DB ${humanBytes(d.storage.db_bytes)}` },
            { label: "LLM Provider", value: d.llm.api_key_set ? "Configured" : "Needs API Key", sub: `${d.llm.provider_label} (${d.llm.model_name || "n/a"})` },
        ];

        cardsEl.innerHTML = "";
        cards.forEach(c => {
            const card = document.createElement("div");
            card.className = "panel";
            card.style.margin = "0";
            card.style.padding = "var(--sp-3)";
            const lbl = document.createElement("div");
            lbl.className = "form-hint";
            lbl.textContent = c.label;
            const val = document.createElement("div");
            val.style.fontSize = "1.25rem";
            val.style.fontWeight = "700";
            val.style.margin = "0.2rem 0";
            val.textContent = c.value;
            const sub = document.createElement("div");
            sub.className = "form-hint";
            sub.textContent = c.sub;
            card.appendChild(lbl);
            card.appendChild(val);
            card.appendChild(sub);
            cardsEl.appendChild(card);
        });

        if (detailsEl) {
            detailsEl.textContent = `IAI ${d.version} · Python ${d.python_version} · ${d.platform} · ${d.active_threads} threads · ${d.storage.uploads_count} temp upload(s) (${humanBytes(d.storage.uploads_bytes)}) · ${d.log_entries_count} buffered log entries`;
        }
    } catch (e) {
        console.error("Load server overview error:", e);
    }
}

async function toggleMaintenanceMode() {
    const nextState = !mgmtMaintenanceEnabled;
    try {
        const res = await fetch("/api/management/operations/maintenance", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ enabled: nextState }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) {
            showToast(data.error || "Failed to update maintenance mode.", "error");
            return;
        }
        showToast(nextState ? "Maintenance mode enabled." : "Maintenance mode disabled.", "warning");
        loadServerOverview();
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

async function forceResetPipeline() {
    const ok = await showConfirm("Force-reset the investigation pipeline back to IDLE?", {
        title: "Force Reset Pipeline",
        confirmLabel: "Reset to IDLE",
        tone: "danger",
    });
    if (!ok) return;
    try {
        const res = await fetch("/api/management/operations/reset-pipeline", { method: "POST" });
        const data = await res.json();
        if (!res.ok || !data.success) {
            showToast(data.error || "Failed to reset pipeline.", "error");
            return;
        }
        showToast("Pipeline reset to IDLE.", "success");
        loadServerOverview();
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

async function clearTempUploads() {
    try {
        const res = await fetch("/api/management/operations/clear-uploads", { method: "POST" });
        const data = await res.json();
        if (!res.ok || !data.success) {
            showToast(data.error || "Failed to clear uploads.", "error");
            return;
        }
        showToast(`Cleared ${data.removed} temporary upload item(s).`, "success");
        loadServerOverview();
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

function toggleMgmtLogsAutoRefresh() {
    mgmtLogsAutoRefresh = !mgmtLogsAutoRefresh;
    const btn = document.getElementById("btn-logs-autorefresh");
    if (btn) btn.textContent = mgmtLogsAutoRefresh ? "Auto-refresh: ON" : "Auto-refresh: OFF";
}

async function loadMgmtLogs() {
    const viewer = document.getElementById("mgmt-logs-viewer");
    if (!viewer) return;
    const level = (document.getElementById("mgmt-logs-level") || {}).value || "";
    const sourceEl = document.getElementById("mgmt-logs-source");
    const source = sourceEl ? sourceEl.value : "";
    const q = (document.getElementById("mgmt-logs-search") || {}).value || "";
    const params = new URLSearchParams();
    if (level) params.set("level", level);
    if (source) params.set("source", source);
    if (q) params.set("q", q);
    try {
        const res = await fetch(`/api/management/logs?${params.toString()}`);
        if (!res.ok) return;
        const data = await res.json();
        if (sourceEl && Array.isArray(data.sources)) {
            const current = sourceEl.value;
            const existing = new Set([...sourceEl.options].map(o => o.value));
            data.sources.forEach(s => {
                if (!existing.has(s)) {
                    const opt = document.createElement("option");
                    opt.value = s;
                    opt.textContent = s;
                    sourceEl.appendChild(opt);
                }
            });
            sourceEl.value = current;
        }
        const countEl = document.getElementById("mgmt-logs-count");
        if (countEl) {
            countEl.textContent = `Showing ${(data.logs || []).length} of ${data.filtered_total || 0} matching entries (${data.total || 0} total in buffer).`;
        }
        const wasBottom = (viewer.scrollHeight - viewer.scrollTop - viewer.clientHeight) < 40;
        viewer.innerHTML = "";
        if (!data.logs || data.logs.length === 0) {
            const empty = document.createElement("div");
            empty.className = "terminal-empty";
            empty.textContent = "No matching log entries.";
            viewer.appendChild(empty);
            return;
        }
        data.logs.forEach(entry => {
            const row = document.createElement("div");
            row.className = `log-line ${entry.level || ""}`;

            const time = document.createElement("span");
            time.className = "log-time";
            time.textContent = entry.timestamp || "";

            const source = document.createElement("span");
            source.className = "log-source";
            source.textContent = `[${entry.level || "INFO"}] [${entry.source_label || entry.source || "SYSTEM"}]`;

            const msg = document.createElement("span");
            msg.className = "log-msg";
            msg.textContent = entry.message || "";

            row.appendChild(time);
            row.appendChild(source);
            row.appendChild(msg);
            viewer.appendChild(row);
        });
        if (wasBottom) viewer.scrollTop = viewer.scrollHeight;
    } catch (e) {
        console.error("Load management logs error:", e);
    }
}

async function clearMgmtLogs() {
    const ok = await showConfirm("Clear the in-memory server log buffer?", {
        title: "Clear Logs",
        confirmLabel: "Clear",
        tone: "danger",
    });
    if (!ok) return;
    try {
        const res = await fetch("/api/management/logs/clear", { method: "POST" });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast(data.error || "Could not clear logs.", "error");
            return;
        }
        showToast("Log buffer cleared.", "success");
        loadMgmtLogs();
    } catch (e) {
        showToast("Could not reach the server to clear logs.", "error");
    }
}

function humanBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    const units = ["KB", "MB", "GB", "TB"];
    let val = bytes, i = -1;
    do { val /= 1024; i++; } while (val >= 1024 && i < units.length - 1);
    return val.toFixed(1) + " " + units[i];
}

// ---- Exclusion Rules ----

let exclusionRulesCache = [];

async function fetchExclusions() {
    try {
        const [rulesRes, impactRes] = await Promise.all([
            fetch("/api/management/exclusions"), fetch("/api/management/exclusions/impact"),
        ]);
        const rulesData = await rulesRes.json();
        const impactData = await impactRes.json();
        exclusionRulesCache = rulesData.rules || [];
        renderExclusionsTable(exclusionRulesCache, impactData.impact || {});
    } catch (e) {
        console.error("Fetch exclusions error:", e);
    }
}

function renderExclusionsTable(rules, impact) {
    const body = document.getElementById("exclusions-table-body");
    const empty = document.getElementById("exclusions-empty");
    if (!body) return;
    body.innerHTML = "";
    empty.style.display = rules.length === 0 ? "block" : "none";
    rules.forEach(r => {
        const tr = document.createElement("tr");
        [r.rule_type, r.pattern_value, r.matching_action.replace("_", " "), r.description_reason, r.created_by].forEach(v => {
            const td = document.createElement("td");
            td.textContent = v;
            tr.appendChild(td);
        });
        const suppressTd = document.createElement("td");
        suppressTd.textContent = impact[r.rule_id] || 0;
        tr.appendChild(suppressTd);

        const activeTd = document.createElement("td");
        const activeCb = document.createElement("input");
        activeCb.type = "checkbox";
        activeCb.checked = r.is_active;
        activeCb.addEventListener("change", async () => {
            try {
                const res = await fetch(`/api/management/exclusions/${encodeURIComponent(r.rule_id)}`, {
                    method: "PATCH", headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ is_active: activeCb.checked }),
                });
                const data = await readJsonSafe(res);
                if (!responseSucceeded(res, data)) {
                    showToast(data.error || "Could not update exclusion rule.", "error");
                }
                fetchExclusions();
            } catch (e) {
                showToast("Could not update exclusion rule.", "error");
                fetchExclusions();
            }
        });
        activeTd.appendChild(activeCb);
        tr.appendChild(activeTd);

        const actionsTd = document.createElement("td");
        const delBtn = document.createElement("button");
        delBtn.className = "btn btn-ghost btn-sm";
        delBtn.textContent = "Delete";
        delBtn.addEventListener("click", async () => {
            const ok = await showConfirm("Delete this exclusion rule? Matching findings will reappear.",
                { title: "Delete rule", confirmLabel: "Delete", tone: "danger" });
            if (!ok) return;
            try {
                const res = await fetch(`/api/management/exclusions/${encodeURIComponent(r.rule_id)}`, { method: "DELETE" });
                const data = await readJsonSafe(res);
                if (!responseSucceeded(res, data)) {
                    showToast(data.error || "Could not delete exclusion rule.", "error");
                    return;
                }
                fetchExclusions();
            } catch (e) {
                showToast("Could not delete exclusion rule.", "error");
            }
        });
        actionsTd.appendChild(delBtn);
        tr.appendChild(actionsTd);

        body.appendChild(tr);
    });
}

function openExclusionDrawer() {
    document.getElementById("ex-rule-type").value = "file_hash";
    document.getElementById("ex-pattern-value").value = "";
    document.getElementById("ex-pattern-mode").value = "exact";
    document.getElementById("ex-source-agent").value = "";
    document.getElementById("ex-min-severity").value = "";
    document.getElementById("ex-matching-action").value = "mark_excluded";
    document.getElementById("ex-reason").value = "";
    document.getElementById("ex-expiration").value = "";
    document.getElementById("ex-test-sample").value = "";
    document.getElementById("ex-test-result").textContent = "";
    onExclusionRuleTypeChange();
    document.getElementById("exclusion-drawer-overlay").classList.add("open");
    document.getElementById("exclusion-drawer").classList.add("open");
}
function closeExclusionDrawer() {
    document.getElementById("exclusion-drawer-overlay").classList.remove("open");
    document.getElementById("exclusion-drawer").classList.remove("open");
}
function onExclusionRuleTypeChange() {
    const isCategory = document.getElementById("ex-rule-type").value === "finding_category";
    document.getElementById("ex-pattern-group").style.display = isCategory ? "none" : "block";
    document.getElementById("ex-mode-group").style.display = isCategory ? "none" : "block";
    document.getElementById("ex-agent-filter-group").style.display = isCategory ? "block" : "none";
    document.getElementById("ex-severity-filter-group").style.display = isCategory ? "block" : "none";
    const testGroup = document.getElementById("ex-test-group");
    if (testGroup) testGroup.style.display = isCategory ? "none" : "block";
}

async function testExclusionRule() {
    try {
        const res = await fetch("/api/management/exclusions/test", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                rule_type: document.getElementById("ex-rule-type").value,
                pattern_value: document.getElementById("ex-pattern-value").value,
                pattern_mode: document.getElementById("ex-pattern-mode").value,
                sample_value: document.getElementById("ex-test-sample").value,
            }),
        });
        const data = await res.json();
        document.getElementById("ex-test-result").textContent = data.success
            ? (data.matches ? "✓ Matches" : "✗ Does not match") : ("Error: " + data.error);
    } catch (e) {
        document.getElementById("ex-test-result").textContent = "Test request failed.";
    }
}

async function submitExclusionRule() {
    const type = document.getElementById("ex-rule-type").value;
    const isCategory = type === "finding_category";
    const patternValue = isCategory ? "n/a" : document.getElementById("ex-pattern-value").value.trim();
    const reason = document.getElementById("ex-reason").value.trim();
    if (!isCategory && !patternValue) { showToast("Pattern value is required.", "warning"); return; }
    if (!reason) { showToast("Reason is required.", "warning"); return; }
    try {
        const res = await fetch("/api/management/exclusions", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                rule_type: type,
                pattern_value: patternValue,
                pattern_mode: document.getElementById("ex-pattern-mode").value,
                matching_action: document.getElementById("ex-matching-action").value,
                description_reason: reason,
                source_agent_filter: document.getElementById("ex-source-agent").value.trim() || null,
                min_severity_filter: document.getElementById("ex-min-severity").value || null,
                expiration_date: document.getElementById("ex-expiration").value || null,
            }),
        });
        const data = await res.json();
        if (data.success) {
            showToast("Exclusion rule created.", "success");
            closeExclusionDrawer();
            fetchExclusions();
        } else {
            showToast("Could not create rule: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

// ---- YARA Rules ----

async function fetchYaraRules() {
    try {
        const res = await fetch("/api/management/yara-rules");
        const data = await res.json();
        renderYaraTable(data.rules || []);
    } catch (e) {
        console.error("Fetch YARA rules error:", e);
    }
}

function renderYaraTable(rules) {
    const body = document.getElementById("yara-table-body");
    const empty = document.getElementById("yara-empty");
    if (!body) return;
    body.innerHTML = "";
    empty.style.display = rules.length === 0 ? "block" : "none";
    rules.forEach(r => {
        const tr = document.createElement("tr");
        const nameTd = document.createElement("td"); nameTd.textContent = r.name; tr.appendChild(nameTd);
        const byTd = document.createElement("td"); byTd.textContent = r.created_by; tr.appendChild(byTd);
        const statusTd = document.createElement("td");
        statusTd.textContent = r.last_error ? ("Error: " + r.last_error) : "OK";
        if (r.last_error) statusTd.classList.add("form-hint", "warn");
        tr.appendChild(statusTd);

        const activeTd = document.createElement("td");
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = r.is_active;
        cb.addEventListener("change", async () => {
            try {
                const res = await fetch(`/api/management/yara-rules/${encodeURIComponent(r.rule_id)}`, {
                    method: "PATCH", headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ is_active: cb.checked }),
                });
                const data = await readJsonSafe(res);
                if (!responseSucceeded(res, data)) {
                    showToast(data.error || "Could not update YARA rule.", "error");
                }
                fetchYaraRules();
            } catch (e) {
                showToast("Could not update YARA rule.", "error");
                fetchYaraRules();
            }
        });
        activeTd.appendChild(cb);
        tr.appendChild(activeTd);

        const actionsTd = document.createElement("td");
        const delBtn = document.createElement("button");
        delBtn.className = "btn btn-ghost btn-sm";
        delBtn.textContent = "Delete";
        delBtn.addEventListener("click", async () => {
            const ok = await showConfirm("Delete this YARA rule?", { title: "Delete rule", confirmLabel: "Delete", tone: "danger" });
            if (!ok) return;
            try {
                const res = await fetch(`/api/management/yara-rules/${encodeURIComponent(r.rule_id)}`, { method: "DELETE" });
                const data = await readJsonSafe(res);
                if (!responseSucceeded(res, data)) {
                    showToast(data.error || "Could not delete YARA rule.", "error");
                    return;
                }
                fetchYaraRules();
            } catch (e) {
                showToast("Could not delete YARA rule.", "error");
            }
        });
        actionsTd.appendChild(delBtn);
        tr.appendChild(actionsTd);

        body.appendChild(tr);
    });
}

function openYaraDrawer() {
    document.getElementById("yara-name").value = "";
    document.getElementById("yara-rule-text").value = "";
    document.getElementById("yara-error").style.display = "none";
    document.getElementById("yara-drawer-overlay").classList.add("open");
    document.getElementById("yara-drawer").classList.add("open");
}
function closeYaraDrawer() {
    document.getElementById("yara-drawer-overlay").classList.remove("open");
    document.getElementById("yara-drawer").classList.remove("open");
}
async function submitYaraRule() {
    const name = document.getElementById("yara-name").value.trim();
    const ruleText = document.getElementById("yara-rule-text").value;
    const errEl = document.getElementById("yara-error");
    if (!name || !ruleText.trim()) { showToast("Name and rule text are required.", "warning"); return; }
    try {
        const res = await fetch("/api/management/yara-rules", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name, rule_text: ruleText }),
        });
        const data = await res.json();
        if (data.success) {
            showToast("YARA rule saved.", "success");
            closeYaraDrawer();
            fetchYaraRules();
        } else {
            errEl.textContent = data.error;
            errEl.style.display = "block";
        }
    } catch (e) {
        errEl.textContent = "Request failed.";
        errEl.style.display = "block";
    }
}

// ---- Sigma Rules ----

async function fetchSigmaRules() {
    try {
        const res = await fetch("/api/management/sigma-rules");
        const data = await res.json();
        renderSigmaTable(data.rules || []);
    } catch (e) {
        console.error("Fetch Sigma rules error:", e);
    }
}

function renderSigmaTable(rules) {
    const body = document.getElementById("sigma-table-body");
    const empty = document.getElementById("sigma-empty");
    if (!body) return;
    body.innerHTML = "";
    empty.style.display = rules.length === 0 ? "block" : "none";
    rules.forEach(r => {
        const tr = document.createElement("tr");
        const nameTd = document.createElement("td"); nameTd.textContent = r.name; tr.appendChild(nameTd);
        const byTd = document.createElement("td"); byTd.textContent = r.created_by; tr.appendChild(byTd);

        const activeTd = document.createElement("td");
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = r.is_active;
        cb.addEventListener("change", async () => {
            try {
                const res = await fetch(`/api/management/sigma-rules/${encodeURIComponent(r.rule_id)}`, {
                    method: "PATCH", headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ is_active: cb.checked }),
                });
                const data = await readJsonSafe(res);
                if (!responseSucceeded(res, data)) {
                    showToast(data.error || "Could not update Sigma rule.", "error");
                }
                fetchSigmaRules();
            } catch (e) {
                showToast("Could not update Sigma rule.", "error");
                fetchSigmaRules();
            }
        });
        activeTd.appendChild(cb);
        tr.appendChild(activeTd);

        const actionsTd = document.createElement("td");
        const delBtn = document.createElement("button");
        delBtn.className = "btn btn-ghost btn-sm";
        delBtn.textContent = "Delete";
        delBtn.addEventListener("click", async () => {
            const ok = await showConfirm("Delete this Sigma rule?", { title: "Delete rule", confirmLabel: "Delete", tone: "danger" });
            if (!ok) return;
            try {
                const res = await fetch(`/api/management/sigma-rules/${encodeURIComponent(r.rule_id)}`, { method: "DELETE" });
                const data = await readJsonSafe(res);
                if (!responseSucceeded(res, data)) {
                    showToast(data.error || "Could not delete Sigma rule.", "error");
                    return;
                }
                fetchSigmaRules();
            } catch (e) {
                showToast("Could not delete Sigma rule.", "error");
            }
        });
        actionsTd.appendChild(delBtn);
        tr.appendChild(actionsTd);

        body.appendChild(tr);
    });
}

function openSigmaDrawer() {
    document.getElementById("sigma-name").value = "";
    document.getElementById("sigma-rule-yaml").value = "";
    document.getElementById("sigma-test-fields").value = "";
    document.getElementById("sigma-test-result").textContent = "";
    document.getElementById("sigma-error").style.display = "none";
    document.getElementById("sigma-drawer-overlay").classList.add("open");
    document.getElementById("sigma-drawer").classList.add("open");
}
async function testSigmaRule() {
    const resultEl = document.getElementById("sigma-test-result");
    let sampleFields;
    try {
        sampleFields = JSON.parse(document.getElementById("sigma-test-fields").value || "{}");
    } catch (e) {
        resultEl.textContent = "Sample fields must be valid JSON.";
        return;
    }
    try {
        const res = await fetch("/api/management/sigma-rules/test", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ rule_yaml: document.getElementById("sigma-rule-yaml").value, sample_fields: sampleFields }),
        });
        const data = await res.json();
        resultEl.textContent = data.success ? (data.matches ? "✓ Matches" : "✗ Does not match") : ("Error: " + data.error);
    } catch (e) {
        resultEl.textContent = "Test request failed.";
    }
}
function closeSigmaDrawer() {
    document.getElementById("sigma-drawer-overlay").classList.remove("open");
    document.getElementById("sigma-drawer").classList.remove("open");
}
async function submitSigmaRule() {
    const name = document.getElementById("sigma-name").value.trim();
    const ruleYaml = document.getElementById("sigma-rule-yaml").value;
    const errEl = document.getElementById("sigma-error");
    if (!name || !ruleYaml.trim()) { showToast("Name and rule YAML are required.", "warning"); return; }
    try {
        const res = await fetch("/api/management/sigma-rules", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name, rule_yaml: ruleYaml }),
        });
        const data = await res.json();
        if (data.success) {
            showToast("Sigma rule saved.", "success");
            closeSigmaDrawer();
            fetchSigmaRules();
        } else {
            errEl.textContent = data.error;
            errEl.style.display = "block";
        }
    } catch (e) {
        errEl.textContent = "Request failed.";
        errEl.style.display = "block";
    }
}

// ---- Baseline / Golden-Image Whitelisting (Domain Sections + Colors) ----

let _baselineRulesCache = [];
let _baselineDomainColors = {};
let _baselineSelectedDomain = "ALL";
const _baselineCollapsedDomains = new Set();
const _DEFAULT_DOMAIN_PALETTE = ["#0d9488", "#6366f1", "#f59e0b", "#ec4899", "#10b981", "#0ea5e9", "#8b5cf6", "#64748b"];

function _parseBaselineDomain(reasonStr) {
    const raw = String(reasonStr || "").trim();
    const m = raw.match(/^\[Domain:\s*([^\]]+)\]\s*(.*)$/i);
    if (m) {
        return { domain: m[1].trim(), reason: (m[2] || "").trim() || "Golden-image baseline" };
    }
    return { domain: "General / Unassigned", reason: raw || "Golden-image baseline" };
}

function _colorForBaselineDomain(domain, idx = 0) {
    if (_baselineDomainColors[domain]) return _baselineDomainColors[domain];
    if (domain === "General / Unassigned") return "#64748b";
    let h = 0;
    for (let i = 0; i < domain.length; i++) h = (h * 31 + domain.charCodeAt(i)) >>> 0;
    return _DEFAULT_DOMAIN_PALETTE[(h + idx) % _DEFAULT_DOMAIN_PALETTE.length];
}

function pickBaselineColor(inputId, hex) {
    const el = document.getElementById(inputId);
    if (el) el.value = hex;
}

async function fetchBaselineHashes() {
    try {
        const [exRes, domRes] = await Promise.all([
            fetch("/api/management/exclusions"),
            fetch("/api/management/baseline-domains"),
        ]);
        const exData = await exRes.json();
        const domData = domRes.ok ? await domRes.json() : { colors: {} };
        _baselineDomainColors = domData.colors || {};
        _baselineRulesCache = (exData.rules || []).filter(r => r.rule_type === "file_hash");
        renderBaselinesSections();
    } catch (e) {
        console.error("Fetch baseline hashes error:", e);
    }
}

async function changeBaselineDomainColor(domain, newColor) {
    _baselineDomainColors[domain] = newColor;
    renderBaselinesSections();
    try {
        await fetch("/api/management/baseline-domains/color", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ domain, color: newColor }),
        });
    } catch (e) {}
}

function renderBaselinesSections() {
    const container = document.getElementById("baselines-sections-container");
    const pillsBox = document.getElementById("baselines-domain-pills");
    const empty = document.getElementById("baselines-empty");
    const datalist = document.getElementById("baseline-domains-datalist");
    if (!container) return;

    const query = (document.getElementById("baselines-search-input")?.value || "").trim().toLowerCase();
    const groups = new Map();
    const allDomains = new Set();

    _baselineRulesCache.forEach(r => {
        const parsed = _parseBaselineDomain(r.description_reason);
        if (parsed.domain !== "General / Unassigned") allDomains.add(parsed.domain);
        if (query) {
            const hay = `${r.pattern_value} ${parsed.domain} ${parsed.reason} ${r.created_by || ""}`.toLowerCase();
            if (!hay.includes(query)) return;
        }
        if (!groups.has(parsed.domain)) groups.set(parsed.domain, []);
        groups.get(parsed.domain).push({ ...r, _domain: parsed.domain, _clean_reason: parsed.reason });
    });

    if (datalist) {
        datalist.innerHTML = [...allDomains].sort().map(d => `<option value="${escapeHtml(d)}"></option>`).join("");
    }

    const orderedDomains = [...groups.keys()].sort((a, b) => {
        if (a === "General / Unassigned") return 1;
        if (b === "General / Unassigned") return -1;
        return a.localeCompare(b);
    });

    if (pillsBox) {
        pillsBox.innerHTML = "";
        const allBtn = document.createElement("button");
        allBtn.type = "button";
        allBtn.className = `baseline-domain-pill ${_baselineSelectedDomain === "ALL" ? "active" : ""}`;
        allBtn.textContent = `All Domains (${_baselineRulesCache.length})`;
        allBtn.onclick = () => { _baselineSelectedDomain = "ALL"; renderBaselinesSections(); };
        pillsBox.appendChild(allBtn);

        orderedDomains.forEach((dom, idx) => {
            const col = _colorForBaselineDomain(dom, idx);
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = `baseline-domain-pill ${_baselineSelectedDomain === dom ? "active" : ""}`;
            btn.style.setProperty("--pill-color", col);
            btn.innerHTML = `<span class="baseline-domain-dot" style="background:${escapeHtml(col)};"></span>${escapeHtml(dom)} (${groups.get(dom).length})`;
            btn.onclick = () => { _baselineSelectedDomain = (_baselineSelectedDomain === dom ? "ALL" : dom); renderBaselinesSections(); };
            pillsBox.appendChild(btn);
        });
    }

    container.innerHTML = "";
    const visibleDomains = _baselineSelectedDomain === "ALL"
        ? orderedDomains
        : orderedDomains.filter(d => d === _baselineSelectedDomain);

    if (empty) empty.style.display = visibleDomains.length === 0 ? "block" : "none";

    visibleDomains.forEach((dom, idx) => {
        const rules = groups.get(dom) || [];
        const col = _colorForBaselineDomain(dom, idx);
        const sec = document.createElement("div");
        sec.className = `baseline-domain-section ${_baselineCollapsedDomains.has(dom) ? "collapsed" : ""}`;
        sec.dataset.domain = dom;
        sec.style.setProperty("--domain-color", col);

        const head = document.createElement("div");
        head.className = "baseline-domain-head";
        head.onclick = () => {
            if (_baselineCollapsedDomains.has(dom)) _baselineCollapsedDomains.delete(dom);
            else _baselineCollapsedDomains.add(dom);
            sec.classList.toggle("collapsed");
        };

        const left = document.createElement("div");
        left.className = "flex gap-2";
        left.style.alignItems = "center";
        left.innerHTML = `<span class="baseline-domain-badge">${escapeHtml(dom)}</span><span class="baseline-domain-count">${rules.length} ${rules.length === 1 ? "hash" : "hashes"}</span>`;
        head.appendChild(left);

        const right = document.createElement("div");
        right.className = "flex gap-2";
        right.style.alignItems = "center";
        const colorInp = document.createElement("input");
        colorInp.type = "color";
        colorInp.className = "baseline-domain-color-picker";
        colorInp.value = col;
        colorInp.title = `Change color for ${dom}`;
        colorInp.addEventListener("click", (e) => e.stopPropagation());
        colorInp.addEventListener("change", (e) => {
            e.stopPropagation();
            changeBaselineDomainColor(dom, colorInp.value);
        });
        right.appendChild(colorInp);
        head.appendChild(right);
        sec.appendChild(head);

        const bodyWrap = document.createElement("div");
        bodyWrap.className = "baseline-domain-body";
        const tbl = document.createElement("table");
        tbl.className = "mgmt-table";
        tbl.innerHTML = `<thead><tr><th>Hash</th><th>Reason</th><th>Created by</th><th>Active</th><th></th></tr></thead>`;
        const tbody = document.createElement("tbody");

        rules.forEach(r => {
            const tr = document.createElement("tr");
            const hashTd = document.createElement("td");
            const code = document.createElement("code");
            code.textContent = r.pattern_value;
            hashTd.appendChild(code);
            tr.appendChild(hashTd);

            const reasonTd = document.createElement("td");
            reasonTd.textContent = r._clean_reason;
            tr.appendChild(reasonTd);

            const byTd = document.createElement("td");
            byTd.textContent = r.created_by;
            tr.appendChild(byTd);

            const activeTd = document.createElement("td");
            const cb = document.createElement("input");
            cb.type = "checkbox";
            cb.checked = r.is_active;
            cb.addEventListener("change", async () => {
                try {
                    const res = await fetch(`/api/management/exclusions/${encodeURIComponent(r.rule_id)}`, {
                        method: "PATCH", headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ is_active: cb.checked }),
                    });
                    const data = await readJsonSafe(res);
                    if (!responseSucceeded(res, data)) showToast(data.error || "Could not update baseline hash.", "error");
                    fetchBaselineHashes();
                } catch (e) {
                    showToast("Could not update baseline hash.", "error");
                    fetchBaselineHashes();
                }
            });
            activeTd.appendChild(cb);
            tr.appendChild(activeTd);

            const actionsTd = document.createElement("td");
            const delBtn = document.createElement("button");
            delBtn.className = "btn btn-ghost btn-sm";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {
                try {
                    const res = await fetch(`/api/management/exclusions/${encodeURIComponent(r.rule_id)}`, { method: "DELETE" });
                    const data = await readJsonSafe(res);
                    if (!responseSucceeded(res, data)) { showToast(data.error || "Could not delete baseline hash.", "error"); return; }
                    fetchBaselineHashes();
                } catch (e) {
                    showToast("Could not delete baseline hash.", "error");
                }
            });
            actionsTd.appendChild(delBtn);
            tr.appendChild(actionsTd);
            tbody.appendChild(tr);
        });

        tbl.appendChild(tbody);
        bodyWrap.appendChild(tbl);
        sec.appendChild(bodyWrap);
        container.appendChild(sec);
    });
}

function openBaselineImportModal() {
    document.getElementById("baseline-hashes-input").value = "";
    const domEl = document.getElementById("baseline-domain-input");
    if (domEl) domEl.value = "";
    document.getElementById("baseline-import-modal-overlay").classList.add("open");
}
function closeBaselineImportModal() {
    document.getElementById("baseline-import-modal-overlay").classList.remove("open");
}
async function submitBaselineImport() {
    const hashes = document.getElementById("baseline-hashes-input").value.split("\n").map(h => h.trim()).filter(Boolean);
    if (hashes.length === 0) { showToast("Paste at least one hash.", "warning"); return; }
    const domain = (document.getElementById("baseline-domain-input")?.value || "").trim();
    const domainColor = document.getElementById("baseline-domain-color")?.value || "#0d9488";
    try {
        const res = await fetch("/api/management/exclusions/import-baseline", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                hashes,
                domain,
                domain_color: domainColor,
                description_reason: document.getElementById("baseline-reason-input").value.trim(),
            }),
        });
        const data = await res.json();
        if (data.success) {
            showToast(`Imported ${data.created_count} baseline hash rule(s)${domain ? ` under ${domain}` : ""}.`, "success");
            closeBaselineImportModal();
            fetchBaselineHashes();
        } else {
            showToast("Import failed: " + (data.error || "unknown error"), "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

// ---- LLM Provider Configuration ----

// Base URLs that identify a known preset, purely for auto-selecting the
// dropdown on load -- saving/testing always uses whatever's actually in the
// text fields, never a value silently substituted in from this table.
const LLM_PRESETS = {
    openwebui: { label: "Open WebUI (offline)", base_url: "http://localhost:3000/api", model_name: "llama3.1" },
    gemini: { label: "Gemini (Google AI Studio -- testing)", base_url: "https://generativelanguage.googleapis.com/v1beta/openai/", model_name: "gemini-2.5-flash" },
};

function _syncLlmPresetFieldVisibility(preset) {
    const isCustom = preset === "custom";
    const owHelp = document.getElementById("llm-preset-help-openwebui");
    const gmHelp = document.getElementById("llm-preset-help-gemini");
    if (owHelp) owHelp.style.display = preset === "openwebui" ? "block" : "none";
    if (gmHelp) gmHelp.style.display = preset === "gemini" ? "block" : "none";
    const labelGrp = document.getElementById("llm-provider-label-group");
    const ctxGrp = document.getElementById("llm-context-limit-group");
    if (labelGrp) labelGrp.style.display = isCustom ? "none" : "block";
    if (ctxGrp) ctxGrp.style.display = isCustom ? "none" : "block";
}

function applyLlmPreset(preset) {
    _syncLlmPresetFieldVisibility(preset);
    const picker = document.getElementById("llm-model-picker");
    const mStatus = document.getElementById("llm-models-status");
    if (picker) { picker.style.display = "none"; picker.innerHTML = ""; }
    if (mStatus) mStatus.textContent = "";
    if (preset === "custom") return; // leave whatever the admin already typed alone
    const p = LLM_PRESETS[preset];
    if (!p) return;
    document.getElementById("llm-provider-label").value = p.label;
    document.getElementById("llm-base-url").value = p.base_url;
    document.getElementById("llm-model-name").value = p.model_name;
    // API key is never auto-filled -- always the admin's own secret to paste.
}

function onLlmModelPicked(val) {
    if (val) {
        const input = document.getElementById("llm-model-name");
        if (input) input.value = val;
    }
}

async function fetchLlmModels() {
    const btn = document.getElementById("btn-fetch-llm-models");
    const picker = document.getElementById("llm-model-picker");
    const statusEl = document.getElementById("llm-models-status");
    const modelInput = document.getElementById("llm-model-name");
    const baseUrl = (document.getElementById("llm-base-url")?.value || "").trim();
    const apiKey = (document.getElementById("llm-api-key")?.value || "").trim();
    if (!baseUrl) {
        showToast("Enter a Base URL first.", "error");
        return;
    }
    const allowSelfSigned = !!document.getElementById("llm-allow-self-signed")?.checked;
    const body = { base_url: baseUrl, verify_ssl: !allowSelfSigned };
    if (apiKey) body.api_key = apiKey;

    if (btn) btn.disabled = true;
    if (statusEl) statusEl.textContent = "Fetching available models...";
    try {
        const res = await fetch("/api/management/llm-config/models", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            if (statusEl) statusEl.textContent = "✗ " + (data.error || "Could not fetch models.");
            showToast(data.error || "Could not fetch models.", "error");
            return;
        }
        if (data.resolved_base_url && data.resolved_base_url !== baseUrl) {
            const urlInput = document.getElementById("llm-base-url");
            if (urlInput) urlInput.value = data.resolved_base_url;
        }
        const models = Array.isArray(data.models) ? data.models : [];
        if (models.length === 0) {
            if (picker) { picker.style.display = "none"; picker.innerHTML = ""; }
            if (statusEl) statusEl.textContent = "Endpoint reachable, but returned 0 models. Type the model ID manually.";
            return;
        }
        if (picker) {
            picker.innerHTML = "";
            const currentVal = (modelInput?.value || "").trim();
            models.forEach((m) => {
                const opt = document.createElement("option");
                opt.value = m;
                opt.textContent = m;
                if (m === currentVal) opt.selected = true;
                picker.appendChild(opt);
            });
            picker.style.display = "block";
            if (!currentVal || !models.includes(currentVal)) {
                picker.selectedIndex = 0;
                if (modelInput) modelInput.value = models[0];
            }
        }
        if (statusEl) statusEl.textContent = `✓ Loaded ${models.length} model(s). Choose one above.`;
        showToast(`Fetched ${models.length} model(s).`, "success");
    } catch (e) {
        if (statusEl) statusEl.textContent = "✗ Request failed while fetching models.";
        showToast("Request failed while fetching models.", "error");
    } finally {
        if (btn) btn.disabled = false;
    }
}

function detectLlmPreset(baseUrl) {
    for (const [key, p] of Object.entries(LLM_PRESETS)) {
        if (baseUrl === p.base_url) return key;
    }
    return "custom";
}

async function fetchLlmConfig() {
    try {
        const res = await fetch("/api/management/llm-config");
        const data = await res.json();
        document.getElementById("llm-provider-label").value = data.provider_label || "";
        document.getElementById("llm-base-url").value = data.base_url || "";
        document.getElementById("llm-model-name").value = data.model_name || "";
        document.getElementById("llm-context-limit").value = data.context_limit || 30000;
        const sslChk = document.getElementById("llm-allow-self-signed");
        if (sslChk) sslChk.checked = data.verify_ssl === false;
        document.getElementById("llm-api-key").placeholder = data.api_key_set ? "Currently set (leave blank to keep)" : "Not set";
        document.getElementById("llm-updated-hint").textContent = data.updated_at ? `Last updated ${data.updated_at}` : "";

        const preset = detectLlmPreset(data.base_url || "");
        document.getElementById("llm-preset-select").value = preset;
        _syncLlmPresetFieldVisibility(preset);
    } catch (e) {
        console.error("Fetch LLM config error:", e);
    }
}

async function saveLlmConfig() {
    const preset = document.getElementById("llm-preset-select")?.value || "custom";
    const baseUrl = document.getElementById("llm-base-url").value.trim();
    const rawLabel = document.getElementById("llm-provider-label").value.trim();
    const allowSelfSigned = !!document.getElementById("llm-allow-self-signed")?.checked;
    const body = {
        provider_label: preset === "custom" ? "" : rawLabel,
        base_url: baseUrl,
        model_name: document.getElementById("llm-model-name").value.trim(),
        context_limit: preset === "custom" ? 30000 : (parseInt(document.getElementById("llm-context-limit").value, 10) || 30000),
        verify_ssl: !allowSelfSigned,
    };
    const apiKey = document.getElementById("llm-api-key").value.trim();
    if (apiKey) body.api_key = apiKey;
    try {
        const res = await fetch("/api/management/llm-config", {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
        });
        const data = await readJsonSafe(res);
        if (responseSucceeded(res, data)) {
            showToast("LLM configuration saved.", "success");
            document.getElementById("llm-api-key").value = "";
            fetchLlmConfig();
        } else {
            showToast(data.error || "Save failed.", "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

async function testLlmConfig() {
    const resultEl = document.getElementById("llm-test-result");
    resultEl.textContent = "Testing connection...";
    const allowSelfSigned = !!document.getElementById("llm-allow-self-signed")?.checked;
    const body = {
        base_url: document.getElementById("llm-base-url").value.trim(),
        model_name: document.getElementById("llm-model-name").value.trim(),
        verify_ssl: !allowSelfSigned,
    };
    const apiKey = document.getElementById("llm-api-key").value.trim();
    if (apiKey) body.api_key = apiKey; // test the not-yet-saved key if one was just typed
    try {
        const res = await fetch("/api/management/llm-config/test", {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
        });
        const data = await res.json();
        if (data.success) {
            if (data.resolved_base_url) {
                const urlInput = document.getElementById("llm-base-url");
                if (urlInput && urlInput.value.trim() !== data.resolved_base_url) {
                    urlInput.value = data.resolved_base_url;
                }
            }
            resultEl.textContent = `✓ Reachable -- responded in ${data.elapsed_seconds}s ("${data.reply}").`;
            showToast("LLM endpoint is reachable.", "success");
        } else {
            resultEl.textContent = "✗ " + data.error;
            showToast("LLM connection test failed.", "error");
        }
    } catch (e) {
        resultEl.textContent = "✗ Test request failed.";
    }
}

// ---- Retention ----

async function fetchRetentionSummary() {
    const cards = document.getElementById("retention-summary-cards");
    const body = document.getElementById("retention-by-investigation-body");
    if (cards) cards.innerHTML = '<div class="skeleton-row"></div><div class="skeleton-row"></div><div class="skeleton-row"></div>';
    if (body) body.innerHTML = '<tr><td colspan="3"><div class="skeleton-row"></div></td></tr>';
    try {
        const res = await fetch("/api/management/retention/storage-summary");
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        renderRetentionSummary(data);
    } catch (e) {
        console.error("Fetch retention summary error:", e);
        if (cards) cards.innerHTML = '<p class="form-hint" style="color: var(--danger);">Failed to load the storage summary. Try refreshing the page.</p>';
        if (body) body.innerHTML = '<tr><td colspan="3" class="panel-meta">Failed to load.</td></tr>';
    }
}

function renderRetentionSummary(data) {
    const cards = document.getElementById("retention-summary-cards");
    if (!cards) return;
    cards.innerHTML = "";
    const labels = { memory_dumps: "Memory Dumps", pcaps: "PCAPs", evidence_general: "General Evidence" };
    Object.keys(labels).forEach(cat => {
        const c = (data.categories && data.categories[cat]) || { total_bytes: 0, file_count: 0 };
        const card = document.createElement("div");
        card.className = "retention-card";
        const label = document.createElement("div"); label.className = "retention-card-label"; label.textContent = labels[cat];
        const value = document.createElement("div"); value.className = "retention-card-value"; value.textContent = humanBytes(c.total_bytes);
        const sub = document.createElement("div"); sub.className = "retention-card-sub"; sub.textContent = `${c.file_count} file(s)`;
        card.appendChild(label); card.appendChild(value); card.appendChild(sub);
        cards.appendChild(card);
    });

    const body = document.getElementById("retention-by-investigation-body");
    body.innerHTML = "";
    (data.by_investigation || []).forEach(inv => {
        const tr = document.createElement("tr");
        const nameTd = document.createElement("td"); nameTd.textContent = inv.folder_name; tr.appendChild(nameTd);
        const sizeTd = document.createElement("td"); sizeTd.textContent = humanBytes(inv.total_bytes); tr.appendChild(sizeTd);
        const mtimeTd = document.createElement("td"); mtimeTd.textContent = new Date(inv.mtime * 1000).toLocaleString(); tr.appendChild(mtimeTd);
        body.appendChild(tr);
    });
}

async function fetchRetentionPolicies() {
    const container = document.getElementById("retention-policy-forms");
    if (container) container.innerHTML = '<div class="skeleton-row"></div><div class="skeleton-row"></div>';
    try {
        const res = await fetch("/api/management/retention/policies");
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        renderRetentionPolicyForms(data.policies || []);
    } catch (e) {
        console.error("Fetch retention policies error:", e);
        if (container) container.innerHTML = '<p class="form-hint" style="color: var(--danger);">Failed to load retention policies. Try refreshing the page.</p>';
    }
}

function renderRetentionPolicyForms(policies) {
    const container = document.getElementById("retention-policy-forms");
    if (!container) return;
    container.innerHTML = "";
    const labels = { memory_dumps: "Memory Dumps", pcaps: "PCAPs", evidence_general: "General Evidence" };
    policies.forEach(p => {
        const row = document.createElement("div");
        row.className = "retention-policy-row";

        const label = document.createElement("div"); label.className = "policy-label"; label.textContent = labels[p.category] || p.category;
        row.appendChild(label);

        const ageGroup = document.createElement("div"); ageGroup.className = "form-group";
        const ageLabel = document.createElement("label"); ageLabel.className = "form-label"; ageLabel.textContent = "Max age (days)";
        const ageInput = document.createElement("input"); ageInput.type = "number"; ageInput.className = "form-input";
        ageInput.value = (p.max_age_days !== null && p.max_age_days !== undefined) ? p.max_age_days : "";
        ageGroup.appendChild(ageLabel); ageGroup.appendChild(ageInput); row.appendChild(ageGroup);

        const gbGroup = document.createElement("div"); gbGroup.className = "form-group";
        const gbLabel = document.createElement("label"); gbLabel.className = "form-label"; gbLabel.textContent = "Max total (GB)";
        const gbInput = document.createElement("input"); gbInput.type = "number"; gbInput.className = "form-input";
        gbInput.value = (p.max_total_gb !== null && p.max_total_gb !== undefined) ? p.max_total_gb : "";
        gbGroup.appendChild(gbLabel); gbGroup.appendChild(gbInput); row.appendChild(gbGroup);

        const autoGroup = document.createElement("div"); autoGroup.className = "form-group form-checkbox-row";
        const autoLabel = document.createElement("label");
        const autoCb = document.createElement("input");
        autoCb.type = "checkbox";
        autoCb.checked = !!p.auto_archive_enabled;
        autoLabel.appendChild(autoCb);
        autoLabel.appendChild(document.createTextNode(" Auto-flag violations"));
        autoLabel.title = "Runs a background check every few minutes and logs a warning when this category " +
            "violates its policy. Never deletes anything automatically -- deletion always requires the " +
            "Sweep Preview + explicit confirmation below.";
        autoGroup.appendChild(autoLabel);
        row.appendChild(autoGroup);

        const saveBtn = document.createElement("button");
        saveBtn.className = "btn btn-outline btn-sm";
        saveBtn.textContent = "Save policy";
        saveBtn.addEventListener("click", async () => {
            try {
                const res = await fetch("/api/management/retention/policies", {
                    method: "POST", headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        category: p.category,
                        max_age_days: ageInput.value ? parseInt(ageInput.value, 10) : null,
                        max_total_gb: gbInput.value ? parseFloat(gbInput.value) : null,
                        auto_archive_enabled: autoCb.checked,
                    }),
                });
                const data = await readJsonSafe(res);
                if (!responseSucceeded(res, data)) {
                    showToast("Could not save policy: " + (data.error || "unknown error"), "error");
                    return;
                }
                showToast("Policy saved.", "success");
            } catch (e) {
                showToast("Could not reach the server to save policy.", "error");
            }
        });
        row.appendChild(saveBtn);

        const previewBtn = document.createElement("button");
        previewBtn.className = "btn btn-warning btn-sm";
        previewBtn.textContent = "Run Sweep Preview";
        previewBtn.addEventListener("click", () => openSweepPreview(p.category, labels[p.category] || p.category));
        row.appendChild(previewBtn);

        container.appendChild(row);
    });
}

let sweepCandidatesCache = [];

async function openSweepPreview(category, label) {
    document.getElementById("sweep-category-label").textContent = label;
    try {
        const res = await fetch("/api/management/retention/sweep-preview", {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ category }),
        });
        const data = await res.json();
        sweepCandidatesCache = data.candidates || [];
        const list = document.getElementById("sweep-candidates-list");
        list.innerHTML = "";
        if (sweepCandidatesCache.length === 0) {
            list.textContent = "No files currently violate this category's policy.";
        } else {
            sweepCandidatesCache.forEach((c, idx) => {
                const row = document.createElement("div");
                row.className = "sweep-candidate-row";
                const cb = document.createElement("input");
                cb.type = "checkbox";
                cb.dataset.idx = idx;
                cb.checked = true;
                const info = document.createElement("div");
                const pathDiv = document.createElement("div"); pathDiv.className = "path"; pathDiv.textContent = c.path;
                const metaDiv = document.createElement("div");
                metaDiv.textContent = `${humanBytes(c.size_bytes)} · ${c.age_days} days old · ${c.reason}`;
                info.appendChild(pathDiv); info.appendChild(metaDiv);
                row.appendChild(cb); row.appendChild(info);
                list.appendChild(row);
            });
        }
        document.getElementById("sweep-preview-modal-overlay").classList.add("open");
    } catch (e) {
        showToast("Could not load sweep preview.", "error");
    }
}
function closeSweepPreviewModal() {
    document.getElementById("sweep-preview-modal-overlay").classList.remove("open");
}
async function executeSweepSelected() {
    const checkboxes = document.querySelectorAll("#sweep-candidates-list input[type=checkbox]:checked");
    const paths = [...checkboxes].map(cb => sweepCandidatesCache[parseInt(cb.dataset.idx, 10)].path);
    if (paths.length === 0) { showToast("Nothing selected.", "warning"); return; }
    const ok = await showConfirm(`Permanently delete ${paths.length} file(s)? This cannot be undone.`,
        { title: "Delete evidence files", confirmLabel: "Delete", tone: "danger" });
    if (!ok) return;
    try {
        const res = await fetch("/api/management/retention/sweep-execute", {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ paths }),
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast(data.error || "Sweep execution failed.", "error");
            return;
        }
        const deleted = Array.isArray(data.deleted) ? data.deleted : [];
        const errors = Array.isArray(data.errors) ? data.errors : [];
        showToast(`${deleted.length} file(s) deleted${errors.length ? ", " + errors.length + " error(s)" : ""}.`,
            errors.length ? "warning" : "success");
        closeSweepPreviewModal();
        fetchRetentionSummary();
    } catch (e) {
        showToast("Sweep request failed.", "error");
    }
}

// ---- Users + Global Audit Log ----

async function fetchUsers() {
    try {
        const res = await fetch("/api/management/users");
        const data = await res.json();
        renderUsersTable(data.users || []);
    } catch (e) {
        console.error("Fetch users error:", e);
    }
}

function renderUsersTable(users) {
    const pendingBody = document.getElementById("pending-users-table-body");
    const pendingEmpty = document.getElementById("pending-users-empty");
    const pendingSummary = document.getElementById("pending-users-summary");
    const body = document.getElementById("users-table-body");
    if (!body) return;

    const pendingUsers = users.filter(u => u.approval_status === "pending");
    const managedUsers = users.filter(u => u.approval_status !== "pending");

    const badge = document.getElementById("mgmt-pending-users-badge");
    if (badge) {
        badge.textContent = String(pendingUsers.length);
        badge.style.display = pendingUsers.length > 0 ? "inline-block" : "none";
    }

    if (pendingBody) {
        pendingBody.innerHTML = "";
        if (pendingSummary) pendingSummary.textContent = `${pendingUsers.length} pending`;
        if (pendingEmpty) pendingEmpty.style.display = pendingUsers.length === 0 ? "block" : "none";
        pendingUsers.forEach(u => {
            const tr = document.createElement("tr");
            const nameTd = document.createElement("td"); nameTd.textContent = u.username; tr.appendChild(nameTd);
            const dateTd = document.createElement("td"); dateTd.textContent = (u.created_at || "").slice(0, 19).replace("T", " "); tr.appendChild(dateTd);

            const roleTd = document.createElement("td");
            const roleSel = document.createElement("select");
            roleSel.className = "form-select";
            ["analyst", "viewer"].forEach(r => {
                const opt = document.createElement("option");
                opt.value = r;
                opt.textContent = r;
                if (r === u.role) opt.selected = true;
                roleSel.appendChild(opt);
            });
            roleTd.appendChild(roleSel);
            tr.appendChild(roleTd);

            const actTd = document.createElement("td");
            const approveBtn = document.createElement("button");
            approveBtn.className = "btn btn-primary btn-sm";
            approveBtn.textContent = "Approve";
            approveBtn.addEventListener("click", async () => {
                try {
                    const res = await fetch(`/api/management/users/${encodeURIComponent(u.id)}/approve`, {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ role: roleSel.value }),
                    });
                    const data = await readJsonSafe(res);
                    if (!responseSucceeded(res, data)) { showToast(data.error || "Failed to approve.", "error"); return; }
                    showToast(`Approved ${u.username} as ${roleSel.value}.`, "success");
                    fetchUsers();
                } catch (e) {
                    showToast("Approve request failed.", "error");
                }
            });
            actTd.appendChild(approveBtn);

            const rejectBtn = document.createElement("button");
            rejectBtn.className = "btn btn-danger btn-sm";
            rejectBtn.style.marginLeft = "0.4rem";
            rejectBtn.textContent = "Reject";
            rejectBtn.addEventListener("click", async () => {
                try {
                    const res = await fetch(`/api/management/users/${encodeURIComponent(u.id)}/reject`, { method: "POST" });
                    const data = await readJsonSafe(res);
                    if (!responseSucceeded(res, data)) { showToast(data.error || "Failed to reject.", "error"); return; }
                    showToast(`Rejected ${u.username}.`, "warning");
                    fetchUsers();
                } catch (e) {
                    showToast("Reject request failed.", "error");
                }
            });
            actTd.appendChild(rejectBtn);
            tr.appendChild(actTd);
            pendingBody.appendChild(tr);
        });
    }

    body.innerHTML = "";
    managedUsers.forEach(u => {
        const tr = document.createElement("tr");
        const nameTd = document.createElement("td"); nameTd.textContent = u.username; tr.appendChild(nameTd);

        const roleTd = document.createElement("td");
        if (u.role === "admin") {
            const adminTag = document.createElement("span");
            adminTag.className = "role-badge";
            adminTag.textContent = "admin (primary)";
            roleTd.appendChild(adminTag);
        } else {
            const roleSelect = document.createElement("select");
            roleSelect.className = "form-select";
            ["analyst", "viewer"].forEach(role => {
                const opt = document.createElement("option");
                opt.value = role;
                opt.textContent = role;
                if (role === u.role) opt.selected = true;
                roleSelect.appendChild(opt);
            });
            roleSelect.addEventListener("change", async () => {
                try {
                    const res = await fetch(`/api/management/users/${encodeURIComponent(u.id)}`, {
                        method: "PATCH", headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ role: roleSelect.value }),
                    });
                    const data = await readJsonSafe(res);
                    if (!responseSucceeded(res, data)) {
                        showToast(data.error || "Failed to update role.", "error");
                        fetchUsers();
                        return;
                    }
                    showToast("Role updated.", "success");
                } catch (e) {
                    showToast("Role update request failed.", "error");
                    fetchUsers();
                }
            });
            roleTd.appendChild(roleSelect);
        }
        tr.appendChild(roleTd);

        const statusTd = document.createElement("td");
        if (u.approval_status === "disabled") {
            statusTd.textContent = "Disabled (revoked)";
        } else if (u.approval_status === "rejected") {
            statusTd.textContent = "Rejected";
        } else {
            statusTd.textContent = u.must_change_password ? "Approved (pw reset pending)" : "Approved / Active";
        }
        tr.appendChild(statusTd);

        const loginTd = document.createElement("td");
        loginTd.textContent = u.last_login_at ? u.last_login_at.slice(0, 19).replace("T", " ") : "Never";
        tr.appendChild(loginTd);

        const actionsTd = document.createElement("td");
        const resetBtn = document.createElement("button");
        resetBtn.className = "btn btn-outline btn-sm";
        resetBtn.textContent = "Reset password";
        resetBtn.addEventListener("click", () => openResetPasswordModal(u.id, u.username));
        actionsTd.appendChild(resetBtn);

        if (u.role !== "admin") {
            if (u.approval_status === "approved") {
                const disableBtn = document.createElement("button");
                disableBtn.className = "btn btn-outline btn-sm";
                disableBtn.style.marginLeft = "0.35rem";
                disableBtn.textContent = "Revoke";
                disableBtn.addEventListener("click", async () => {
                    const ok = await showConfirm(`Revoke access and invalidate active sessions for ${u.username}?`, {
                        title: "Revoke User Access", confirmLabel: "Revoke", tone: "danger"
                    });
                    if (!ok) return;
                    try {
                        const res = await fetch(`/api/management/users/${encodeURIComponent(u.id)}/disable`, { method: "POST" });
                        const data = await readJsonSafe(res);
                        if (!responseSucceeded(res, data)) showToast(data.error || "Failed to revoke access.", "error");
                        else showToast(`Revoked access for ${u.username}.`, "warning");
                        fetchUsers();
                    } catch (e) {
                        showToast("Revoke request failed.", "error");
                    }
                });
                actionsTd.appendChild(disableBtn);
            } else {
                const enableBtn = document.createElement("button");
                enableBtn.className = "btn btn-primary btn-sm";
                enableBtn.style.marginLeft = "0.35rem";
                enableBtn.textContent = "Enable";
                enableBtn.addEventListener("click", async () => {
                    try {
                        const res = await fetch(`/api/management/users/${encodeURIComponent(u.id)}/enable`, { method: "POST" });
                        const data = await readJsonSafe(res);
                        if (!responseSucceeded(res, data)) showToast(data.error || "Failed to enable user.", "error");
                        else showToast(`Enabled ${u.username}.`, "success");
                        fetchUsers();
                    } catch (e) {
                        showToast("Enable request failed.", "error");
                    }
                });
                actionsTd.appendChild(enableBtn);
            }

            const delBtn = document.createElement("button");
            delBtn.className = "btn btn-ghost btn-sm";
            delBtn.style.marginLeft = "0.35rem";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {
                const ok = await showConfirm(`Delete user ${u.username}?`, { title: "Delete user", confirmLabel: "Delete", tone: "danger" });
                if (!ok) return;
                try {
                    const res = await fetch(`/api/management/users/${encodeURIComponent(u.id)}`, { method: "DELETE" });
                    const data = await readJsonSafe(res);
                    if (!responseSucceeded(res, data)) showToast(data.error || "Delete failed.", "error");
                    else showToast(`Deleted ${u.username}.`, "success");
                    fetchUsers();
                } catch (e) {
                    showToast("Delete request failed.", "error");
                }
            });
            actionsTd.appendChild(delBtn);
        }
        tr.appendChild(actionsTd);

        body.appendChild(tr);
    });
}

function openResetPasswordModal(userId, username) {
    document.getElementById("rp-user-id").value = String(userId);
    document.getElementById("rp-username").textContent = username;
    document.getElementById("rp-password").value = "";
    document.getElementById("reset-pw-modal-overlay").classList.add("open");
}

function closeResetPasswordModal() {
    document.getElementById("reset-pw-modal-overlay").classList.remove("open");
}

async function submitResetPassword() {
    const userId = document.getElementById("rp-user-id").value;
    const newPw = document.getElementById("rp-password").value;
    if (!newPw || newPw.length < 8) {
        showToast("Password must be at least 8 characters.", "warning");
        return;
    }
    try {
        const res = await fetch(`/api/management/users/${encodeURIComponent(userId)}`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ reset_password: newPw }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) {
            showToast(data.error || "Failed to reset password.", "error");
            return;
        }
        showToast("Password reset and active sessions invalidated.", "success");
        closeResetPasswordModal();
        fetchUsers();
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

function openCreateUserModal() {
    document.getElementById("cu-username").value = "";
    document.getElementById("cu-password").value = "";
    document.getElementById("cu-role").value = "analyst";
    document.getElementById("create-user-modal-overlay").classList.add("open");
}
function closeCreateUserModal() {
    document.getElementById("create-user-modal-overlay").classList.remove("open");
}
async function submitCreateUser() {
    const username = document.getElementById("cu-username").value.trim();
    const password = document.getElementById("cu-password").value;
    const role = document.getElementById("cu-role").value;
    if (!username || password.length < 8) { showToast("Username and an 8+ character password are required.", "warning"); return; }
    try {
        const res = await fetch("/api/management/users", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username, password, role }),
        });
        const data = await res.json();
        if (data.success) {
            showToast("User created.", "success");
            closeCreateUserModal();
            fetchUsers();
        } else {
            showToast(data.error || "Could not create user.", "error");
        }
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

async function fetchGlobalAuditLog() {
    try {
        const res = await fetch("/api/management/audit-log?limit=200");
        const data = await res.json();
        const body = document.getElementById("audit-log-table-body");
        if (!body) return;
        body.innerHTML = "";
        (data.entries || []).forEach(e => {
            const tr = document.createElement("tr");
            [e.timestamp, e.actor, e.action, e.reason || ""].forEach(v => {
                const td = document.createElement("td");
                td.textContent = v;
                tr.appendChild(td);
            });
            body.appendChild(tr);
        });
    } catch (e) {
        console.error("Fetch audit log error:", e);
    }
}

// ==========================================
// HELP CENTER
// ==========================================

let helpSearchIndexCache = null;
let helpActiveTagFilters = new Set();

function initHelpCenter() {
    if (!document.getElementById("help-content")) return; // not on the /help pages

    initHelpScrollSpy();

    const tagBar = document.getElementById("help-tag-bar");
    if (tagBar) {
        tagBar.addEventListener("click", (e) => {
            const btn = e.target.closest(".help-tag-chip");
            if (btn && btn.dataset.tag) toggleHelpTagFilter(btn.dataset.tag);
        });
    }

    document.addEventListener("click", (e) => {
        const results = document.getElementById("help-search-results");
        const input = document.getElementById("help-search-input");
        if (results && input && !results.contains(e.target) && e.target !== input) {
            results.classList.remove("open");
        }
    });
}

async function ensureHelpSearchIndex() {
    if (helpSearchIndexCache) return helpSearchIndexCache;
    try {
        const res = await fetch("/api/help/search-index");
        const data = await res.json();
        helpSearchIndexCache = data.entries || [];
    } catch (e) {
        helpSearchIndexCache = [];
    }
    return helpSearchIndexCache;
}

function _helpFuzzyScore(query, entry) {
    const q = query.toLowerCase();
    const title = (entry.title || "").toLowerCase();
    const excerpt = (entry.excerpt || "").toLowerCase();
    const tags = (entry.tags || []).join(" ").toLowerCase();
    if (title === q) return 100;
    if (title.startsWith(q)) return 90;
    if (title.includes(q)) return 70;
    if (tags.includes(q)) return 60;
    if (excerpt.includes(q)) return 40;
    return 0;
}

async function onHelpSearchInput(query) {
    const resultsEl = document.getElementById("help-search-results");
    if (!resultsEl) return;
    const index = await ensureHelpSearchIndex();

    let entries = index;
    if (helpActiveTagFilters.size > 0) {
        entries = entries.filter(e => (e.tags || []).some(t => helpActiveTagFilters.has(t)));
    }

    if (!query || !query.trim()) {
        resultsEl.classList.remove("open");
        resultsEl.innerHTML = "";
        return;
    }

    const scored = entries
        .map(e => ({ entry: e, score: _helpFuzzyScore(query, e) }))
        .filter(s => s.score > 0)
        .sort((a, b) => b.score - a.score)
        .slice(0, 15);

    resultsEl.innerHTML = "";
    if (scored.length === 0) {
        const empty = document.createElement("div");
        empty.className = "help-search-empty";
        empty.textContent = "No matching help topics.";
        resultsEl.appendChild(empty);
    } else {
        scored.forEach(({ entry }) => {
            const a = document.createElement("a");
            a.className = "help-search-result";
            a.href = `/help/${entry.slug}#${entry.anchor}`;
            a.addEventListener("click", () => resultsEl.classList.remove("open"));

            const moduleDiv = document.createElement("div");
            moduleDiv.className = "help-search-result-module";
            moduleDiv.textContent = entry.module_title || "";
            a.appendChild(moduleDiv);

            const titleDiv = document.createElement("div");
            titleDiv.className = "help-search-result-title";
            titleDiv.textContent = entry.title;
            a.appendChild(titleDiv);

            if (entry.excerpt) {
                const excerptDiv = document.createElement("div");
                excerptDiv.className = "help-search-result-excerpt";
                excerptDiv.textContent = entry.excerpt;
                a.appendChild(excerptDiv);
            }
            resultsEl.appendChild(a);
        });
    }
    resultsEl.classList.add("open");
}

function toggleHelpTagFilter(tag) {
    const escapedTag = (window.CSS && CSS.escape) ? CSS.escape(tag) : tag.replace(/["\\]/g, "\\$&");
    const chip = document.querySelector(`.help-tag-chip[data-tag="${escapedTag}"]`);
    if (helpActiveTagFilters.has(tag)) {
        helpActiveTagFilters.delete(tag);
        if (chip) chip.classList.remove("active");
    } else {
        helpActiveTagFilters.add(tag);
        if (chip) chip.classList.add("active");
    }
    applyHelpTagFilters();
}

function clearHelpTagFilters() {
    helpActiveTagFilters.clear();
    document.querySelectorAll(".help-tag-chip.active").forEach(chip => chip.classList.remove("active"));
    applyHelpTagFilters();
}

function applyHelpTagFilters() {
    let anyVisible = false;
    document.querySelectorAll(".help-heading-link").forEach(link => {
        const linkTags = (link.dataset.tags || "").split(",").filter(Boolean);
        const visible = helpActiveTagFilters.size === 0 || linkTags.some(t => helpActiveTagFilters.has(t));
        link.classList.toggle("tag-hidden", !visible);
        if (visible) anyVisible = true;
    });

    const emptyMsg = document.getElementById("help-module-headings-empty");
    if (emptyMsg) emptyMsg.style.display = (!anyVisible && helpActiveTagFilters.size > 0) ? "" : "none";

    const clearBtn = document.getElementById("help-tag-clear-btn");
    if (clearBtn) clearBtn.style.display = helpActiveTagFilters.size > 0 ? "" : "none";

    const searchInput = document.getElementById("help-search-input");
    if (searchInput && searchInput.value.trim()) onHelpSearchInput(searchInput.value);
}

function initHelpScrollSpy() {
    const tocLinks = document.querySelectorAll(".help-onpage-toc-link");
    if (tocLinks.length === 0) return;
    const headingEls = [...tocLinks].map(link => document.getElementById(link.dataset.anchor)).filter(Boolean);
    if (headingEls.length === 0 || !("IntersectionObserver" in window)) return;

    const setActive = (anchor) => {
        tocLinks.forEach(link => link.classList.toggle("active", link.dataset.anchor === anchor));
    };

    const observer = new IntersectionObserver((entries) => {
        const visible = entries.filter(e => e.isIntersecting);
        if (visible.length > 0) setActive(visible[0].target.id);
    }, { rootMargin: "-10% 0px -70% 0px" });

    headingEls.forEach(el => observer.observe(el));
}

// ==========================================
// HOST INVESTIGATION ("חקירת עמדה") ZIP UPLOAD & COLLECTOR INFO
// ==========================================

async function loadCollectorDownloadInfo() {
    const hint = document.getElementById("collector-meta-hint");
    const topBtn = document.getElementById("btn-download-collector-top");
    try {
        const res = await fetch("/api/collector/info");
        if (!res.ok) return;
        const info = await res.json();
        if (info.available) {
            if (hint) {
                hint.style.display = "block";
                hint.textContent = `Pre-built Collector ready: ${info.filename} (${info.size_mb} MB) · SHA-256: ${info.sha256}`;
            }
        } else {
            if (hint) {
                hint.style.display = "block";
                hint.textContent = "Collector .exe not built yet -- run python build_collector_exe.py on the build machine.";
            }
            if (topBtn) {
                topBtn.classList.add("disabled");
                topBtn.setAttribute("aria-disabled", "true");
                topBtn.setAttribute("tabindex", "-1");
                topBtn.removeAttribute("href");
            }
        }
    } catch (e) {
        console.error("Load collector info error:", e);
    }
}

async function uploadHostInvestigationZip() {
    const fileInput = document.getElementById("host-zip-uploader");
    const scopeEl = document.getElementById("host-zip-scope");
    const contextEl = document.getElementById("host-zip-context");
    const autoEl = document.getElementById("host-zip-autostart");
    const btn = document.getElementById("btn-upload-host-zip");
    const statusEl = document.getElementById("host-zip-status");

    if (!fileInput || !fileInput.files || fileInput.files.length === 0) {
        showToast("Please select a .zip host collection archive first.", "warning");
        return;
    }
    const file = fileInput.files[0];
    if (!file.name.toLowerCase().endsWith(".zip")) {
        showToast("Only .zip archives are supported for Host Investigation upload.", "warning");
        return;
    }

    const fd = new FormData();
    fd.append("file", file);
    fd.append("scope", scopeEl ? scopeEl.value : "ALL");
    fd.append("context_text", contextEl ? contextEl.value.trim() : "");
    fd.append("auto_start", autoEl && autoEl.checked ? "true" : "false");

    const progWrap = document.getElementById("host-zip-progress-wrap");
    const progLabel = document.getElementById("host-zip-progress-label");
    const progPct = document.getElementById("host-zip-progress-pct");
    const progFill = document.getElementById("host-zip-progress-fill");

    if (btn) btn.disabled = true;
    if (statusEl) statusEl.textContent = `Uploading ${file.name} (${humanBytes(file.size)})...`;
    if (progWrap) progWrap.style.display = "block";
    if (progLabel) progLabel.textContent = `Uploading ${file.name}...`;
    if (progPct) progPct.textContent = "0%";
    if (progFill) { progFill.style.width = "0%"; progFill.className = "iai-progress-fill active"; }

    try {
        const { status, data } = await new Promise((resolve, reject) => {
            const xhr = new XMLHttpRequest();
            xhr.open("POST", "/api/investigation/upload-host-zip", true);
            const csrf = document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";
            if (csrf) xhr.setRequestHeader("X-CSRFToken", csrf);
            xhr.upload.onprogress = (ev) => {
                if (ev.lengthComputable && ev.total > 0) {
                    const p = Math.min(95, Math.round((ev.loaded / ev.total) * 95));
                    if (progFill) progFill.style.width = `${p}%`;
                    if (progPct) progPct.textContent = `${p}%`;
                    if (p >= 95 && progLabel) progLabel.textContent = "Extracting & validating archive on server...";
                }
            };
            xhr.upload.onload = () => {
                if (progFill) progFill.style.width = "96%";
                if (progPct) progPct.textContent = "96%";
                if (progLabel) progLabel.textContent = "Extracting & validating archive on server...";
            };
            xhr.onload = () => {
                let parsed = {};
                try { parsed = JSON.parse(xhr.responseText || "{}"); } catch (_) {}
                resolve({ status: xhr.status, data: parsed });
            };
            xhr.onerror = () => reject(new Error("Network error during upload"));
            xhr.send(fd);
        });

        if (status < 200 || status >= 300 || !data.success) {
            const msg = data.error || "Failed to upload and extract host ZIP archive.";
            if (statusEl) statusEl.textContent = `Error: ${msg}`;
            if (progFill) progFill.className = "iai-progress-fill error";
            showToast(msg, "error");
            return;
        }

        if (progFill) { progFill.style.width = "100%"; progFill.className = "iai-progress-fill completed"; }
        if (progPct) progPct.textContent = "100%";
        if (progLabel) progLabel.textContent = `Extracted ${data.extracted_count} file(s)!`;

        const msg = `Created investigation ${data.staging_dir} (${data.extracted_count} files extracted).`
            + (data.auto_started ? " AI Swarm analysis started!" : " Ready in Existing Staging Sessions.");
        if (statusEl) statusEl.textContent = msg;
        showToast(msg, "success");
        fileInput.value = "";
        if (typeof loadExistingInvestigations === "function") loadExistingInvestigations(false);
        fetchStatus();
    } catch (e) {
        console.error("Host ZIP upload error:", e);
        if (statusEl) statusEl.textContent = "Upload request failed.";
        if (progFill) progFill.className = "iai-progress-fill error";
        showToast("Host ZIP upload request failed.", "error");
    } finally {
        if (btn) btn.disabled = false;
    }
}

// ==========================================
// HIGH-FREQUENCY THREAT-INTEL PACK UPLOADS (YARA, SIGMA, BASELINE, IOCs)
// ==========================================

async function fetchYaraPacks() {
    const body = document.getElementById("yara-packs-table-body");
    const empty = document.getElementById("yara-packs-empty");
    if (!body) return;
    try {
        const res = await fetch("/api/management/yara-packs");
        if (!res.ok) return;
        const data = await res.json();
        const packs = data.packs || [];
        body.innerHTML = "";
        if (empty) empty.style.display = packs.length === 0 ? "block" : "none";
        packs.forEach(p => {
            const tr = document.createElement("tr");
            const tdName = document.createElement("td"); tdName.className = "mono"; tdName.textContent = p.filename; tr.appendChild(tdName);
            const tdCnt = document.createElement("td"); tdCnt.textContent = String(p.rule_count || 0); tr.appendChild(tdCnt);
            const tdSize = document.createElement("td"); tdSize.textContent = humanBytes(p.size_bytes || 0); tr.appendChild(tdSize);
            const tdUpd = document.createElement("td"); tdUpd.textContent = (p.updated_at || "").slice(0, 19).replace("T", " "); tr.appendChild(tdUpd);
            const tdAct = document.createElement("td");
            const delBtn = document.createElement("button");
            delBtn.className = "btn btn-ghost btn-sm";
            delBtn.textContent = "Delete";
            delBtn.addEventListener("click", async () => {
                const ok = await showConfirm(`Delete YARA pack ${p.filename}?`, { title: "Delete YARA Pack", confirmLabel: "Delete", tone: "danger" });
                if (!ok) return;
                try {
                    const r = await fetch(`/api/management/yara-packs/${encodeURIComponent(p.filename)}`, { method: "DELETE" });
                    const d = await readJsonSafe(r);
                    if (!responseSucceeded(r, d)) showToast(d.error || "Delete failed.", "error");
                    else showToast(`Deleted ${p.filename}.`, "success");
                    fetchYaraPacks();
                } catch (e) {
                    showToast("Delete request failed.", "error");
                }
            });
            tdAct.appendChild(delBtn);
            tr.appendChild(tdAct);
            body.appendChild(tr);
        });
    } catch (e) {
        console.error("Fetch YARA packs error:", e);
    }
}

function openYaraUploadModal(target) {
    const sel = document.getElementById("yara-upload-target");
    if (sel && target) sel.value = target;
    const inp = document.getElementById("yara-upload-file");
    if (inp) inp.value = "";
    const st = document.getElementById("yara-upload-status");
    if (st) st.textContent = "";
    document.getElementById("yara-upload-modal-overlay").classList.add("open");
}
function closeYaraUploadModal() {
    document.getElementById("yara-upload-modal-overlay").classList.remove("open");
}
async function submitYaraUpload() {
    const inp = document.getElementById("yara-upload-file");
    const target = (document.getElementById("yara-upload-target") || {}).value || "pack";
    const st = document.getElementById("yara-upload-status");
    if (!inp || !inp.files || !inp.files.length) { showToast("Select a .yar, .yara, or .zip file.", "warning"); return; }
    const fd = new FormData();
    fd.append("file", inp.files[0]);
    fd.append("target", target);
    if (st) st.textContent = "Validating and compiling YARA rules...";
    try {
        const res = await fetch("/api/management/yara-rules/upload", { method: "POST", body: fd });
        const data = await res.json();
        if (!res.ok || !data.success) {
            const msg = data.error || "YARA upload failed.";
            if (st) st.textContent = msg;
            showToast(msg, "error");
            return;
        }
        showToast(`Uploaded ${(data.saved || []).length} YARA file(s) and hot-reloaded engine.`, "success");
        closeYaraUploadModal();
        fetchYaraPacks();
        fetchYaraRules();
    } catch (e) {
        showToast("YARA upload request failed.", "error");
    }
}

function openSigmaUploadModal() {
    const inp = document.getElementById("sigma-upload-file");
    if (inp) inp.value = "";
    const st = document.getElementById("sigma-upload-status");
    if (st) st.textContent = "";
    document.getElementById("sigma-upload-modal-overlay").classList.add("open");
}
function closeSigmaUploadModal() {
    document.getElementById("sigma-upload-modal-overlay").classList.remove("open");
}
async function submitSigmaUpload() {
    const inp = document.getElementById("sigma-upload-file");
    const overwrite = !!(document.getElementById("sigma-upload-overwrite") || {}).checked;
    const st = document.getElementById("sigma-upload-status");
    if (!inp || !inp.files || !inp.files.length) { showToast("Select a .yml, .yaml, or .zip file.", "warning"); return; }
    const fd = new FormData();
    fd.append("file", inp.files[0]);
    fd.append("overwrite", overwrite ? "true" : "false");
    if (st) st.textContent = "Validating and importing Sigma rules...";
    try {
        const res = await fetch("/api/management/sigma-rules/upload", { method: "POST", body: fd });
        const data = await res.json();
        if (!res.ok || !data.success) {
            showToast(data.error || "Sigma upload failed.", "error");
            if (st) st.textContent = data.error || "Sigma upload failed.";
            return;
        }
        showToast(`Sigma import: ${data.imported} added, ${data.updated} updated, ${data.skipped} skipped.`, "success");
        closeSigmaUploadModal();
        fetchSigmaRules();
    } catch (e) {
        showToast("Sigma upload request failed.", "error");
    }
}

async function loadBundledSigmaPack() {
    try {
        showToast("Loading bundled SigmaHQ Windows/Sysmon pack...", "info");
        const res = await fetch("/api/management/sigma-rules/load-bundled", { method: "POST" });
        const data = await res.json();
        if (!res.ok || !data.success) { showToast(data.error || "Failed to load SigmaHQ pack.", "error"); return; }
        showToast(`SigmaHQ Pack loaded: ${data.imported} added, ${data.skipped} already present.`, "success");
        fetchSigmaRules();
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

function openBaselineUploadModal() {
    const inp = document.getElementById("baseline-upload-file");
    if (inp) inp.value = "";
    document.getElementById("baseline-upload-modal-overlay").classList.add("open");
}
function closeBaselineUploadModal() {
    document.getElementById("baseline-upload-modal-overlay").classList.remove("open");
}
async function submitBaselineFileUpload() {
    const inp = document.getElementById("baseline-upload-file");
    const reason = (document.getElementById("baseline-upload-reason") || {}).value || "Golden-image baseline upload";
    const domain = (document.getElementById("baseline-upload-domain")?.value || "").trim();
    const domainColor = document.getElementById("baseline-upload-color")?.value || "#0d9488";
    if (!inp || !inp.files || !inp.files.length) { showToast("Select a .txt or .csv hash file.", "warning"); return; }
    const fd = new FormData();
    fd.append("file", inp.files[0]);
    fd.append("description_reason", reason);
    if (domain) fd.append("domain", domain);
    if (domainColor) fd.append("domain_color", domainColor);
    try {
        const res = await fetch("/api/management/exclusions/upload-baseline", { method: "POST", body: fd });
        const data = await res.json();
        if (!res.ok || !data.success) { showToast(data.error || "Baseline upload failed.", "error"); return; }
        showToast(`Imported ${data.created_count} baseline hash(es) (${data.skipped_count} duplicates skipped).`, "success");
        closeBaselineUploadModal();
        fetchBaselineHashes();
    } catch (e) {
        showToast("Baseline upload request failed.", "error");
    }
}

let mgmtIocsCache = [];

async function fetchMgmtIocs() {
    const body = document.getElementById("mgmt-iocs-table-body");
    if (!body) return;
    try {
        const res = await fetch("/api/iocs");
        if (!res.ok) return;
        const data = await res.json();
        mgmtIocsCache = data.iocs || [];
        renderMgmtIocsTable();
    } catch (e) {
        console.error("Fetch management IOCs error:", e);
    }
}

function renderMgmtIocsTable() {
    const body = document.getElementById("mgmt-iocs-table-body");
    const empty = document.getElementById("mgmt-iocs-empty");
    const countEl = document.getElementById("mgmt-iocs-count");
    if (!body) return;
    const q = ((document.getElementById("mgmt-iocs-search") || {}).value || "").trim().toLowerCase();
    const filtered = q
        ? mgmtIocsCache.filter(i => `${i.ioc_type} ${i.value} ${i.notes || ""} ${i.tlp}`.toLowerCase().includes(q))
        : mgmtIocsCache;
    if (countEl) countEl.textContent = String(filtered.length);
    body.innerHTML = "";
    if (empty) empty.style.display = filtered.length === 0 ? "block" : "none";
    filtered.slice(0, 300).forEach(ioc => {
        const tr = document.createElement("tr");
        const tdType = document.createElement("td"); tdType.textContent = ioc.ioc_type; tr.appendChild(tdType);
        const tdVal = document.createElement("td"); tdVal.className = "mono"; tdVal.textContent = ioc.value; tr.appendChild(tdVal);
        const tdTlp = document.createElement("td"); tdTlp.textContent = (ioc.tlp || "amber").toUpperCase(); tr.appendChild(tdTlp);
        const tdNotes = document.createElement("td"); tdNotes.textContent = ioc.notes || ""; tr.appendChild(tdNotes);
        const tdBy = document.createElement("td"); tdBy.textContent = ioc.added_by || ""; tr.appendChild(tdBy);
        const tdAct = document.createElement("td");
        const delBtn = document.createElement("button");
        delBtn.className = "btn btn-ghost btn-sm";
        delBtn.textContent = "Delete";
        delBtn.addEventListener("click", async () => {
            try {
                const r = await fetch(`/api/iocs/${encodeURIComponent(ioc.ioc_id)}`, { method: "DELETE" });
                const d = await readJsonSafe(r);
                if (!responseSucceeded(r, d)) {
                    showToast(d.error || "Could not delete IOC.", "error");
                    return;
                }
                fetchMgmtIocs();
            } catch (e) {
                showToast("Could not delete IOC.", "error");
            }
        });
        tdAct.appendChild(delBtn);
        tr.appendChild(tdAct);
        body.appendChild(tr);
    });
}

async function submitManualMgmtIoc() {
    const valEl = document.getElementById("mgmt-ioc-value");
    const typeEl = document.getElementById("mgmt-ioc-type");
    const tlpEl = document.getElementById("mgmt-ioc-tlp");
    const notesEl = document.getElementById("mgmt-ioc-notes");
    const value = (valEl ? valEl.value : "").trim();
    if (!value) { showToast("Enter an IOC value.", "warning"); return; }
    try {
        const res = await fetch("/api/management/iocs/manual", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                value,
                ioc_type: typeEl ? typeEl.value : "",
                tlp: tlpEl ? tlpEl.value : "amber",
                notes: notesEl ? notesEl.value.trim() : "",
            }),
        });
        const data = await res.json();
        if (!res.ok || !data.success) { showToast(data.error || "Could not add IOC.", "error"); return; }
        showToast("IOC added to threat-intel library.", "success");
        if (valEl) valEl.value = "";
        if (notesEl) notesEl.value = "";
        fetchMgmtIocs();
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

async function submitUploadMgmtIocs() {
    const inp = document.getElementById("mgmt-ioc-file");
    const tlp = (document.getElementById("mgmt-ioc-upload-tlp") || {}).value || "amber";
    const notes = (document.getElementById("mgmt-ioc-upload-notes") || {}).value || "";
    if (!inp || !inp.files || !inp.files.length) { showToast("Select a .csv, .txt, or .json IOC feed file.", "warning"); return; }
    const fd = new FormData();
    fd.append("file", inp.files[0]);
    fd.append("tlp", tlp);
    fd.append("notes", notes);
    try {
        const res = await fetch("/api/management/iocs/upload", { method: "POST", body: fd });
        const data = await res.json();
        if (!res.ok || !data.success) { showToast(data.error || "IOC upload failed.", "error"); return; }
        showToast(`Imported ${data.imported} IOC(s) (${data.skipped} duplicates skipped).`, "success");
        inp.value = "";
        fetchMgmtIocs();
    } catch (e) {
        showToast("IOC upload request failed.", "error");
    }
}

async function loadBundledIocPack() {
    try {
        showToast("Loading bundled abuse.ch / Threat-Intel IOC pack...", "info");
        const res = await fetch("/api/management/iocs/load-bundled", { method: "POST" });
        const data = await res.json();
        if (!res.ok || !data.success) { showToast(data.error || "Failed to load IOC pack.", "error"); return; }
        showToast(`Threat-Intel Pack loaded: ${data.imported} added, ${data.skipped} already present.`, "success");
        fetchMgmtIocs();
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

async function clearAllMgmtIocs() {
    const ok = await showConfirm("Delete ALL stored IOCs from the local library?", {
        title: "Clear IOC Library", confirmLabel: "Clear All", tone: "danger"
    });
    if (!ok) return;
    try {
        const res = await fetch("/api/management/iocs/clear", { method: "POST" });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) { showToast(data.error || "Failed to clear IOCs.", "error"); return; }
        showToast(`Cleared ${data.deleted} IOC(s).`, "warning");
        fetchMgmtIocs();
    } catch (e) {
        showToast("Clear IOCs request failed.", "error");
    }
}

// ==========================================
// VOLATILITY 3 OFFLINE SYMBOLS MANAGER
// ==========================================

function escapeHtml(val) {
    return String(val == null ? "" : val)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function copyTextToClipboard(text, successMsg) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => {
            showToast(successMsg || "Copied to clipboard.", "success");
        }).catch(() => {
            _fallbackCopyText(text, successMsg);
        });
    } else {
        _fallbackCopyText(text, successMsg);
    }
}

function _fallbackCopyText(text, successMsg) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
        document.execCommand("copy");
        showToast(successMsg || "Copied to clipboard.", "success");
    } catch (e) {
        showToast("Copy failed -- please copy manually.", "warning");
    }
    document.body.removeChild(ta);
}

function renderDashboardMissingSymbols(missingList) {
    const banner = document.getElementById("vol-missing-symbol-banner");
    const body = document.getElementById("vol-missing-symbol-banner-body");
    const copyBtn = document.getElementById("btn-banner-copy-symbol-url");
    if (!banner || !body) return;
    if (!Array.isArray(missingList) || missingList.length === 0) {
        banner.style.display = "none";
        return;
    }
    const item = missingList[0];
    banner.style.display = "block";
    if (item.pdb_name && item.guid) {
        body.innerHTML =
            `Memory dump <code>${escapeHtml(item.image_name || "image")}</code> requires Windows kernel symbol ` +
            `<code>${escapeHtml(item.pdb_name)}</code> (GUID: <code>${escapeHtml(item.guid)}</code>, Age: <code>${escapeHtml(item.age || "1")}</code>). ` +
            `Download the <code>.pdb</code> on an internet-connected PC and drag it into <strong>System Management &rarr; Volatility 3 Symbols</strong> (IAI converts it offline automatically).`;
        if (copyBtn && item.download_url) {
            copyBtn.style.display = "inline-flex";
            copyBtn.onclick = () => copyTextToClipboard(item.download_url, "Microsoft Symbol URL copied!");
        }
    } else {
        body.innerHTML =
            `Volatility 3 could not match an offline Windows symbol table for <code>${escapeHtml(item.image_name || "memory dump")}</code>. ` +
            `Upload the matching <code>.pdb</code>, <code>.json.xz</code>, or <code>windows.zip</code> in <strong>System Management &rarr; Volatility 3 Symbols</strong>.`;
        if (copyBtn) copyBtn.style.display = "none";
    }
}

async function refreshMissingSymbolsBadge() {
    try {
        const res = await fetch("/api/management/vol-symbols");
        if (!res.ok) return;
        const data = await res.json();
        const badge = document.getElementById("mgmt-missing-symbols-badge");
        const count = Array.isArray(data.missing) ? data.missing.length : 0;
        if (badge) {
            badge.textContent = String(count);
            badge.style.display = count > 0 ? "inline-block" : "none";
        }
    } catch (e) {}
}

function initVolSymbolsDropzone() {
    const dz = document.getElementById("vol-symbol-dropzone");
    const input = document.getElementById("vol-symbol-file-input");
    if (!dz || !input || dz.dataset.bound === "1") return;
    dz.dataset.bound = "1";

    dz.addEventListener("click", () => input.click());
    dz.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            input.click();
        }
    });
    dz.addEventListener("dragover", (e) => {
        e.preventDefault();
        dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
        e.preventDefault();
        dz.classList.remove("dragover");
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            uploadVolSymbolFiles(e.dataTransfer.files);
        }
    });
    input.addEventListener("change", () => {
        if (input.files && input.files.length > 0) {
            uploadVolSymbolFiles(input.files);
            input.value = "";
        }
    });
}

async function loadVolSymbols() {
    try {
        const res = await fetch("/api/management/vol-symbols");
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) return;
        renderVolSymbolsPage(data);
    } catch (e) {}
}

function renderVolSymbolsPage(data) {
    const badge = document.getElementById("mgmt-missing-symbols-badge");
    const missing = Array.isArray(data.missing) ? data.missing : [];
    if (badge) {
        badge.textContent = String(missing.length);
        badge.style.display = missing.length > 0 ? "inline-block" : "none";
    }

    // 1. Missing symbols alert panel
    const missingPanel = document.getElementById("vol-missing-symbols-panel");
    const missingList = document.getElementById("vol-missing-symbols-list");
    const missingCount = document.getElementById("vol-missing-count-label");
    if (missingPanel && missingList) {
        if (missing.length === 0) {
            missingPanel.style.display = "none";
        } else {
            missingPanel.style.display = "block";
            if (missingCount) missingCount.textContent = `${missing.length} pending`;
            missingList.innerHTML = missing.map((m) => {
                const keyAttr = escapeHtml(m.key || "");
                const urlBlock = m.download_url ? `
                    <div class="vol-url-row">
                        <div class="vol-url-code">${escapeHtml(m.download_url)}</div>
                        <button type="button" class="btn btn-primary btn-sm" data-copy-url="${escapeHtml(m.download_url)}" onclick="copyTextToClipboard(this.dataset.copyUrl, 'Microsoft Symbol URL copied!')">Copy Download URL</button>
                    </div>
                ` : "";
                const cmdBlock = m.pdbconv_cmd ? `
                    <details style="margin-top:0.5rem;">
                        <summary class="form-hint" style="cursor:pointer;">Optional: pdbconv.py CLI command (if converting on an online PC)</summary>
                        <div class="vol-url-row" style="margin-top:0.35rem;">
                            <div class="vol-url-code">${escapeHtml(m.pdbconv_cmd)}</div>
                            <button type="button" class="btn btn-outline btn-sm" data-copy-cmd="${escapeHtml(m.pdbconv_cmd)}" onclick="copyTextToClipboard(this.dataset.copyCmd, 'pdbconv command copied!')">Copy CLI</button>
                        </div>
                    </details>
                ` : "";
                return `
                    <div class="vol-missing-card">
                        <div class="flex-between" style="gap:0.5rem; flex-wrap:wrap;">
                            <div>
                                <strong>${escapeHtml(m.pdb_name || "Windows Kernel Symbol")}</strong>
                                <span class="form-hint" style="margin-left:0.5rem;">from dump <code>${escapeHtml(m.image_name || "unknown")}</code> (${escapeHtml(m.plugin || "windows.info")})</span>
                            </div>
                            <button type="button" class="btn btn-ghost btn-sm" data-dismiss-key="${keyAttr}" onclick="dismissMissingVolSymbol(this.dataset.dismissKey)">Dismiss</button>
                        </div>
                        <div class="vol-missing-meta">
                            ${m.guid ? `<span><strong>GUID:</strong> <code>${escapeHtml(m.guid)}</code></span>` : ""}
                            ${m.age ? `<span><strong>Age:</strong> <code>${escapeHtml(m.age)}</code></span>` : ""}
                            ${m.guid_age ? `<span><strong>GUID+Age:</strong> <code>${escapeHtml(m.guid_age)}</code></span>` : ""}
                        </div>
                        ${urlBlock}
                        ${cmdBlock}
                    </div>
                `;
            }).join("");
        }
    }

    // 2. Custom installed symbols table
    const customDirLbl = document.getElementById("vol-custom-dir-label");
    if (customDirLbl && data.custom_dir) customDirLbl.textContent = data.custom_dir;

    const customTbody = document.getElementById("vol-custom-symbols-tbody");
    const customEmpty = document.getElementById("vol-custom-symbols-empty");
    const custom = Array.isArray(data.custom) ? data.custom : [];
    if (customTbody) {
        if (custom.length === 0) {
            customTbody.innerHTML = "";
            if (customEmpty) customEmpty.style.display = "block";
        } else {
            if (customEmpty) customEmpty.style.display = "none";
            customTbody.innerHTML = custom.map((s) => `
                <tr>
                    <td><span class="role-badge">${escapeHtml(s.os_type)}</span></td>
                    <td class="mono">${escapeHtml(s.pdb_name)}</td>
                    <td class="mono">${escapeHtml(s.filename)}</td>
                    <td>${escapeHtml(String(s.size_kb))} KB</td>
                    <td class="form-hint">${escapeHtml((s.modified_at || "").replace("T", " ").slice(0, 19))}</td>
                    <td>
                        <button type="button" class="btn btn-danger btn-sm" data-rel="${escapeHtml(s.rel_path)}" onclick="deleteVolSymbol(this.dataset.rel)">Delete</button>
                    </td>
                </tr>
            `).join("");
        }
    }

    // 3. Bundled symbol packs table
    const bundledDirLbl = document.getElementById("vol-bundled-dir-label");
    if (bundledDirLbl) bundledDirLbl.textContent = data.bundled_dir || "Not bundled";
    const bundledTbody = document.getElementById("vol-bundled-symbols-tbody");
    const bundled = Array.isArray(data.bundled) ? data.bundled : [];
    if (bundledTbody) {
        if (bundled.length === 0) {
            bundledTbody.innerHTML = `<tr><td colspan="3" class="form-hint">No bundled symbol packs found in tools/volatility_symbols/.</td></tr>`;
        } else {
            bundledTbody.innerHTML = bundled.map((b) => `
                <tr>
                    <td class="mono">${escapeHtml(b.filename)}</td>
                    <td>${escapeHtml(String(b.size_mb))} MB</td>
                    <td><span class="role-badge" style="color: var(--state-green); border-color: var(--state-green);">Active (Offline)</span></td>
                </tr>
            `).join("");
        }
    }
}

async function uploadVolSymbolFiles(fileList) {
    const statusEl = document.getElementById("vol-symbol-upload-status");
    const osHint = document.getElementById("vol-symbol-os-hint")?.value || "auto";
    const files = Array.from(fileList || []);
    if (files.length === 0) return;

    const hasPdb = files.some((f) => f.name.toLowerCase().endsWith(".pdb"));
    if (statusEl) {
        statusEl.textContent = hasPdb
            ? `Uploading & converting ${files.length} file(s) offline (PDB -> ISF .json.xz)...`
            : `Uploading & installing ${files.length} symbol file(s)...`;
    }

    const fd = new FormData();
    fd.append("os_hint", osHint);
    files.forEach((f) => fd.append("file", f));

    try {
        const res = await fetch("/api/management/vol-symbols/upload", {
            method: "POST",
            body: fd,
        });
        const data = await readJsonSafe(res);
        if (!res.ok && (!data.results || data.results.length === 0)) {
            const errMsg = data.error || "Symbol upload failed.";
            if (statusEl) statusEl.textContent = errMsg;
            showToast(errMsg, "error");
            return;
        }
        const okCount = (data.results || []).length;
        const errCount = (data.errors || []).length;
        const msg = errCount > 0
            ? `Installed ${okCount} symbol(s); ${errCount} failed (${data.errors[0].error}).`
            : (data.results[0]?.message || `Installed ${okCount} symbol file(s) successfully!`);
        if (statusEl) statusEl.textContent = msg;
        showToast(msg, errCount > 0 ? "warning" : "success");
        renderVolSymbolsPage(data);
    } catch (e) {
        if (statusEl) statusEl.textContent = "Upload request failed.";
        showToast("Symbol upload request failed.", "error");
    }
}

async function deleteVolSymbol(relPath) {
    const ok = await showConfirm(`Remove custom symbol "${relPath}"?`, {
        title: "Delete Symbol", confirmLabel: "Delete", tone: "danger"
    });
    if (!ok) return;
    try {
        const res = await fetch("/api/management/vol-symbols/delete", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ rel_path: relPath }),
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast(data.error || "Failed to delete symbol.", "error");
            return;
        }
        showToast("Symbol deleted.", "info");
        renderVolSymbolsPage(data);
    } catch (e) {
        showToast("Delete symbol request failed.", "error");
    }
}

async function dismissMissingVolSymbol(key) {
    try {
        const res = await fetch("/api/management/vol-symbols/dismiss-missing", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ key }),
        });
        const data = await readJsonSafe(res);
        if (responseSucceeded(res, data)) {
            renderVolSymbolsPage(data);
        }
    } catch (e) {}
}

// ==========================================
// FINDINGS: SEND SUSPICIOUS FILE TO MALWARE ANALYSIS (YES / NO)
// ==========================================

function buildFindingFileAnalysisPrompt(f) {
    const info = f.file_analysis_prompt || {};
    if (!info.eligible) return null;
    const fname = info.filename || "suspicious file";
    const decision = info.decision;

    const bar = document.createElement("div");
    bar.addEventListener("click", (e) => e.stopPropagation());

    if (decision === "sent") {
        bar.className = "finding-file-prompt sent";
        bar.innerHTML = `<span><strong>&#10003; Sent to File &amp; Malware Analysis:</strong> <code>${escapeHtml(fname)}</code></span>`;
        return bar;
    }
    if (decision === "declined") {
        bar.className = "finding-file-prompt declined";
        bar.innerHTML = `<span>Skipped File Analysis for <code>${escapeHtml(fname)}</code></span>`;
        const undoBtn = document.createElement("button");
        undoBtn.type = "button";
        undoBtn.className = "btn btn-ghost btn-sm";
        undoBtn.textContent = "Analyze anyway";
        undoBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            submitFindingFileAnalysisDecision(f.finding_id, "yes");
        });
        bar.appendChild(undoBtn);
        return bar;
    }

    bar.className = "finding-file-prompt";
    const textSpan = document.createElement("span");
    textSpan.innerHTML = `Suspicious file <code>${escapeHtml(fname)}</code> &mdash; send to <strong>File &amp; Malware Analysis</strong>?`;
    bar.appendChild(textSpan);

    const actions = document.createElement("div");
    actions.className = "finding-file-prompt-actions";

    const yesBtn = document.createElement("button");
    yesBtn.type = "button";
    yesBtn.className = "btn btn-primary btn-sm";
    yesBtn.textContent = "Yes";
    yesBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        submitFindingFileAnalysisDecision(f.finding_id, "yes");
    });

    const noBtn = document.createElement("button");
    noBtn.type = "button";
    noBtn.className = "btn btn-outline btn-sm";
    noBtn.textContent = "No";
    noBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        submitFindingFileAnalysisDecision(f.finding_id, "no");
    });

    actions.appendChild(yesBtn);
    actions.appendChild(noBtn);
    bar.appendChild(actions);
    return bar;
}

function _promptUploadForFindingFileAnalysis(findingId, expectedFilename) {
    const picker = document.createElement("input");
    picker.type = "file";
    picker.style.display = "none";
    document.body.appendChild(picker);
    picker.addEventListener("change", async () => {
        const file = picker.files && picker.files[0];
        document.body.removeChild(picker);
        if (!file) return;
        const stagingDir = currentState.active_investigation_id;
        if (!stagingDir) {
            showToast("No active investigation.", "warning");
            return;
        }
        try {
            const fd = new FormData();
            fd.append("staging_dir", stagingDir);
            fd.append("file", file);
            const upRes = await fetch("/api/upload/extract", { method: "POST", body: fd });
            const upData = await readJsonSafe(upRes);
            if (!responseSucceeded(upRes, upData)) {
                showToast(upData.error || "File upload failed.", "error");
                return;
            }
            const runRes = await fetch("/api/investigation/analyze-files", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    staging_dir: stagingDir,
                    filenames: [file.name || expectedFilename],
                    finding_id: findingId,
                }),
            });
            const runData = await readJsonSafe(runRes);
            if (responseSucceeded(runRes, runData)) {
                showToast(`Uploaded '${file.name}' — File & Malware Analysis started!`, "success");
                await fetchFindings();
                if (currentDrawerFindingId === findingId) openFindingDrawer(findingId);
            }
        } catch (e) {
            showToast("Upload & analyze failed.", "error");
        }
    });
    picker.click();
}

async function submitFindingFileAnalysisDecision(findingId, decision) {
    try {
        const res = await fetch(`/api/findings/${encodeURIComponent(findingId)}/file-analysis-decision`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ decision }),
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            showToast(data.error || "Action failed.", "error");
            return;
        }
        if (data.needs_upload) {
            showToast(data.message || "File not staged locally -- choose the file to upload & analyze.", "info");
            _promptUploadForFindingFileAnalysis(findingId, data.filename || "suspicious_file");
            return;
        }
        if (decision === "yes") {
            showToast(data.message || "Sent to File & Malware Analysis agent!", "success");
        } else {
            showToast("Skipped File Analysis for this finding.", "info");
        }
        await fetchFindings();
        if (currentDrawerFindingId === findingId) openFindingDrawer(findingId);
    } catch (e) {
        showToast("Request failed.", "error");
    }
}

// ==========================================
// LIVE INVESTIGATION LOG STREAM — AI COPILOT
// ==========================================

let logCopilotHistory = [];
let logCopilotBusy = false;

function _syncLogCopilotToggleBtn() {
    const grid = document.getElementById("log-copilot-grid");
    const btn = document.getElementById("btn-toggle-log-copilot");
    if (!grid || !btn) return;
    const collapsed = grid.classList.contains("copilot-collapsed");
    btn.title = collapsed ? "Expand IAI Copilot" : "Minimize IAI Copilot";
    btn.classList.toggle("btn-primary", collapsed);
    btn.classList.toggle("btn-outline", !collapsed);
}

function toggleLogCopilot() {
    const grid = document.getElementById("log-copilot-grid");
    if (!grid) return;
    grid.classList.toggle("copilot-collapsed");
    try {
        localStorage.setItem("iai_log_copilot_minimized", grid.classList.contains("copilot-collapsed") ? "1" : "0");
    } catch (e) {}
    _syncLogCopilotToggleBtn();
}

function minimizeLogCopilot() {
    const grid = document.getElementById("log-copilot-grid");
    if (!grid) return;
    grid.classList.add("copilot-collapsed");
    try { localStorage.setItem("iai_log_copilot_minimized", "1"); } catch (e) {}
    _syncLogCopilotToggleBtn();
}

// Sizes the log/Copilot grid to exactly the remaining viewport space below
// it, so the dashboard's active-investigation view fits on screen without
// needing to scroll the page itself -- only the log stream and Copilot
// chat (both already overflow-y:auto) scroll internally. Below the grid's
// own 1080px stacking breakpoint the two panels stack vertically instead of
// side-by-side, where a single shared "remaining height" no longer makes
// sense for both -- the CSS media query's own fixed min/max heights take
// over there instead, and this clears any inline override so they apply.
function fitLogCopilotGridToViewport() {
    const grid = document.getElementById("log-copilot-grid");
    if (!grid || grid.offsetParent === null) return; // not on this page / not visible

    if (window.innerWidth <= 1080) {
        grid.style.height = "";
        return;
    }
    const top = grid.getBoundingClientRect().top;
    const container = document.querySelector(".main-container");
    const bottomPad = container ? parseFloat(getComputedStyle(container).paddingBottom) || 0 : 0;
    const available = window.innerHeight - top - bottomPad;
    grid.style.height = `${Math.max(320, Math.min(available, 900))}px`;
}

document.addEventListener("DOMContentLoaded", () => {
    const grid = document.getElementById("log-copilot-grid");
    if (grid) {
        try {
            if (localStorage.getItem("iai_log_copilot_minimized") === "1") {
                grid.classList.add("copilot-collapsed");
            }
        } catch (e) {}
        _syncLogCopilotToggleBtn();
        loadLogCopilotHistory();
        fitLogCopilotGridToViewport();
        window.addEventListener("resize", fitLogCopilotGridToViewport);
    }
});

async function loadLogCopilotHistory() {
    // Conversation history is kept server-side (bridge.copilot_history) so
    // it survives a page navigation/reload instead of a plain JS variable
    // that gets wiped the instant this server-rendered page is replaced.
    try {
        const res = await fetch("/api/investigation/log-chat/history");
        if (!res.ok) return;
        const data = await res.json();
        const history = Array.isArray(data.history) ? data.history : [];
        if (!history.length) return;
        logCopilotHistory = history.slice(-16);
        const welcome = document.getElementById("log-copilot-welcome");
        if (welcome) welcome.style.display = "none";
        history.forEach((turn) => {
            if (turn && (turn.role === "user" || turn.role === "assistant") && typeof turn.content === "string") {
                appendLogCopilotMessage(turn.role, turn.content);
            }
        });
    } catch (e) {}
}

async function clearLogCopilot() {
    logCopilotHistory = [];
    const box = document.getElementById("log-copilot-messages");
    if (box) {
        box.querySelectorAll(".log-copilot-msg").forEach((el) => el.remove());
        const welcome = document.getElementById("log-copilot-welcome");
        if (welcome) welcome.style.display = "block";
    }
    try { await fetch("/api/investigation/log-chat/clear", { method: "POST" }); } catch (e) {}
}

function formatSummaryMarkdown(rawText) {
    // Small standalone renderer for the AI Summary modal (headers + bullet
    // lists + inline bold/code) -- separate from formatCopilotMarkdown so
    // the already-working chat bubble rendering is never touched here.
    let text = escapeHtml(rawText || "");
    text = text.replace(/`([^`\n]+)`/g, "<code>$1</code>");
    text = text.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
    const lines = text.split("\n");
    const out = [];
    let inList = false;
    for (const line of lines) {
        const h = line.match(/^(#{1,3})\s+(.*)$/);
        if (h) {
            if (inList) { out.push("</ul>"); inList = false; }
            const level = h[1].length + 2; // # -> h3, ## -> h4, ### -> h5
            out.push(`<h${level}>${h[2]}</h${level}>`);
            continue;
        }
        const li = line.match(/^[-*]\s+(.*)$/);
        if (li) {
            if (!inList) { out.push("<ul>"); inList = true; }
            out.push(`<li>${li[1]}</li>`);
            continue;
        }
        if (inList && line.trim() === "") { out.push("</ul>"); inList = false; }
        if (line.trim() !== "") out.push(`<p>${line}</p>`);
    }
    if (inList) out.push("</ul>");
    return out.join("\n");
}

async function generateFindingsSummary() {
    const overlay = document.getElementById("ai-summary-modal-overlay");
    const body = document.getElementById("ai-summary-body");
    if (!overlay || !body) return;
    overlay.classList.add("open");
    body.innerHTML = '<div class="empty-state">Generating summary' +
        '<span class="log-copilot-typing"><span></span><span></span><span></span></span></div>';
    try {
        const res = await fetch("/api/findings/ai-summary", { method: "POST" });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            body.innerHTML = `<div class="empty-state">${escapeHtml(data.error || "Could not generate a summary.")}</div>`;
            return;
        }
        body.innerHTML = formatSummaryMarkdown(data.summary_markdown || "");
    } catch (e) {
        body.innerHTML = '<div class="empty-state">Request failed.</div>';
    }
}

function closeAiSummaryModal() {
    const overlay = document.getElementById("ai-summary-modal-overlay");
    if (overlay) overlay.classList.remove("open");
}

function formatCopilotMarkdown(rawText) {
    let text = escapeHtml(rawText || "");
    text = text.replace(/```[a-zA-Z0-9_-]*\n([\s\S]*?)```/g, (_, code) => `<pre><code>${code}</code></pre>`);
    text = text.replace(/`([^`\n]+)`/g, "<code>$1</code>");
    text = text.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
    text = text.replace(/\n/g, "<br>");
    return text;
}

function appendLogCopilotMessage(role, content, isError = false) {
    const box = document.getElementById("log-copilot-messages");
    if (!box) return null;
    const welcome = document.getElementById("log-copilot-welcome");
    if (welcome) welcome.style.display = "none";

    const div = document.createElement("div");
    div.className = `log-copilot-msg ${isError ? "error" : role}`;
    if (role === "assistant" && !isError) {
        div.innerHTML = formatCopilotMarkdown(content);
    } else {
        div.textContent = content;
    }
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
    return div;
}

function appendLogCopilotThinking() {
    const box = document.getElementById("log-copilot-messages");
    if (!box) return null;
    const welcome = document.getElementById("log-copilot-welcome");
    if (welcome) welcome.style.display = "none";

    const div = document.createElement("div");
    div.className = "log-copilot-msg assistant log-copilot-thinking-msg";
    div.innerHTML =
        'Reading live logs &amp; investigation context' +
        '<span class="log-copilot-typing"><span></span><span></span><span></span></span>';
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
    return div;
}

function askLogCopilotQuick(promptText) {
    const input = document.getElementById("log-copilot-input");
    if (input) input.value = promptText;
    sendLogCopilotMessage();
}

async function sendLogCopilotMessage() {
    if (logCopilotBusy) return;
    const input = document.getElementById("log-copilot-input");
    const btn = document.getElementById("btn-send-log-copilot");
    const pill = document.getElementById("log-copilot-context-pill");
    if (!input) return;

    const message = input.value.trim();
    if (!message) return;

    input.value = "";
    appendLogCopilotMessage("user", message);
    const thinkingEl = appendLogCopilotThinking();
    const thinkingShownAt = Date.now();
    // A response that comes back in well under one bounce cycle (fast local
    // LLM, or an immediate error) removed the dots before they were ever
    // perceptible -- always let them show for at least this long.
    const MIN_THINKING_MS = 650;
    const removeThinking = async () => {
        const elapsed = Date.now() - thinkingShownAt;
        if (elapsed < MIN_THINKING_MS) {
            await new Promise(r => setTimeout(r, MIN_THINKING_MS - elapsed));
        }
        if (thinkingEl) thinkingEl.remove();
    };

    logCopilotBusy = true;
    if (btn) { btn.disabled = true; btn.textContent = "..."; }

    try {
        const res = await fetch("/api/investigation/log-chat", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                message,
                history: logCopilotHistory.slice(-8),
            }),
        });
        const data = await readJsonSafe(res);
        await removeThinking();

        if (!responseSucceeded(res, data)) {
            appendLogCopilotMessage("assistant", data.error || "Could not get a response from IAI Copilot.", true);
            return;
        }
        const reply = data.reply || "(Empty response)";
        appendLogCopilotMessage("assistant", reply);
        logCopilotHistory.push({ role: "user", content: message });
        logCopilotHistory.push({ role: "assistant", content: reply });
        if (logCopilotHistory.length > 16) {
            logCopilotHistory = logCopilotHistory.slice(-16);
        }
        if (pill && data.context_stats) {
            const cs = data.context_stats;
            pill.textContent = `Read ${cs.logs_included}/${cs.logs_total} logs · ${cs.findings_total} findings · ${data.model || "LLM"}`;
        }
    } catch (e) {
        await removeThinking();
        appendLogCopilotMessage("assistant", "Network error reaching /api/investigation/log-chat.", true);
    } finally {
        logCopilotBusy = false;
        if (btn) { btn.disabled = false; btn.textContent = "Send"; }
        input.focus();
    }
}

// ==========================================
// GHIDRA MCP CONFIG (MANAGEMENT -> LLM TAB)
// ==========================================

async function fetchGhidraConfig() {
    try {
        const res = await fetch("/api/management/ghidra-config");
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) return;
        const urlEl = document.getElementById("ghidra-mcp-url");
        const cmdEl = document.getElementById("ghidra-mcp-command");
        const badge = document.getElementById("ghidra-status-badge");
        if (urlEl) urlEl.value = data.ghidra_mcp_url || "";
        if (cmdEl) cmdEl.value = data.ghidra_mcp_command || "";
        if (badge) {
            if (data.mode === "custom_external") {
                badge.textContent = `Custom Ghidra MCP (${data.active_transport})`;
            } else {
                badge.textContent = data.ghidra_headless_detected
                    ? "Auto-MCP (Ghidra Headless)"
                    : "Auto-MCP (Built-in PE RE)";
            }
            badge.style.color = "var(--state-green)";
        }
    } catch (e) {}
}

async function saveGhidraConfig() {
    const url = document.getElementById("ghidra-mcp-url")?.value.trim() || "";
    const cmd = document.getElementById("ghidra-mcp-command")?.value.trim() || "";
    const out = document.getElementById("ghidra-test-result");
    try {
        const res = await fetch("/api/management/ghidra-config", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ghidra_mcp_url: url, ghidra_mcp_command: cmd }),
        });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            if (out) out.textContent = data.error || "Save failed.";
            showToast(data.error || "Save failed.", "error");
            return;
        }
        showToast("Ghidra configuration saved.", "success");
        if (out) out.textContent = data.configured ? "Ghidra MCP configured. Click Test Ghidra Connection to verify." : "Cleared -- using Built-in Offline PE Reverse Engineering.";
        fetchGhidraConfig();
    } catch (e) {
        showToast("Save request failed.", "error");
    }
}

async function testGhidraConfig() {
    const out = document.getElementById("ghidra-test-result");
    if (out) out.textContent = "Testing Ghidra MCP handshake...";
    try {
        const res = await fetch("/api/management/ghidra-config/test", { method: "POST" });
        const data = await readJsonSafe(res);
        if (!responseSucceeded(res, data)) {
            if (out) out.textContent = data.error || "Connection failed.";
            showToast(data.error || "Ghidra test failed.", "warning");
            return;
        }
        const tools = Array.isArray(data.tools) ? data.tools.join(", ") : "connected";
        const msg = `Connected to Ghidra MCP (${data.transport})! Available tools: ${tools || "none listed"}`;
        if (out) out.textContent = msg;
        showToast("Ghidra MCP connected!", "success");
    } catch (e) {
        if (out) out.textContent = "Ghidra test request failed.";
    }
}
