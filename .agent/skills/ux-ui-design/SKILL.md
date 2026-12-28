---
name: ux-ui-design
description: High-contrast, light-mode, offline-ready UX/UI and accessibility design guidelines for IAI (Investigation with AI) forensic web platform.
---

# UX/UI Design Guidelines for IAI

Use this skill whenever you are designing, reviewing, or modifying anything in
`templates/`, `static/css/style.css`, or `static/js/app.js` — new pages, new
Management panels, new modals/drawers, new badges/status indicators, or edits to
the color/theme system.

IAI is a **data-dense, professional DFIR dashboard**, not a marketing site. Every
decision below is in service of three non-negotiable constraints specific to this
project, in priority order:

1. **Offline-ready** — zero external network calls, ever.
2. **High-contrast, light-mode-first** — designed to be readable in bright
   lab/office lighting, in printed/exported reports, and for low-vision users —
   light mode is a first-class target, not an afterthought skinned on top of dark
   mode.
3. **Accessible by default** — WCAG 2.2 Level AA at minimum, AAA contrast where
   cheap to hit.

Supporting research notes (inspiration + accessibility standards) live in
[`docs/ux-ui-references/`](../../../docs/ux-ui-references/README.md) — read those
for the "why"; this file is the "how" for this specific codebase.

## 1. Offline-ready is absolute

- **Never** add a `<link>`/`<script src>` pointing at a CDN, a Google Fonts import,
  an external icon font, or any third-party `fetch()`/`XMLHttpRequest` target.
  `app.py` already enforces this at the HTTP layer with a strict CSP
  (`default-src 'self'`, no external `script-src`/`style-src`/`font-src`/
  `connect-src`) — a CDN reference will be silently blocked by the browser in
  production, not just "slow."
- Fonts: use `var(--font-sans)` / `var(--font-mono)` (system UI font / system
  monospace — see `style.css`'s `:root`). Don't bundle a webfont file either,
  unless it's vendored into `static/` and genuinely needed.
- Icons: use the existing hand-authored inline SVG pattern (see any `<svg
  class="icon">` in the templates, or the `ICONS` object in `app.js`) — never an
  icon-font CDN or an `<img>` pointed at an external URL.
- New third-party JS libraries must be vendored into `static/js/` or `static/css/`,
  never loaded from `unpkg`/`jsdelivr`/etc.

## 2. Color & contrast system

All color lives in CSS custom properties defined once in `style.css`'s `:root`
(dark, the default) and re-defined under `html[data-theme="light"]` — **never**
hardcode a hex color in a template or a new CSS rule; always reference (or add) a
variable. The two theme blocks must stay a complete pair: every token added to one
needs a counterpart (or an explicit, justified omission) in the other.

### Numeric contrast targets (WCAG 2.2 — see `docs/ux-ui-references/07-w3c-wcag-guidelines.md`)

| What | Minimum (AA) | Target for IAI |
|---|---|---|
| Normal body text | 4.5:1 | **7:1** (AAA) where practical — this project's mandate is "high-contrast," not just "compliant" |
| Large text (≥24px, or ≥19px bold) | 3:1 | 4.5:1 |
| UI components, icons, borders, focus rings (**1.4.11 Non-text Contrast** — the criterion most UIs forget) | 3:1 against adjacent color | 3:1 minimum, check it explicitly |
| Resize/zoom | Must support 200% zoom without breaking layout (**1.4.4**) | Test at 200% before shipping a new page |

**Check contrast for every new color pairing in *both* themes**, not just the one
you're looking at while developing. A color pair that's fine in dark mode is not
guaranteed fine in light mode and vice versa — this project's own history has a
real regression class here (console-style panels that stayed hardcoded dark in
light mode until fixed; see `style.css`'s `html[data-theme="light"]` overrides for
`.terminal-box`/`.code-viewer`/`.help-content pre` as the worked example / cautionary
tale).

**Never convey state/severity with color alone** (WCAG 1.4.1). Every severity badge,
status dot, or state indicator must pair color with a text label or icon — follow
the existing pattern (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW` text next to the colored
badge, not a bare colored dot).

## 3. Light mode is a first-class target, not a reskin

When building a new component, **design/verify it in light mode first**, then port
to dark — this project's default theme is dark (`html { color-scheme: dark; }`),
which makes it easy to accidentally ship something that only works well in the mode
you happened to be looking at. Concretely:

- If a component has any hardcoded background/text color (not a variable), it is
  almost certainly a light-mode bug waiting to happen. The only sanctioned
  exceptions are things explicitly meant to look identical in both themes (e.g. the
  brand logo mark) — and those must be commented as such, matching the existing
  `.brand-logo` comment ("a logo mark should look identical in both themes").
- Test with the theme toggle (navbar → account menu → Theme) before calling a change
  done, not just in whichever theme your editor/browser happened to default to.

## 4. Component & layout patterns (grounded in `docs/ux-ui-references/01-05`)

- **One dominant primary action per component/row.** Secondary actions use
  `btn-outline`/`btn-ghost`; exactly one `btn-primary` draws the eye per card/modal
  footer.
- **Consistent, predictable cards for list-heavy views** (Findings, Management
  tables): same badge placement, same metadata order, same action-button position
  across every row — don't let one finding card's layout drift from another's.
- **Empty states are real content, not an afterthought.** Every list/table needs a
  deliberate "no data yet" message (see `.empty-state` usage throughout) — write it
  like a sentence a human would say, not a placeholder.
- **Curate, don't dump.** Prefer capped/paginated rendering with a "Show more"
  control over rendering an unbounded list at once (see Findings' 150-card page
  size) — both for performance and for scannability.
- **State the "why," not just the "what."** Findings, report summaries, and any
  generated text must cite concrete evidence (a `justification`/filepath), mirroring
  the "document your reasoning" principle from the portfolio-inspiration notes —
  applied here to forensic conclusions instead of design decisions.

## 5. Accessibility checklist (apply before marking any UI change done)

Pulled from `docs/ux-ui-references/06-08`; treat this as a pre-ship checklist, not
background reading:

- [ ] Built from semantic HTML (`<button>`, `<nav>`, `<main>`, `<label>`) — reach for
      ARIA only when semantic HTML genuinely can't express the state.
- [ ] Fully keyboard-operable: Tab reaches it, Enter/Space activates it, Escape
      dismisses it if it's a modal/drawer, no keyboard traps.
- [ ] Focus is visible (never remove `:focus`/`:focus-visible` styling without a
      clearly visible, high-contrast replacement) and, for modals, is moved in on
      open and restored to the trigger on close.
- [ ] Any single-key shortcut (like Findings' `j`/`k`/`x`/`a`/`d` keyboard mode) stays
      user-toggleable and doesn't fire while focus is inside a text input (WCAG
      2.1.4).
- [ ] Dynamic updates (toasts, live log lines, HITL state changes) use `aria-live`
      or an equivalent announcement mechanism where a screen-reader user would
      otherwise miss them silently.
- [ ] Color is never the sole signal — every colored badge/dot has a text or icon
      companion.
- [ ] New animations respect `prefers-reduced-motion`.
- [ ] Forms: every input has a real `<label>`, required fields are marked, and
      validation/help text is linked via `aria-describedby` rather than
      placeholder-only.

## 6. Workflow

1. Sketch the component against the **light theme** first; confirm contrast numbers
   against the table in §2.
2. Port to dark mode; confirm both theme blocks in `style.css` stay a complete pair.
3. Run through the accessibility checklist in §5.
4. If the change touches a page the existing Playwright suite visits
   (`tests/qa_full_e2e.py`), re-run it — it catches console/page errors and basic
   navigation, but **not** WCAG conformance; a quick manual keyboard-only pass is
   still worth doing for anything genuinely new (not just a copy of an existing
   pattern).
5. Confirm nothing added a network dependency (§1) — grep the diff for `http://`/
   `https://` outside of comments/docs and for any new `<link>`/`<script src>`.
