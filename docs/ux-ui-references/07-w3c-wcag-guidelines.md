# W3C WAI — WCAG Standards & Guidelines

**Sources:** https://www.w3.org/WAI/standards-guidelines/wcag/ and https://www.w3.org/WAI/WCAG22/quickref/
**License note:** W3C Document License; this is an original summary with attribution, not a reproduction.

## What WCAG is

WCAG (Web Content Accessibility Guidelines) is the technical conformance standard
behind the general accessibility principles described elsewhere in this folder
(MDN, web.dev). It's organized under the same four **POUR** principles, split into
testable **success criteria**, each assigned a conformance level:

- **Level A** — minimum, must-have.
- **Level AA** — the level virtually all professional/legal accessibility
  requirements target (this is the bar IAI should design to).
- **Level AAA** — enhanced, not required site-wide, but worth meeting where cheap to.

Newer WCAG versions are additive — content conforming to 2.2 also conforms to 2.1 and
2.0; nothing is removed, only added (one 2.0/2.1 criterion, 4.1.1 Parsing, is now
considered obsolete as it targeted outdated HTML-validity issues).

## The success criteria that matter most for a high-contrast, light-mode-first app

| Criterion | Level | Requirement |
|---|---|---|
| **1.4.3 Contrast (Minimum)** | AA | Text contrast ratio **≥ 4.5:1** (normal text); **≥ 3:1** for large-scale text (≥24px, or ≥19px bold) |
| **1.4.6 Contrast (Enhanced)** | AAA | **≥ 7:1** normal text; **≥ 4.5:1** large text — the stricter bar worth targeting for body text given this project's explicit "high-contrast" mandate |
| **1.4.11 Non-text Contrast** | AA | UI components (borders, icons, focus indicators) and essential graphics need **≥ 3:1** against adjacent colors — this is the one most UIs forget, since it's not about text at all |
| **1.4.1 Use of Color** | A | Color must never be the *only* way information, state, or a required action is conveyed |
| **1.4.4 Resize Text** | AA | Text must resize up to 200% without loss of content/functionality |
| **1.4.10 Reflow** | AA | No two-dimensional scrolling required at 320px-wide / 256px-tall viewports |
| **2.1.1 Keyboard** | A | All functionality operable via keyboard, without requiring precise timing |
| **2.1.2 No Keyboard Trap** | A | Keyboard focus must always be able to move away from any component |
| **2.1.4 Character Key Shortcuts** | A | Single-key shortcuts (like a `j`/`k` keyboard-nav mode) must be re-mappable, disable-able, or only active on focus |
| **2.4.7 Focus Visible** | AA | Keyboard focus indicator must be visible for any focusable element |
| **2.4.11 Focus Not Obscured (Minimum)** | AA (2.2) | The focused element must not be entirely hidden by other content (e.g. a sticky header) |

## Relevance to IAI

**1.4.11 Non-text Contrast** is the criterion most likely to be silently missed —
it applies to things like the severity-colored left border on finding cards, topology
node dots, and the pending-HITL badge, not just body text. **2.1.4** is directly
relevant because the Findings page already has a single-letter keyboard-nav mode
(`j`/`k`/`x`/`a`/`d`) — per this criterion, that mode must stay toggleable (it already
is, via "Keyboard mode: On/Off") and should not fire while focus is inside a text
input. **1.4.3/1.4.6** are the numeric targets to check whenever adding a new color
token to `static/css/style.css`, in both the dark and light theme blocks.
