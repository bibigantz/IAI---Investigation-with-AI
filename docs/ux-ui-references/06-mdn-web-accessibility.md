# MDN — Web Accessibility

**Source:** https://developer.mozilla.org/en-US/docs/Web/Accessibility
**License note:** MDN content is CC-BY-SA; this is an original summary with attribution, not a reproduction.

## Core definition

Accessibility ("a11y") means content works regardless of a user's vision, hearing,
movement, or cognitive ability. Guidance is organized under WCAG's four **POUR**
principles: **P**erceivable, **O**perable, **U**nderstandable, **R**obust.

## Concrete, actionable guidance

1. **Semantic HTML first.** Use `<button>`, `<nav>`, `<header>`, `<main>`, `<table>`
   instead of styled `<div>`/`<span>` — native elements get keyboard support, roles,
   and semantics for free. Reach for ARIA only when semantic HTML genuinely can't
   express the needed state (it *supplements*, never replaces, HTML).
2. **Keyboard operability is mandatory**, not a nice-to-have: every interactive
   element must work via keyboard alone (Tab, Enter/Space, arrow keys for
   menus/tabs/sliders, Escape to dismiss). No keyboard traps.
3. **Focus management for dynamic UI**: opening a modal/drawer moves focus into it;
   closing it returns focus to the trigger. Never remove `:focus` styling without a
   clearly visible replacement.
4. **Forms**: every input needs an associated `<label>`; link error/help text via
   `aria-describedby`; group related fields with `<fieldset>`/`<legend>`.
5. **Never use color alone** to convey meaning/state — pair it with text, icon, or
   pattern.
6. **Announce dynamic changes** (toasts, live log updates, validation errors) via
   `aria-live` regions so assistive tech users aren't silently left behind.
7. **Respect `prefers-reduced-motion`** for animations/transitions.
8. **Provide text alternatives** for all non-text content (`alt` text, captions,
   transcripts).

## Relevance to IAI

Items 2, 3, and 6 are the most load-bearing for IAI specifically: the live log
stream, toast stack, and HITL approval flow are all dynamic UI that update without a
page reload — they should announce changes via `aria-live` and never strip visible
focus outlines on the Approve/Revise controls. Item 5 directly reinforces the
project's severity badges already pairing color with text labels (`CRITICAL`/`HIGH`/
etc.), not color swatches alone.
