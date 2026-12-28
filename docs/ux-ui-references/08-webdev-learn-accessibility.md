# web.dev — Learn Accessibility

**Source:** https://web.dev/learn/accessibility
**License note:** web.dev text content is CC-BY-4.0; this is an original summary with attribution, not a reproduction.

## Concrete, actionable guidance

1. **Native elements over ARIA-patched divs.** A real `<button type="button">` beats
   a `<div role="button">` — it's the explicitly stated best practice.
2. **Declare language correctly.** Set `lang` on `<html>` for the primary language;
   mark any differently-languaged content (e.g. an embedded Hebrew string in an
   English UI) locally on the containing element.
3. **Forms**: wrap inputs in `<label>`, mark required fields explicitly, and link
   validation/help text via `aria-describedby` rather than placeholder-only hints
   (placeholders disappear on input and aren't reliably read by all assistive tech).
4. **Focus indicators must be visible and high-contrast** — a thick, high-contrast
   outline is explicitly preferred over removing outlines or using a subtle
   text-decoration change.
5. **Skip links exist for repetitive navigation**, not just "boring" content —
   relevant for any page with a long sidebar/nav before the main content.
6. **Wire up keyboard support manually for custom widgets** — it is not automatic;
   explicitly flagged as "yes, but you may have to do some extra work."
7. **Toggle CSS classes from JS, don't inject inline styles** — keeps styling in one
   place (the stylesheet) and easier to theme/override.
8. **Complex images need more than `alt` text** — longer descriptions or
   `aria-describedby` links to a fuller explanation.
9. **Contrast applies to icons and headings, not just body paragraphs.**
10. **Respect `prefers-reduced-motion`** via the CSS media feature, not a custom
    JS toggle.
11. **Testing requires multiple layers**: automated tools catch missing `alt` text,
    contrast failures, and ARIA errors; manual, user, and assistive-tech testing are
    all still needed for qualitative issues (label clarity, inclusive language) that
    tools can't judge. No single screen reader (JAWS/VoiceOver/Orca/NVDA) is "the"
    reference implementation — testing across more than one matters.
12. **Pre-built/third-party components still need re-testing** once integrated —
    accessibility doesn't automatically survive being dropped into a new context.

## Relevance to IAI

Point 4 directly matches a fix already made in this codebase (light-mode focus/
selection contrast in `static/css/style.css`). Point 9 is the practical reminder
behind WCAG's 1.4.11 Non-text Contrast (see file 07) — topology state dots and
severity icons need checked contrast, not just log/body text. Point 11 argues for
treating the existing Playwright QA suite (`tests/qa_full_e2e.py`) as necessary but
not sufficient — it catches console/page errors and basic flows, not WCAG conformance,
so a periodic manual pass (keyboard-only navigation, a real screen reader) is still
worth doing before a UI-heavy release.
