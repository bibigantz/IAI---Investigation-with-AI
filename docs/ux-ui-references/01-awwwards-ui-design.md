# Awwwards — UI Design Showcase

**Source:** https://www.awwwards.com/websites/ui-design/
**Type:** Curated gallery/directory of award-recognized UI design (not an article).

## Notes (original summary, not a copy of the page)

The page itself is mostly a filterable directory, but its structure and stated purpose
reveal consistent judging values:

- **Aesthetics must serve function.** The site's own framing: a great UI "combines
  aesthetics with functionality" — visual appeal alone isn't the bar.
- **Typography is treated as a system**, not a single choice — the directory's own
  faceted filters (by font family, weight) imply deliberate, consistent type pairing
  rather than ad hoc font picking.
- **Faceted/structured navigation scales better than long flat lists** — the site lets
  visitors filter by category, tag, technology, country, font, and color. For a
  data-dense app, this maps directly to filter panels on long lists (e.g. Findings).
- **Small, consistent status indicators** (badges like "PRO", "SOTD") let users scan
  large result sets quickly — same principle as severity/status chips.
- **Predictable card components** (thumbnail + title + tag + single primary CTA)
  repeat across every entry — reinforces one dominant action per list item.
- **A documented, limited color palette** is treated as a first-class, filterable
  design asset, not an implementation detail.

## Relevance to IAI

IAI already follows most of these instincts (CSS custom-property color tokens in
`static/css/style.css`, severity/status badges, card-based Findings list). The
transferable reminder: keep list-heavy views (Findings, Management tables, live log)
scannable via consistent badges/status dots and a single clear primary action per row,
rather than competing calls-to-action.
