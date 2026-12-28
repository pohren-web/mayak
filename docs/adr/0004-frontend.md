# ADR-0004 Front-end stack

- Status: **Proposed**.

## Context

v0.2.0 is a no-build vanilla-JS SPA (~1k lines, `el()` helper, hash router).
The target has 30+ screens (tables with filters, live updates, forms, diff
viewer, charts, port faceplate, topology canvas, mobile layout, i18n).
Vanilla JS without types will not stay maintainable at that size.

## Decision (proposed)

- **TypeScript + Svelte 5 + Vite**; output is static files embedded in the
  backend binary (`go:embed` or SEA assets). Alternative with the same
  benefits: Preact + TypeScript.
- API client generated from the OpenAPI spec (typed requests/responses).
- One WS connection, typed event stream, stores per resource; diffs applied
  to stores (fits REVIEW PERF-3).
- Charts: uPlot (fast time series, small). Topology: Cytoscape.js or a
  purpose-built SVG layout. Diff: a line diff lib with side-by-side view.
- i18n from day one (RU/UK/EN dictionaries; no hard-coded strings).
- Strict CSP compatible (no inline scripts; styles via classes).
- Playwright e2e for: login + forced password change, dashboard live update,
  device page, bulk command run, backup diff.

## Consequences

A build step (Vite) enters the repo; the dev loop gets HMR and type errors at
compile time. The current vanilla UI is a visual/behavioural reference and can
be ported screen by screen.
