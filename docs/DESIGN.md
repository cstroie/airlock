# Airlock Imaging Exchange — Visual Design

Status: v0.2, 2026-12-03. Prototypes: run the portal in `dev` and open
`/_design` (routes exist only in the dev and test environments; see README).

## Idea

A **clinical document**, not a software dashboard. The portal should feel
like a well-made hospital form: warm paper, blue-black ink, hairline rules,
a serif for the institution's voice, a monospace for anything a person must
read back or type (codes, dates, numbers).

The name gives the recurring motif: an **airlock** — two gates and a chamber
between them. It appears in the logo and in the request state track:
the inner gate open on entry, both gates closed while the request is being
prepared and checked, the outer gate open when it is ready.

## Rules

| Area | Rule |
|---|---|
| Colour | Paper `#f4f1ea`, ink `#1c2330`. One signal colour, sodium amber `#b4561a`, only for focus, the current state, and section numbers. Status colours are muted (green, ochre, slate, brick). No gradients, no shadows. |
| Type | Source Serif 4 for headings and lede; IBM Plex Sans for text and UI; IBM Plex Mono for codes, dates, identifiers, counts. Self-hosted (OFL). All three cover Romanian (ș ț) and Hungarian (ő ű). |
| Structure | Sections are numbered (`01`, `02` …) with an uppercase label and a hairline — like sections of a clinical form. Lists are ruled ledgers, not cards. |
| Shape | Corners 2 px. Lines 1 px; a 1 px ink rule closes the header and opens the footer. |
| Buttons | Solid ink for the one main action per screen; outline for secondary; underlined text for tertiary. Minimum height 46 px (touch). |
| State | Status = small square + text (filled = available, outline = waiting, hatched = held). The airlock track for request progress. Never colour alone. |
| Codes | Segmented boxes in mono, grouped by four, like the printed ticket. |
| Preview | Dark light-box. A permanent amber band: "Preview — not for diagnosis". Corner annotations in mono, like a viewing station. |
| Desk | Same system, dark header and a role badge, so staff screens are never mistaken for the public portal. |
| Motion | None except the chamber marker while preparing; disabled under `prefers-reduced-motion`. |
| Dark mode | Follows the system; all colours are tokens. |
| CSP | No inline scripts or style attributes (tested). JavaScript only enhances; forms work without it. |
| Language | Every visible string through translations (RO, EN, HU). Prototype pages under `/_design` are the exception until their features are built. |

## Files

| File | What it holds |
|---|---|
| `src/airlock/portal/static/css/airlock.css` | Tokens, fonts, all components |
| `src/airlock/portal/static/js/code-input.js` | Segmented code fields |
| `src/airlock/portal/static/js/viewer.js` | Preview viewer (stack scroll, zoom, pan, pinch) |
| `src/airlock/portal/templates/partials/` | Masthead, brand, footer, code input (Jinja2) |
| `src/airlock/portal/templates/design/` | Page prototypes with fictional data |
| `src/airlock/portal/web/design.py` | Dev-only routes and demo data |

## Prototypes

| Page | Route |
|---|---|
| Home (real, translated) | `/` |
| Design index: colours, type, states, airlock track | `/_design` |
| SMS confirmation | `/_design/ticket` |
| Studies of a child | `/_design/catalog` |
| Request status | `/_design/request` |
| Mobile preview (synthetic Shepp–Logan phantom) | `/_design/preview` |
| Send studies done elsewhere | `/_design/upload` |
| Front desk: issue a ticket, 80 mm print preview | `/_design/desk-ticket` |
