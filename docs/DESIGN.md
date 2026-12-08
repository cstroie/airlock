# Airlock Imaging Exchange — Visual Design

Status: v1.0 "Paper & Desk", 2026-12-08 (replaces v0.2). Prototypes: run the portal in `dev`
and open `/_design` (routes exist only in the dev and test environments; see README).

## Idea

**One system, two registers.**

- **Paper** — the public portal (patients, their representatives, external doctors). A clinical document,
  not a software dashboard: warm paper, blue-black ink, hairline rules, a serif for the
  institution's voice, a monospace for anything a person must read back or type. Phone first,
  one decision per screen, whole-row touch targets.
- **Desk** — the back-office (`body.desk`). An application shell for people who work in it all
  day: a dark ink top bar with patient search and a user menu, a side navigation grouped as
  *Desk / Queues / Records / Administration*, compact sans section headings, cards, dense registers.
  The inverted bar makes the staff site impossible to mistake for the public one.

The name gives the recurring motif: an **airlock** — two gates and a chamber between them.
It appears in the logo, in the request state track (inner gate open on entry, both gates closed
while the request is prepared and checked, outer gate open when ready) and in empty states.

## Rules

| Area | Rule |
|---|---|
| Colour | Paper `#f4f1ea`, ink `#1c2330`. One signal colour, sodium amber (`#a24d17` light, `#e8955a` dark), for focus, the current place and section numbers. States: ok, wait, held, bad, info, each with a text colour and a wash. No gradients except hatching; one shadow, for popovers only. |
| Type | Source Serif 4 for page titles and public ledes; IBM Plex Sans for text, UI and desk headings; IBM Plex Mono for codes, dates, identifiers, counts. Self-hosted (OFL), Latin and Cyrillic subsets loaded by `unicode-range` (Cyrillic only for Ukrainian pages). Body 17 px (public), hints 14 px. |
| Structure | Public: numbered sections (`01`, `02` …) with an uppercase label and a hairline; lists are ruled ledgers. Desk: sans section headings (numbers hidden), cards for forms, folds (`details.fold`) for long secondary tasks. |
| Shape | Radius 4 px for controls, 6 px for cards. Lines 1 px. Interactive boundaries use `--control` (≥ 3:1), never a decorative rule. |
| Buttons | Solid ink for the one main action per screen; outline (`btn--ghost`) for secondary; underlined text (`btn--quiet`) for tertiary; `btn--danger` for destructive actions. Every target ≥ 44 px. |
| Controls | Native checkboxes and radios, drawn 22 px inside 44 px rows; option cards (`fieldset.choice`, always with a visible legend) and study pick cards turn ink-ringed with a wash when selected. |
| State | Status = shape + text + colour: filled square (ok), hollow square (wait), hatched (held), diamond (bad), circle (info). Messages (notice, confirm, alert, alert--warn) carry a glyph. Never colour alone. |
| Codes | Segmented boxes in mono, grouped by four like the printed ticket; the cells shrink to the width available (no horizontal scroll on phones). |
| Focus | `outline` 2 px signal with offset (survives forced colours and scroll containers); amber on the dark bar. |
| Desk shell | Top bar 60 px, sticky. Side nav 15.5 rem from 64 rem; below it the same nav in a `<details>` drawer (works without JS; `disclose.js` closes it on Escape/outside click). Roles live in the user menu as chips. Main column left-aligned, max 76 rem. |
| Settings | One card per group with its own Save; two-column rows (label and hint left, input right); localised settings are one row with an input per language; a sticky table of contents from 80 rem. |
| Preview | Dark light-box, independent of the page scheme. A permanent amber band (`--lb-signal`): "Preview — not for diagnosis". Corner annotations in mono. |
| Motion | None except the chamber marker while preparing; disabled under `prefers-reduced-motion`. |
| Dark mode | Follows the system; all colours are tokens; every pair below is verified. |
| CSP | No inline scripts or style attributes (tested). JavaScript only enhances; forms work without it. |
| Language | Every visible string through translations (RO, EN, HU, UK). Layouts allow 40 % longer strings. Prototype pages under `/_design` are the exception. |
| Checks | axe-core (WCAG 2.1 A/AA) on every crawled page, light and dark, every language (`tests/a11y`). |

## Contrast (WCAG 2.x)

All text pairs ≥ 4.5:1; UI components and focus ≥ 3:1.

**Light**

| Token | Hex | Role | Contrast |
|---|---|---|---|
| `--ink` | #1c2330 | text | paper 13.97, raised 15.10, sunk 12.67, rowhover 13.25, signalwash 12.82 |
| `--ink-soft` | #474f5e | secondary text | paper 7.31, raised 7.90, sunk 6.63, rowhover 6.93 |
| `--ink-faint` | #5c616b | hints, meta, placeholder | paper 5.51, raised 5.96, sunk 5.00, rowhover 5.23, signalwash 5.06 |
| `--signal` | #a24d17 | focus ring, current marker, section numbers | paper 5.16, raised 5.57, sunk 4.68 |
| `--ok` | #2b6649 | status text | paper 6.01, raised 6.49, sunk 5.45, rowhover 5.70, okwash 5.68 |
| `--wait` | #7a5a08 | status text | paper 5.65, raised 6.11, sunk 5.13, rowhover 5.36, waitwash 5.37 |
| `--held` | #555c69 | status text | paper 5.96, raised 6.45, sunk 5.41, rowhover 5.66, heldwash 5.45 |
| `--bad` | #983a2f | status / error text | paper 6.24, raised 6.75, sunk 5.66, rowhover 5.92, badwash 5.66 |
| `--info` | #28567f | status text | paper 6.82, raised 7.38, sunk 6.19, infowash 6.32 |
| `--control` | #7d7b76 | input & checkbox borders (UI 3:1) | paper 3.75, raised 4.05, sunk 3.40, signalwash 3.44 |
| `--bar-fg` | #f4f1ea | bar text | bar 13.97, bar input 11.74 |
| `--bar-fg-2` | #b9bfca | bar secondary text, placeholder | bar 8.53, bar input 7.17 |
| `--bar-edge` | #7a8394 | bar input border (UI) | bar 4.13, bar input 3.47 |
| `--bar-focus` | #f2a46c | focus in bar, bar rule | bar 7.73 |
| primary button | #f4f1ea on #1c2330 | | 13.97 (hover on #2d3748: 10.63) |
| danger hover | #f4f1ea on #983a2f | | 6.24 |
| bar search button | #1c2330 on #f4f1ea | | 13.97 (hover on #b9bfca: 8.53) |

**Dark**

| Token | Hex | Role | Contrast |
|---|---|---|---|
| `--ink` | #e6e3dc | text | paper 14.02, raised 12.75, sunk 14.53, rowhover 12.01, signalwash 10.70 |
| `--ink-soft` | #bcbec2 | secondary text | paper 9.65, raised 8.78, sunk 10.01, rowhover 8.27 |
| `--ink-faint` | #9a9fa8 | hints, meta, placeholder | paper 6.76, raised 6.15, sunk 7.01, rowhover 5.79, signalwash 5.16 |
| `--signal` | #e8955a | focus, markers | paper 7.59, raised 6.91, sunk 7.87 |
| `--ok` | #74c09a | status | paper 8.34, raised 7.59, sunk 8.65, rowhover 7.15, okwash 7.10 |
| `--wait` | #dcb04c | status | paper 8.86, raised 8.06, sunk 9.19, rowhover 7.59, waitwash 7.46 |
| `--held` | #a6aebb | status | paper 8.03, raised 7.31, sunk 8.33, rowhover 6.89, heldwash 6.45 |
| `--bad` | #ee8a7c | status / error | paper 7.32, raised 6.66, sunk 7.59, rowhover 6.28, badwash 6.35 |
| `--info` | #82b4e3 | status | paper 8.20, raised 7.46, sunk 8.50, infowash 7.09 |
| `--control` | #79818e | UI borders | paper 4.57, raised 4.16, sunk 4.74, signalwash 3.49 |
| `--bar-fg` | #e6e3dc | bar text | bar 15.18, bar input 13.19 |
| `--bar-fg-2` | #a9afb9 | bar secondary | bar 8.82, bar input 7.66 |
| `--bar-edge` | #6b7380 | bar input border | bar 4.07, bar input 3.53 |
| `--bar-focus` | #e8955a | bar focus | bar 8.23 |
| primary button | #14171c on #e6e3dc | | 14.02 (hover on #cfccc4: 11.19) |
| danger hover | #14171c on #ee8a7c | | 7.32 |
| bar search button | #0b0d10 on #e6e3dc | | 15.18 |

## Files

| File | What it holds |
|---|---|
| `src/airlock/portal/static/css/airlock.css` | Tokens, fonts, all components, the desk shell, print |
| `src/airlock/portal/static/js/code-input.js` | Segmented code fields |
| `src/airlock/portal/static/js/disclose.js` | Closes disclosures, the user menu and the drawer on Escape / outside click |
| `src/airlock/portal/static/js/viewer.js` | Preview viewer (stack scroll, zoom, pan, pinch) |
| `src/airlock/portal/templates/partials/` | Masthead, language switch, brand, footer, code input (Jinja2) |
| `src/airlock/portal/templates/staff/_shell.html` | Desk shell: top bar, user menu, grouped navigation, drawer |
| `src/airlock/portal/templates/design/` | Page prototypes with fictional data |
| `src/airlock/portal/web/design.py` | Dev-only routes and demo data |

## Prototypes

| Page | Route |
|---|---|
| Home (real, translated) | `/` |
| Design index: colours, type, states, airlock track | `/_design` |
| SMS confirmation | `/_design/ticket` |
| Studies of a patient | `/_design/catalog` |
| Request status | `/_design/request` |
| Mobile preview (synthetic Shepp–Logan phantom) | `/_design/preview` |
| Send studies done elsewhere | `/_design/upload` |
| Front desk: issue a ticket, 80 mm print preview | `/_design/desk-ticket` |
