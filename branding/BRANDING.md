**Selected 2026-12-18: Concept A (Pulse Line) + Night Monitor palette.**

# Vital Signs — Brand Concepts, Round 1

*Prepared 2026-12-18 for Bill's review. Concepts only — nothing here has been applied to the live site or repo. Bill picks a direction before anything ships.*

## The idea

Vital signs are the handful of measurements that tell you whether the patient is stable. Vital Signs the project does the same thing for systems: it watches vendor security advisory streams, throws away everything that isn't genuinely urgent, and hands you the few Critical advisories that matter — enriched with the detail (CVEs, CVSS, fixed versions, mitigations) you need to act. Every mark below is built from one element: the ECG trace, the most recognisable "vital sign" there is. The brand is deliberately vendor-neutral — no red, no hats — so it can grow to other distros and vendors.

## The concepts

**Concept A — Pulse Line.** A bold ECG trace in a rounded-square badge; the tall spike is the one heartbeat in a flat line of noise.
*Strongest all-rounder: works as an app icon, favicon, and social avatar with zero adaptation.*

**Concept B — Pulse + Shield.** The same trace running through a simple shield outline — security and health in a single mark.
*The most literal read of the product (protection + monitoring); the busiest of the three at small sizes.*

**Concept C — Underline.** No container at all: the wordmark underlined by its own pulse, the spike landing under the V of "Vital," and the bare trace as the icon.
*The most editorial and distinctive; the icon is the boldest of the three, but the lockup needs horizontal room.*

### Files (`branding/svg/` — hand-built vector, no raster generation)

Per concept: primary lockup, icon-only, one-colour black, and one-colour white (the white set is the reversed form for dark backgrounds; the black set is the pure one-colour form).

| Concept | Lockup | Icon | Black | White |
|---|---|---|---|---|
| A | `concept-a-pulse-line_lockup.svg` | `concept-a-pulse-line_icon.svg` | `…_lockup-black.svg`, `…_icon-black.svg` | `…_lockup-white.svg`, `…_icon-white.svg` |
| B | `concept-b-pulse-shield_lockup.svg` | `concept-b-pulse-shield_icon.svg` | same pattern | same pattern |
| C | `concept-c-underline_lockup.svg` | `concept-c-underline_icon.svg` | same pattern | same pattern |

Renders for review are in `branding/png/` (each lockup and icon on light and dark), plus `preview-sheet.png` (everything on one page) and `favicon-test-32px.png`.

One-colour construction note: in the black/white sets, Concept A's badge is drawn as an outline rather than a solid tile, so the mark is honestly reproducible in a single ink with no knockout tricks. The solid tile remains the primary colour form.

## Type

Wordmark: a strong geometric/humanist sans, set bold with slight tracking, title case ("Vital Signs" — never all-caps in the lockup; the name does the work).

SVG font stack: `Archivo, Montserrat, 'Noto Sans', 'Liberation Sans', 'DejaVu Sans', sans-serif`. The review renders were produced with Noto Sans Bold (the locally available match). **Production note:** before the chosen lockup ships, convert the wordmark text to outlined paths so the logo is font-independent.

Site/body type recommendation: the same stack — headings in the wordmark sans, body in Noto Sans / system sans, advisory data (RHSA IDs, package versions) in a monospace (DejaVu Sans Mono / ui-monospace) where alignment helps scanning.

## Palette 1 — Slate Monitor *(in use)*

Dark-first, straight off the patient monitor: blue-black slate, a blue trace, a red reserved for Critical only, a golden yellow for the second-highest tier, and the warm cream paper tone that runs through Bill's other brands (Flag Register, Covered Cart).

This palette replaced the original green "Night Monitor" palette on 2026-12-22 at Bill's direction: on a security-advisory site, green accents risk reading as "everything is good and safe," so the default accent, links, and logo trace are blue and the neutrals are slate grays. **No green anywhere in the site palette.**

| Colour | Hex | Role |
|---|---|---|
| Slate Monitor | `#0E1319` | Deep base — dark-mode background, badge tile |
| Panel | `#171F29` | Raised surface on Slate Monitor |
| Signal Blue Light | `#6EA8FF` | The trace on dark; primary accent on dark |
| Signal Blue | `#1D4ED8` | The trace and links on light (Signal Blue Light is too light for paper) |
| Critical | `#FF5147` | Alert accent on dark — Critical severity only |
| Critical Deep | `#BC241B` | Alert text/buttons on light — Critical only |
| Golden | `#FFDF3D` | Second-highest tier on dark (RHEL Important / Ubuntu High) |
| Golden Deep | `#8C6A00` | Second-highest tier on light |
| Paper | `#F7F2E7` | Warm cream — light-mode background, text on dark |
| Slate Ink | `#1B2430` | Text on Paper |
| Muted (light / dark) | `#4B5766` / `#9AA8B8` | Secondary text |

**Usage:** Dark presentation: Slate Monitor background, Paper text, Signal Blue Light trace/accents, Critical for Critical items only, Golden for the second-highest tier only. Light presentation: Paper background, Slate Ink text, Signal Blue for the trace and links, Critical Deep for Critical items only, Golden Deep for the second-highest tier only. Red and gold are severity signals, never decoration.

**WCAG contrast (computed):**

| Pairing | Ratio | Grade |
|---|---|---|
| Paper on Slate Monitor | 16.71 | AAA |
| Slate Ink on Paper | 14.02 | AAA |
| Signal Blue Light on Slate Monitor | 7.73 | AAA |
| Slate Monitor on Signal Blue Light (badge text) | 7.73 | AAA |
| Muted-dark on Slate Monitor | 7.70 | AAA |
| Muted-light on Paper | 6.59 | AA |
| Critical on Slate Monitor | 5.79 | AA |
| Critical Deep on Paper | 5.52 | AA |
| Paper on Critical Deep (button) | 5.52 | AA |
| Signal Blue on Paper | 6.00 | AA |
| Golden on Slate Monitor | 14.10 | AAA |
| Golden Deep on Paper | 4.50 | AA |

## Palette 2 — Telemetry

A cooler, steel-blue direction: deep slate instead of green-black, a cyan trace (telemetry/ICU-monitor blue), same discipline — warm paper, reserved critical red.

| Colour | Hex | Role |
|---|---|---|
| Steel | `#0D1B26` | Deep base — dark-mode background |
| Panel | `#152A38` | Raised surface on Steel |
| Telemetry | `#2FC4DE` | The trace on dark; primary accent on dark |
| Cyan Deep | `#0E7490` | The trace on light |
| Critical | `#FF6B6F` | Alert accent on dark — Critical only |
| Critical Deep | `#BE2A30` | Alert text/buttons on light — Critical only |
| Paper | `#F8F4EC` | Warm cream — light background, text on dark |
| Ink | `#13222B` | Text on Paper |
| Muted (light / dark) | `#54656E` / `#9FB3BC` | Secondary text |

**Usage:** Same light/dark discipline as Palette 1. Reads more "network operations" and less "bedside monitor" — pick this if Vital Signs should feel closer to infrastructure tooling than to the medical metaphor.

**WCAG contrast (computed):**

| Pairing | Ratio | Grade |
|---|---|---|
| Paper on Steel | 15.93 | AAA |
| Ink on Paper | 14.82 | AAA |
| Telemetry on Steel | 8.38 | AAA |
| Steel on Telemetry (badge text) | 8.38 | AAA |
| Muted-dark on Steel | 8.03 | AAA |
| Critical on Steel | 6.31 | AA |
| Muted-light on Paper | 5.53 | AA |
| Critical Deep on Paper | 5.37 | AA |
| Paper on Critical Deep (button) | 5.37 | AA |
| Cyan Deep on Paper | 4.88 | AA |
| Cyan Deep on Steel | 3.26 | Large text / graphics only on dark — use Telemetry there |

## The Peters check (*Logos That Last*)

- **Simple:** each mark is one trace plus at most one container shape. No gradients, no fine detail, nothing that needs explaining.
- **Memorable:** the ECG spike is the whole idea — one distinctive gesture, recognisable in silhouette.
- **Timeless:** no trend effects, no vendor imagery, no technology-of-the-moment references; a heartbeat trace will read the same in twenty years.
- **Appropriate:** the medical metaphor is the product's name and promise; the tone is clinical and calm, not alarmist — even the red is rationed.
- **One colour:** every concept has true single-ink black and white forms (see the construction note above).
- **Favicon test (rendered at a true 32×32, inspected enlarged — `png/favicon-test-32px.png`):**
  - **A — Pass, strongest.** Tile and trace read instantly in all four variants. On a dark background the tile edge melts into it, but the phosphor trace still reads; on browser chrome (usually light) it's the clearest of the three.
  - **B — Pass with a caveat.** Reads well on light backgrounds and in white on dark, but the *colour* icon must never sit on a dark background — its Ink shield outline disappears and only the trace floats. Its trace is also the smallest of the three; legible, but the least bold at 32 px.
  - **C — Pass.** The bare trace is the boldest read at 32 px in every variant; even the small pre-spike bump survives.

## Usage rules (whichever concept wins)

- Clear space around the lockup: the height of the trace spike on all sides. Minimum lockup width 90 px; minimum icon size 16 px.
- On dark backgrounds use the white/reversed set; on light backgrounds use the colour set. Never place Concept B's colour icon on a dark background, and never set Phosphor on Paper (1.45:1).
- Critical red is for Critical severity only — badges, the newest-item marker, nothing else.
- Don't stretch, re-space, add effects to, or re-draw the trace; the waveform's proportions are the brand.
