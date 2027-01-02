# Style Guide

Consistent design, documentation, and coding style for every project in
this family. One system, applied the same way everywhere: the same README
layout, the same brand treatment, the same comment conventions, and the
same accessibility floor. Project-specific facts change; the system does
not.

## 1. Principles

- **Consistent before clever.** A reader who knows one project can navigate
  every other project without relearning layout, naming, or tone.
- **Corporate and neutral.** Published surfaces (README, docs, wiki,
  comments, commit messages, help text) carry no personal names. Credit
  lives in version-control history and licence files, not in prose.
- **Accessible by default.** Large, high-contrast, unambiguous text.
  Dark panels in both light and dark modes; never white text on a
  near-white background.
- **Honest status.** Documentation states what is proven, what is local,
  and what still needs on-device verification. Nothing is presented as
  live or finished when it is not.

## 2. Brand and logo

- **Lockup:** project icon at left, project name in the display weight,
  one-line descriptor beneath. Icon and name are never separated in
  headers, about dialogs, or package listings.
- **Clear space:** at least the height of the icon's smallest element on
  every side. Nothing enters the clear space.
- **Minimum size:** icon 24 px in UI, 16 px favicon only; wordmark never
  below 14 px.
- **Construction:** simple geometric mark, one accent colour on a dark
  rounded-square field (corner radius 22% of size), legible at 16 px,
  no gradients in the mark itself, no text inside the icon.
- **Reflection-free:** flat rendering, no gloss, bevel, or drop shadow
  baked into the asset; elevation comes from the surface, not the logo.
- **Variants:** full-colour on dark, monochrome light, monochrome dark.
  Do not recolour, stretch, rotate, or outline the mark.

## 3. Colour

| Token | Value | Use |
|---|---|---|
| `surface-dark` | `#0B1220` | Panels, headers, diagram backgrounds (both modes) |
| `surface` | `#111A2E` | Cards on dark |
| `text-primary` | `#F2F6FC` | Body text on dark |
| `text-secondary` | `#B8C4D8` | Captions, metadata on dark |
| `accent` | `#2F7CF6` | Links, primary actions, focus rings |
| `accent-soft` | `#7FB2F9` | Accent text on dark |
| `success` | `#3FB970` | Passing gates, connected state |
| `warning` | `#E0A526` | Warnings, degraded state |
| `danger` | `#E5484D` | Errors, destructive actions, attention badges |

- Text contrast at least 4.5:1 (7:1 for body text where feasible).
- Colour never carries meaning alone: pair with icon, label, or shape.
- Attention badges are a plain red dot, or a red circle with a white
  count where a count exists. No other badge shapes.

## 4. Typography

- **UI and documentation:** a humanist sans with distinct letterforms
  (capital I, lowercase l, and digit 1 must differ). Sightline is the
  family face where available.
- **Code and logs:** monospace with the same distinct-letterform rule.
- **Scale (px):** 12 caption, 14 body-small, 16 body, 20 subheading,
  28 heading, 40 display. Line height 1.5 body, 1.2 headings.
- Body text is never below 14 px in UI; primary reading text is 16 px+.

## 5. Layout and UI

- **Spacing grid:** 4 px base; use 4/8/12/16/24/32/48 steps only.
- **Corner radius:** 4 px controls, 8 px cards, 12 px dialogs.
- **Elevation:** flat surfaces with 1 px borders (`#24314D` on dark);
  shadows only for floating elements (menus, dialogs, dock previews).
- **Density:** comfortable by default; touch targets at least 40 px.
- **Iconography:** one icon set per app, symbolic (single-colour) style
  for toolbar/status icons, consistent stroke width, labelled where the
  action is not universally obvious. Icon-only toolboxes carry tooltips.
- **Notifications:** symbolic bell with a red count badge. Never a heart
  or folder glyph for notifications.
- **Motion:** 120–200 ms ease-out for state changes; respect reduced
  motion; no decorative animation in work surfaces.

## 6. README layout

Every README follows this order. Sections with nothing to say are omitted,
never left as placeholders.

1. **Header:** logo lockup (icon + name), one-line descriptor, badges
   (licence, build/status where real).
2. **Overview:** two to four sentences — what it is, who it is for, what
   it deliberately is not.
3. **Features:** short bullet list, plain language, no marketing claims.
4. **Status:** what is proven, where, and what remains unverified.
5. **Installation:** per platform/package, exact commands.
6. **Usage / quick start:** the smallest complete example that runs.
7. **Configuration:** options table (name, default, effect).
8. **Architecture:** components and how they link, including which parts
   surface in the UI. Diagram panels use `surface-dark`.
9. **Development:** build, test, and gate commands with expected results.
10. **Documentation:** links to docs/, wiki, and this style guide.
11. **Licence:** SPDX identifier and link to the licence file.

Tone: corporate professional, present tense, second person for
instructions, no personal names, no in-jokes, no roadmap promises stated
as facts.

## 7. Documentation

- One topic per page; headings in sentence case; tables for options,
  plain lists for steps.
- Commands are copy-paste exact and verified against the current tree.
- Help text (`--help`, GUI help, man pages) mirrors the documentation:
  same names, same defaults, same order of options.
- Changelog in Keep-a-Changelog format; no invented dates.

## 8. Code style

- **Formatting:** the language formatter decides (`rustfmt` defaults for
  Rust); no hand-aligned columns, no blanket reformatting of untouched
  files in unrelated changes.
- **Naming:** descriptive over abbreviated; units in names where a value
  carries one (`timeout_ms`); booleans read as predicates (`is_ready`).
- **Comments — required:**
  - Every public function/type: what it does, in one or two sentences,
    plus how it links to the UI or caller where that is not obvious
    (which view/control/event it serves, or that it is headless).
  - Module/file header: the component's role and its neighbours.
  - Non-obvious decisions: why, not what. Constraints, invariants, and
    failure behaviour are documented where they are enforced.
  - No personal names, dates-as-credit, or conversation references in
    comments.
- **Errors:** plain-language messages naming what failed and the next
  action; never a bare code where a sentence fits.
- **Safety defaults:** fail closed; report-only where an action could
  destroy data; explicit consent before anything irreversible.
- **Tests:** every behaviour change carries a test; gates are named,
  counted, and reported with exact pass/total numbers.

## 9. Commit messages

- Imperative subject, 72 characters or fewer, naming the component:
  `gui: guard QML load for Qt < 6.5`.
- Body explains why and what was verified, with gate counts.
- No personal names in subject or body.

## 10. Applying this guide

- Each project carries this file at `docs/STYLE.md` and links it from
  the README Documentation section.
- Deviations are documented in the project's copy with the reason;
  silent drift is a defect.
- When the guide changes, projects update their copy in the same round
  so the family never forks the system.

## Project deviations (RustV)

- **No logo asset yet.** The README header is text-only (name plus
  one-line descriptor) until a mark meeting section 2 exists; no
  placeholder artwork is published.
- **No installation section.** RustV is a kernel, not an installable
  package; the README Usage section covers building and booting.
- **No configuration table.** The only configuration surface is the
  build-time service manifest (`services.toml`); it is documented in
  `PLAN.md` rather than as runtime options.
