---
name: CipherMind
description: Paste a CTF challenge and get the answer, plus a readable trail of how it was found.
colors:
  accent: "#93a4f5"
  accent-strong: "#aab8ff"
  accent-ink: "#11162e"
  ground: "#171a21"
  panel: "#1b1f27"
  sunken: "#14171d"
  sunken-deep: "#12151b"
  raised: "#232833"
  hover: "#2a303c"
  line: "#2b313d"
  line-strong: "#3a4150"
  text: "#dde2ea"
  text-2: "#b0b8c6"
  muted: "#828ba0"
  muted-light: "#8f98ac"
  faint: "#5b6375"
  ok: "#74c69d"
  warn: "#e2b862"
  bad: "#e8807a"
typography:
  headline:
    fontFamily: "Atkinson Hyperlegible Next, Segoe UI, system-ui, -apple-system, sans-serif"
    fontSize: "1.75rem"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "-0.01em"
  title:
    fontFamily: "Atkinson Hyperlegible Next, Segoe UI, system-ui, -apple-system, sans-serif"
    fontSize: "1.375rem"
    fontWeight: 600
    lineHeight: 1.3
  title-compact:
    fontFamily: "Atkinson Hyperlegible Next, Segoe UI, system-ui, -apple-system, sans-serif"
    fontSize: "16px"
    fontWeight: 600
    letterSpacing: "-0.01em"
  body:
    fontFamily: "Atkinson Hyperlegible Next, Segoe UI, system-ui, -apple-system, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.5
  body-compact:
    fontFamily: "Atkinson Hyperlegible Next, Segoe UI, system-ui, -apple-system, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.45
  label:
    fontFamily: "Atkinson Hyperlegible Next, Segoe UI, system-ui, -apple-system, sans-serif"
    fontSize: "0.9375rem"
    fontWeight: 500
  label-compact:
    fontFamily: "Atkinson Hyperlegible Next, Segoe UI, system-ui, -apple-system, sans-serif"
    fontSize: "13px"
    fontWeight: 500
  data-answer:
    fontFamily: "Atkinson Hyperlegible Mono, ui-monospace, Cascadia Mono, Consolas, monospace"
    fontSize: "1.125rem"
    fontWeight: 400
    lineHeight: 1.55
  data:
    fontFamily: "Atkinson Hyperlegible Mono, ui-monospace, Cascadia Mono, Consolas, monospace"
    fontSize: "0.9375rem"
    fontWeight: 400
    lineHeight: 1.6
  data-compact:
    fontFamily: "Atkinson Hyperlegible Mono, ui-monospace, Cascadia Mono, Consolas, monospace"
    fontSize: "13.5px"
    fontWeight: 400
rounded:
  hairline: "2px"
  kbd: "4px"
  ctl: "6px"
  well: "8px"
  dlg: "12px"
  pill: "999px"
spacing:
  s1: "4px"
  s2: "8px"
  s3: "12px"
  s4: "16px"
  s5: "20px"
  s6: "24px"
  s8: "32px"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.accent-ink}"
    rounded: "{rounded.well}"
    padding: "0 24px"
    height: "44px"
  button-primary-hover:
    backgroundColor: "{colors.accent-strong}"
  button-primary-compact:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.accent-ink}"
    rounded: "{rounded.ctl}"
    padding: "0 12px"
    height: "32px"
  button-text:
    textColor: "{colors.text-2}"
    rounded: "{rounded.well}"
    padding: "0 14px"
    height: "44px"
  button-text-hover:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.text}"
  button-small:
    textColor: "{colors.text-2}"
    rounded: "{rounded.well}"
    padding: "0 12px"
    height: "36px"
  button-secondary-compact:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.text}"
    rounded: "{rounded.ctl}"
    padding: "0 12px"
    height: "32px"
  button-secondary-compact-hover:
    backgroundColor: "{colors.hover}"
  input-challenge:
    backgroundColor: "{colors.sunken-deep}"
    textColor: "{colors.text}"
    typography: "{typography.data}"
    rounded: "{rounded.well}"
    padding: "14px 16px"
  answer-well:
    backgroundColor: "{colors.sunken-deep}"
    textColor: "{colors.text}"
    typography: "{typography.data-answer}"
    rounded: "{rounded.well}"
    padding: "16px 18px"
  step-output:
    backgroundColor: "{colors.sunken-deep}"
    textColor: "{colors.text}"
    rounded: "{rounded.well}"
    padding: "10px 14px"
  trail-node:
    backgroundColor: "{colors.ground}"
    textColor: "{colors.text-2}"
    rounded: "{rounded.pill}"
    size: "28px"
  trail-node-last:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.accent-ink}"
    rounded: "{rounded.pill}"
    size: "28px"
  dialog:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.text}"
    rounded: "{rounded.dlg}"
---

# Design System: CipherMind

## Overview

**Creative North Star: "The Rail and Its Nodes"**

CipherMind is a dark, quiet instrument for undoing layered encodings. Everything sits on one graphite ground; surfaces are told apart by small tonal steps and 1px hairlines, not by cards or lift. The brand mark (a vertical rail with two hollow nodes and a filled periwinkle end node) is also the system's central diagram: both surfaces draw the decoding chain as that same rail, one node per layer, ending where the answer is.

The system has two densities sharing one world. The simple page at `/` is a single centred 760px column at 16px body size, with 44px touch targets and generous vertical rhythm. The advanced workbench at `/workbench/` tiles three square-edged panes (library, chain, inspector) under a 52px top bar at 14px body size, with 32px controls. Tokens, fonts, accent, status semantics and the rail are shared; density, control height and corner size are not.

Colour is rationed. One periwinkle accent marks interaction: the primary action, focus, links, selection, the last node. Green, amber and coral each mean exactly one outcome. Words are set in Atkinson Hyperlegible Next; anything the user pasted or the engine produced is set in its Mono cut.

**Key Characteristics:**
- Graphite ground with tonal surface steps and 1px hairlines; flat at rest.
- One periwinkle accent for interaction only.
- Three status colours with fixed meanings: green verified, amber uncertain, coral failed.
- Atkinson Hyperlegible Next for words, Atkinson Hyperlegible Mono for data.
- The brand mark's rail is the chain diagram on every surface.
- Two densities: roomy single column (simple page), tiled panes (workbench).

## Colors

A cool graphite neutral ladder with one soft periwinkle accent and three muted status hues, all tuned to sit at similar brightness on the dark ground.

### Primary
- **Periwinkle** (accent): the primary button, focus outlines, links, the caret, text selection (at 32% alpha), the selected-layer outline and drop indicator in the workbench, and the filled last node of the trail and brand mark.
- **Bright Periwinkle** (accent-strong): hover state of the primary button only.
- **Periwinkle Ink** (accent-ink): text on periwinkle fills; never used elsewhere.

### Neutral
- **Graphite Ground** (ground): page background on both surfaces and the chain pane; also the hollow fill of trail nodes.
- **Panel Graphite** (panel): workbench top bar, library and inspector panes, dialogs, selected-layer body. The simple page has no panels.
- **Sunken Well** (sunken, workbench) and **Deep Well** (sunken-deep, simple page): inset fields and data wells: textarea, flag input, answer well, step outputs, search box.
- **Raised Graphite** (raised) and **Hover Graphite** (hover): hover fills for quiet buttons; the workbench's default secondary button fill and its hover.
- **Hairline** (line) and **Strong Hairline** (line-strong): pane dividers and section rules (line); field strokes, the rail itself, node rings and button outlines (line-strong).
- **Bright Text** (text), **Secondary Text** (text-2): headings and primary copy; explanations, labels and quiet controls.
- **Muted** (muted, workbench) and **Muted Light** (muted-light, simple page): placeholders, hints, quiet links, hollow node rings. **Faint** (faint): skipped or blocked nodes and inactive dots in the workbench.

### Status
- **Verified Green** (ok): a verified result or found flag.
- **Uncertain Amber** (warn): a partial or unverified result.
- **Failed Coral** (bad): unsolved, failed steps, field errors.

### Named Rules
**The One Accent Rule.** Periwinkle marks interaction and the chain's end, nothing else. It is never a decorative fill, border or heading colour.

**The Fixed Meaning Rule.** Green, amber and coral each mean one outcome and are never used for decoration or emphasis. On the simple page they appear only in the status line (and coral for field errors); the workbench additionally carries them on rail nodes, the engine dot and toast icons, where they keep the same meanings.

## Typography

**Body Font:** Atkinson Hyperlegible Next (400, 500, 600; with Segoe UI, system-ui fallback), self-hosted woff2.
**Data Font:** Atkinson Hyperlegible Mono (400, 500; with ui-monospace, Cascadia Mono, Consolas fallback), self-hosted woff2.

**Character:** A legibility-first humanist sans paired with its own monospace cut, so prose and ciphertext share proportions while staying unmistakably different. Tabular numerals are on globally.

### Hierarchy
- **Headline** (600, 28px / 24px under 640px, 1.2, -0.01em, balanced wrap): the simple page's one h1.
- **Title** (600, 22px, 1.3): the result status heading. Workbench equivalents are compact: pane and brand titles at 16px, dialog titles at 19px.
- **Body** (400, 16px, 1.5): simple page copy, explanations capped near 62 to 66ch. Workbench body is 14px at 1.45.
- **Label** (500, 15px, text-2): field labels and section labels ("Answer", "How it was found") in sentence case. Workbench labels and controls run 12 to 13px.
- **Data** (Mono 400): 15px at 1.6 in the challenge box, 18px at 1.55 in the answer well (16px on phones), 14px in step outputs; 13.5px throughout the workbench.

### Named Rules
**The Mono Means Data Rule.** The Mono cut is reserved for ciphertext, answers, step outputs, flag prefixes and keys. Interface words never set in Mono.

**The Sentence Case Rule.** Labels and headings are sentence case at normal tracking; the only tracking adjustment is -0.01em on headline and brand sizes.

## Layout

The spacing scale is a 4px base (4, 8, 12, 16, 20, 24, 32), with the simple page also using 40, 48 and 96px for section breaks.

**Simple page:** one centred column, max 760px content plus 24px gutters (20px under 640px). Brand row on top (20px padding), then heading, lede, label, textarea, an actions row with the Options disclosure left and "Try an example" plus Solve right. Results follow in the same column after a 1px hairline rule (48px above, 40px below). Under 640px the actions stack, the primary button goes full width and the keyboard hint is hidden. Interactive targets are at least 44px tall.

**Workbench:** a full-height grid: 52px top bar, then three panes (264px library, flexible chain, 360 to 420px inspector) separated by hairlines. At 1240px the library becomes an off-canvas drawer with a scrim; at 1020px secondary top-bar items hide; at 860px panes switch through a pane switcher. Controls are 32px (26px small); coarse pointers get larger targets.

## Elevation & Depth

Flat at rest. Depth comes from the tonal ladder (sunken wells below the ground, panels and raised fills above it) and 1px hairlines. The simple page uses no shadows at all apart from the input focus halo (`0 0 0 3px` periwinkle at 18%). The workbench adds shadows only to things that float over the workspace.

### Shadow Vocabulary
- **Dialog** (`box-shadow: 0 24px 64px rgba(0,0,0,0.5)`): modal dialogs over a 62% graphite backdrop.
- **Toast** (`box-shadow: 0 10px 30px rgba(0,0,0,0.4)`): transient notifications.
- **Drawer** (`box-shadow: 12px 0 32px rgba(0,0,0,0.35)`): the library drawer at mid widths.
- **Focus halo** (`box-shadow: 0 0 0 3px rgba(147,164,245,0.18)`): simple page fields on focus, with a periwinkle border.

### Named Rules
**The Float-Only Shadow Rule.** A shadow means the element is floating above the workspace (dialog, toast, drawer). Anything in the page flow stays flat and is separated by hairlines.

## Shapes

Radius follows hierarchy: controls 6px, data wells 8px, dialogs 12px, workbench panes square and tiled. Pills (999px) for the engine status pill and chips; 4px for kbd keys; 2px for drop indicators and the binary node square. The simple page rounds its buttons and wells alike at 8px because its 44px controls sit at well scale. Circles belong to the rail: hollow ringed nodes, a filled end node.

## Components

### Buttons
- **Shape:** 8px on the simple page, 6px in the workbench.
- **Primary:** periwinkle fill, periwinkle-ink text, 600 weight. Simple page: 44px tall, 24px side padding, min 120px wide. Workbench: 32px tall, 12px padding.
- **Hover / Focus:** hover lifts to bright periwinkle; colour transitions run 160ms (simple) or 120ms (workbench). Focus is a 2px periwinkle outline offset 2px everywhere.
- **Quiet / Text:** transparent, text-2, raised fill on hover ("Try an example", workbench quiet buttons).
- **Small outlined:** 36px tall, 1px strong hairline, transparent fill, used for Copy with a 14px stroked inline-SVG icon.
- **Workbench secondary:** raised fill, strong hairline, 13px 500 text, hover graphite on hover; disabled at 45% opacity.

### Inputs / Fields
- **Style:** sunken well fill, 1px strong hairline, Mono text, periwinkle caret. Simple page: 8px radius, textarea 168px minimum, flag input 44px. Workbench: 6px radius, 32 to 34px tall.
- **Focus:** border turns periwinkle; the simple page adds the 3px focus halo.
- **Error:** coral border with a coral message below in 15px body.

### Status line
A 22px stroked SVG icon and a 22px 600 title tinted by outcome (green, amber or coral), with one sentence of explanation in text-2 below. This is the only place status colour appears on the simple page.

### Answer well
A sunken 8px well with a strong hairline holding the answer in 18px Mono, wrapping anywhere, with a "Answer" label and an outlined Copy button on the row above.

### Navigation
Simple page: brand (mark plus 17px 600 wordmark) left and a quiet muted "Advanced workbench" link right, underlined on hover. Workbench: a panel-coloured 52px top bar with brand, centred history and flag field, actions and an engine status pill on the right.

### The Rail (signature)
The chain drawn as the brand mark's rail. Simple page: a numbered trail of 28px circular nodes (2px strong-hairline ring, ground fill, 13px 600 numerals) joined by a 2px rail; the input node holds a small muted dot; the last node is filled periwinkle with ink numerals. Each step carries a 600 title, a one-sentence explanation and a sunken Mono output (max 9.5em, scrolls). On a fresh result the rail segments draw downward and steps settle in, staggered 90ms (420 to 520ms, ease-out), and both are removed under reduced motion. Workbench: a 44px rail column with a 1px line and 11px nodes whose ring colour carries the layer's state (green flag, amber shape, periwinkle encoded, coral failed, faint skipped); the selected layer gets a panel-filled body and a periwinkle outline around its node.

## Do's and Don'ts

### Do:
- **Do** separate regions with 1px hairlines (line, line-strong) and tonal steps rather than cards or shadows.
- **Do** keep periwinkle to the primary action, focus, links, selection and the chain's final node.
- **Do** set every ciphertext, answer and step output in Atkinson Hyperlegible Mono, and every interface word in Atkinson Hyperlegible Next.
- **Do** draw any decoding chain as the rail: ringed circular nodes on a vertical line, ending in the filled periwinkle node.
- **Do** follow the radius hierarchy: 6px controls, 8px wells, 12px dialogs, square panes.
- **Do** give simple-page controls a 44px minimum target and keep the 2px periwinkle focus outline visible.

### Don't:
- **Don't** use green, amber or coral for anything except their one outcome each.
- **Don't** wrap content in cards or give in-flow elements shadows; shadows are for dialogs, toasts and drawers only.
- **Don't** set interface words in the Mono cut or data in the sans.
- **Don't** add a second accent hue or use periwinkle as decoration.
- **Don't** bring the workbench's pane density or 32px controls onto the simple page, or flatten the workbench into a single column at desktop widths.
