# Dashboard design

How `doberman dash` should look and behave, and why. The page is one file, `src/doberman/dash/page.html`. It has no build step and loads nothing from the network.

## Who it is for

1. **The engineer at the keyboard.** An agent is running in another window. They need to see what it is asking for, answer, and go back to work.
2. **The reviewer afterwards.** They need to find a decision, see why it was made, link to it, and export it.

When the two pull apart, the engineer wins.

## Character

Exact, unhurried, guarded. The model is railway block signalling: a train enters a section only when the signal allows it, and every signal has one meaning.

**The gate mark** is the one piece of ornament, and it carries information. It is a line meeting a gate:

| Mark | Meaning |
|---|---|
| The line runs through the gate | `PASS` |
| The line stops short of the gate | `AUTH`, a person was asked |
| The line ends on a thick bar | `BLOCK` |
| The line is dashed | `ALERT`, seen but not enforced |

A session is a row of these marks, oldest on the left.

## Rules

- **Colour means a verdict.** Green, amber, red and violet appear nowhere else, and the word is always beside the colour. The brand tan stays in the logo.
- **Lists and records.** A list on the left, the selected item on the right. No cards in a grid, no headline numbers, no charts.
- **Hairlines separate things.** No shadows for depth, no glass, no gradients.
- **Two typefaces.** Archivo for the interface, JetBrains Mono for values a person might copy: verdicts, ids, reason codes, times.
- **13px text and 32px rows** with a pointer; 44px targets on touch.
- **Light and dark are equal.** Each colour is declared once with `light-dark()`. Text meets 4.5:1 on every surface, and a test checks it.
- **Motion explains a change** in 120 to 200 ms, and stops under reduced motion.

## Promises the page must keep

- Approve and Deny each take two presses, at least half a second apart. A held key or a double-click never confirms.
- A key acts only on the approval that is on screen.
- A new approval never replaces the one being read or just answered.
- An approval that has expired, or that the page cannot refresh, cannot be answered.
- An approval that needs a code cannot be sent without six digits, and is called "sent", not "approved".
- "On guard" appears only when the server says Doberman is enforcing.
- An outcome that was not recorded is called "not recorded".
- Full session ids are not shown. **Copy as JSON** and **Export shown rows** contain the stored, redacted row, which includes the id.
- Values from the log are written as text, never as HTML.

`tests/unit/test_dash_page.py` pins these.
