# The boards

The drawings of Asya Connect's screens, as HTML and CSS. Each is rendered dark and light from one source, and
shown to the owner. What a board must show is in `../to-draw.md`; approved pictures go to `../screens`.

## Rendering

```bash
node docs/design/boards/render.mjs --out /tmp/boards                  # all of them
node docs/design/boards/render.mjs --out /tmp/boards approval import-files
```

It needs Node and `google-chrome`, and no network. It writes `<board>.png` and `<board>-light.png`, 1280 wide;
with `--html` also the page, to look at in a browser. It ends with an error when it finds text that is cut, lies
over other text or outside its frame, is under 4.5:1, or a screen that is higher than 800. It also stops when a
colour in `kit/kit.css` differs from `app/qml/Theme.qml`.

## What is where

- `boards/`: one file per board. It returns HTML and knows nothing about the theme.
- `kit/kit.css`: the tokens of every theme, the type, the controls. The fonts are the app's own.
- `kit/kit.mjs`: the window, the tree, the frames, the controls, the sheets.
- `kit/icons.mjs`: the app's icons, read from `Icons.qml`, the ones the app still lacks, and the signs that the
  bundled fonts lack (⌘ ⇧ ⌥ ⌃ ⌫ ⏎ → ●).
- The other files in `kit/`: parts that two boards share. `kit/schemes.mjs` holds the terminal's colour schemes; its
  values are those of the table in `docs/DESIGN.md`, and change there and here together.
- `check-settings` and `check-editor-advanced` draw two approved pictures again, to compare the kit with them
  (`editor-advanced` is the new drawing).
  `import-states`, `approval-questions` and `settings-states` show states that the screens have no room for.

The theme is `data-theme` on the page: `dark`, `light`, or `night-sky` (a Windows contrast theme), with
`data-contrast="more"` for more contrast.

## Telling the check that something is meant

| Attribute | Meaning |
| --- | --- |
| `data-off` | unavailable, or a placeholder as approved: its contrast is not checked |
| `data-scroll` | a list that goes on below its edge |
| `data-over` | lies over something on purpose |
| `data-cut`, `data-long` | a cell that cuts long text |
| `data-part` | a window of which only a part is shown |

Only made-up names: `example.internal`, `192.0.2.0/24`.
