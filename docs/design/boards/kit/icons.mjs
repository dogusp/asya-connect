// The icons of the boards: those of app/qml/Controls/Icons.qml, read from that file so that they
// never differ, and the ones Icons.qml does not have yet, drawn the same way (16×16 grid, 1.8 stroke).
import { readFileSync } from "node:fs";

const qml = readFileSync(new URL("../../../../app/qml/Controls/Icons.qml", import.meta.url), "utf8");
export const ours = Object.fromEntries([...qml.matchAll(/property string (\w+): "([^"]+)"/g)].map((m) => [m[1], m[2]]));

const shield = "M 8 1.8 L 13.2 3.6 V 7.6 C 13.2 10.8 11 13.2 8 14.3 C 5 13.2 2.8 10.8 2.8 7.6 V 3.6 Z";
const missing = {
  search: "M 7 2.5 A 4.5 4.5 0 1 1 7 11.5 A 4.5 4.5 0 1 1 7 2.5 Z M 10.3 10.3 L 13.5 13.5",
  plus: "M 8 3 V 13 M 3 8 H 13",
  menu: "M 2.5 4.5 H 13.5 M 2.5 8 H 13.5 M 2.5 11.5 H 13.5",
  more: "M 3.2 8 h .01 M 8 8 h .01 M 12.8 8 h .01",
  check: "M 3.5 8.5 L 6.5 11.5 L 12.5 5",
  checkS: "M 4.5 8.2 L 7 10.7 L 11.5 5.8",
  down: "M 4 6 L 8 10 L 12 6",
  left: "M 10 4 L 6 8 L 10 12",
  shieldOk: shield + " M 5.6 7.9 L 7.4 9.7 L 10.6 6.3",
  shieldAsk: shield + " M 8 5 V 8.2 M 8 10.7 h .01",
  shieldOpen: "M 13.2 9 V 3.6 L 8 1.8 L 2.8 3.6 V 7.6 C 2.8 10.8 5 13.2 8 14.3 C 9.3 13.8 10.5 13.1 11.3 12.1 M 1.8 1.8 L 14.2 14.2",
  unlock: "M 4.5 7.5 H 11.5 A 1 1 0 0 1 12.5 8.5 V 12.5 A 1 1 0 0 1 11.5 13.5 H 4.5 A 1 1 0 0 1 3.5 12.5 V 8.5 A 1 1 0 0 1 4.5 7.5 Z M 5.5 7.5 V 4.8 A 2.5 2.5 0 0 1 10.4 4",
  import: "M 8 2.5 V 10 M 5 7.2 L 8 10.2 L 11 7.2 M 3 13.5 H 13",
  source: "M 3 2.5 H 13 A 1 1 0 0 1 14 3.5 V 6.5 A 1 1 0 0 1 13 7.5 H 3 A 1 1 0 0 1 2 6.5 V 3.5 A 1 1 0 0 1 3 2.5 Z M 3 8.5 H 13 A 1 1 0 0 1 14 9.5 V 12.5 A 1 1 0 0 1 13 13.5 H 3 A 1 1 0 0 1 2 12.5 V 9.5 A 1 1 0 0 1 3 8.5 Z",
  tri: "M 8 2.2 L 14.5 13.6 H 1.5 Z M 8 6.6 V 9.6 M 8 11.6 h .01",
  info: "M 8 1.8 A 6.2 6.2 0 1 1 8 14.2 A 6.2 6.2 0 1 1 8 1.8 Z M 8 7.6 V 11 M 8 5.2 h .01",
  file: "M 4 2 H 9.2 L 12.5 5.3 V 13 A 1 1 0 0 1 11.5 14 H 4.5 A 1 1 0 0 1 3.5 13 V 2.5 Z M 9 2.2 V 5.5 H 12.3",
  eye: "M 1.5 8 C 3 5 5.3 3.6 8 3.6 C 10.7 3.6 13 5 14.5 8 C 13 11 10.7 12.4 8 12.4 C 5.3 12.4 3 11 1.5 8 Z M 8 6.2 A 1.8 1.8 0 1 1 8 9.8 A 1.8 1.8 0 1 1 8 6.2 Z",
  key: "M 5 8.2 A 2.9 2.9 0 1 1 5 14 A 2.9 2.9 0 1 1 5 8.2 Z M 7.1 9 L 14 2 M 11.3 4.7 L 13.6 7 M 9.2 6.8 L 10.9 8.5",
  usbkey: "M 5 5.5 H 11 A 1 1 0 0 1 12 6.5 V 13 A 1.5 1.5 0 0 1 10.5 14.5 H 5.5 A 1.5 1.5 0 0 1 4 13 V 6.5 A 1 1 0 0 1 5 5.5 Z M 5.7 5.5 V 1.8 H 10.3 V 5.5 M 8 8.6 A 1.5 1.5 0 1 1 8 11.6 A 1.5 1.5 0 1 1 8 8.6 Z",
  out: "M 9.5 2.5 H 13.5 V 6.5 M 13.3 2.7 L 7.5 8.5 M 6.5 3.5 H 3.5 A 1 1 0 0 0 2.5 4.5 V 12.5 A 1 1 0 0 0 3.5 13.5 H 11.5 A 1 1 0 0 0 12.5 12.5 V 9.5",
  tunnel: "M 2 5.5 H 12.5 M 10 3 L 12.5 5.5 L 10 8 M 14 10.8 H 3.5 M 6 8.3 L 3.5 10.8 L 6 13.3",
  bell: "M 4 11 V 7 A 4 4 0 0 1 12 7 V 11 L 13.2 12.2 H 2.8 Z M 6.8 14.2 H 9.2",
  pin: "M 6 2 H 10 M 6.5 2 V 6.5 L 4.5 9 H 11.5 L 9.5 6.5 V 2 M 8 9 V 14",
  up: "M 8 13.5 V 6 M 5 8.8 L 8 5.8 L 11 8.8 M 3 2.5 H 13",
  mic: "M 8 1.8 A 2 2 0 0 1 10 3.8 V 7.5 A 2 2 0 0 1 6 7.5 V 3.8 A 2 2 0 0 1 8 1.8 Z M 3.8 7.5 A 4.2 4.2 0 0 0 12.2 7.5 M 8 11.7 V 14.2 M 5.5 14.2 H 10.5",
  printer: "M 4.5 5.5 V 2 H 11.5 V 5.5 M 4.5 11.5 H 3 A 1 1 0 0 1 2 10.5 V 6.5 A 1 1 0 0 1 3 5.5 H 13 A 1 1 0 0 1 14 6.5 V 10.5 A 1 1 0 0 1 13 11.5 H 11.5 M 4.5 9 H 11.5 V 14 H 4.5 Z",
  monitor: "M 3 2.8 H 13 A 1 1 0 0 1 14 3.8 V 10 A 1 1 0 0 1 13 11 H 3 A 1 1 0 0 1 2 10 V 3.8 A 1 1 0 0 1 3 2.8 Z M 8 11 V 13.5 M 5 13.5 H 11",
  clip: "M 5.5 3 H 4 A 1 1 0 0 0 3 4 V 13 A 1 1 0 0 0 4 14 H 12 A 1 1 0 0 0 13 13 V 4 A 1 1 0 0 0 12 3 H 10.5 M 6 1.8 H 10 V 4.4 H 6 Z",
  link: "M 6.7 9.3 L 9.3 6.7 M 7.3 4.6 L 8.8 3.1 A 2.9 2.9 0 0 1 12.9 7.2 L 11.4 8.7 M 8.7 11.4 L 7.2 12.9 A 2.9 2.9 0 0 1 3.1 8.8 L 4.6 7.3",
  film: "M 3 3 H 13 A 1 1 0 0 1 14 4 V 12 A 1 1 0 0 1 13 13 H 3 A 1 1 0 0 1 2 12 V 4 A 1 1 0 0 1 3 3 Z M 6.6 5.8 L 10.4 8 L 6.6 10.2 Z",
  folderPlus: ours.folder + " M 8 7 V 11 M 6 9 H 10",
  refresh: "M 13 8 A 5 5 0 1 1 11.4 4.3 L 13 5.8 M 13 2.5 V 5.8 H 9.7",
  trash: "M 2.8 4.5 H 13.2 M 6 4.3 V 2.5 H 10 V 4.3 M 4.2 4.5 L 4.8 13.5 H 11.2 L 11.8 4.5 M 6.8 7 V 11 M 9.2 7 V 11",
  user: "M 8 2.3 A 2.8 2.8 0 1 1 8 7.9 A 2.8 2.8 0 1 1 8 2.3 Z M 2.8 13.8 C 3.2 11.2 5.3 10 8 10 C 10.7 10 12.8 11.2 13.2 13.8",
};
export const icons = { ...missing, ...ours };

// Signs that Ubuntu Sans and Ubuntu Sans Mono do not have, drawn here so that no other font is used.
const signs = {
  "⌘": "M4.2 4.2H7.8V7.8H4.2Z M4.2 4.2H3A1.2 1.2 0 1 1 4.2 3V4.2 M7.8 4.2V3A1.2 1.2 0 1 1 9 4.2H7.8 M7.8 7.8H9A1.2 1.2 0 1 1 7.8 9V7.8 M4.2 7.8V9A1.2 1.2 0 1 1 3 7.8H4.2",
  "⇧": "M6 1.5L10.5 6H8V10.2H4V6H1.5Z", "⌥": "M1.5 3H4.5L7.5 9.5H10.5 M7.5 3H10.5", "⌃": "M2.5 6.5L6 3L9.5 6.5",
  "⌫": "M4 2.5H10.8V9.5H4L1 6Z M5.8 4.6L8.6 7.4M8.6 4.6L5.8 7.4", "⏎": "M10 2.5V6.8H2 M4.5 4.3L2 6.8L4.5 9.3", "→": "M1.5 6H10.5 M7.5 3L10.5 6L7.5 9",
};
export const drawSigns = (html) => html.replace(/[⌘⇧⌥⌃⌫⏎→]/g, (c) => `<svg class="sign" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.1" stroke-linecap="round" stroke-linejoin="round"><path d="${signs[c]}"/></svg>`)
  .replaceAll("●", '<svg class="sign dot1" viewBox="0 0 7 12" fill="currentColor"><circle cx="3.5" cy="6.4" r="2.9"/></svg>');

const thin = { shieldOk: 1.4, shieldAsk: 1.4, shieldOpen: 1.4, tri: 1.4, info: 1.4, file: 1.4, folder: 1.25, source: 1.3, lock: 1.4, unlock: 1.4, filter: 1.4, search: 1.4, menu: 1.4, plus: 1.3, close: 1.4, minimize: 1.4, maximize: 1.4, pane: 1.3, import: 1.5, eye: 1.3, key: 1.4, usbkey: 1.4, out: 1.4, tunnel: 1.5, bell: 1.4, pin: 1.4, monitor: 1.4, clip: 1.4, link: 1.4, film: 1.4, folderPlus: 1.4, refresh: 1.4, trash: 1.4, up: 1.5, chevron: 1.3, down: 1.6, left: 1.6, user: 1.4, more: 2.2, check: 1.8, checkS: 2 };

// The approved pictures draw most icons a little lighter than the 1.8 of DESIGN.md; `thin` holds
// what was measured on them, so that the boards look like their neighbours.
export const icon = (name, o = {}) => {
  if (!icons[name]) throw new Error(`no icon called ${name}`);
  const size = o.size ?? 16;
  const turn = o.turn ? ` transform="rotate(${o.turn} 8 8)"` : "";
  return `<svg class="${o.cls ?? ""}" width="${size}" height="${size}" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="${o.stroke ?? thin[name] ?? 1.8}" stroke-linecap="round" stroke-linejoin="round"${o.style ? ` style="${o.style}"` : ""}><path d="${icons[name]}"${turn}/></svg>`;
};
