// F2: full screen, with everything in the bar and where the keyboard is.
import { at, message, remote } from "../kit/kit.mjs";
import { bar, where } from "../kit/remote.mjs";

const mid = (top, inner) => `<div style="position:absolute;left:0;right:0;top:${top}px;display:flex;justify-content:center" data-lint>${inner}</div>`;
export default `<div class="window" style="display:block">${at(0, 0, remote(1278, 798))}
  ${mid(11, bar({ b: "RDP", name: "win-jump", shadow: true, parts: ["Monitors: 2 of 3", "Send keys", "Clipboard: on", "More"] }))}
  ${mid(58, `<div class="row small s" style="gap:5px;height:28px;padding:0 12px;border-radius:6px;background:var(--raised);border:1px solid var(--bstrong);box-shadow:0 8px 24px rgba(0,0,0,.3)">${where.there}</div>`)}
  ${mid(672, message("Keys now go to win-jump. Press Right Ctrl alone to get them back.", ["<span>Got it</span>"], { close: false, style: "padding-right:16px" }))}</div>`;
