// G4: the list of shortcuts on a Mac, in the form of shortcuts.png.
import { frame, note, window } from "../kit/kit.mjs";
import { list } from "../kit/shortcuts.mjs";

const inner = `<div class="grow" style="padding:16px 24px 24px">${note("info", "acc", "In a terminal, ⌘ belongs to Asya Connect and every other key goes to the server. In a remote screen every key goes there, ⌘ too. Press Right ⌘ alone to get the keyboard back.", { style: "margin-bottom:18px" })}<div class="row" style="gap:28px;align-items:flex-start">${["Sessions", "Remote screens (RDP, VNC)", "Connection list"].map((n) => `<div class="grow">${list(n, true)}</div>`).join("")}</div></div>`;
export default window({ os: "mac", style: "border-radius:10px", over: frame({ title: "Keyboard shortcuts", w: 980, h: 548 }, inner) });
