// B2: the editor's card after the decision, as wide as its column in editor-advanced.png.
import { btn, cols, error, field, hint, icon, item, message, note, row, sheet, tag } from "../kit/kit.mjs";

const bullets = (rows) => `<div class="ui" style="margin:4px 0 11px;padding-left:16px">${rows.map((r) => `<div style="display:list-item;margin-bottom:2px">${r}</div>`).join("")}</div>`;
const strong = (s) => `<div class="ui-strong">${s}</div>`;
const say = (s) => `<div class="ui s" style="margin-top:6px">${s}</div>`;
const on = (inner) => `<div class="onpane" style="width:363px">${inner}</div>`;
const off = (first, list, more) => note("tri", "warn", [strong("Off until you allow it on this computer"), say(first), bullets(list), ...more]);
const agent = 'Forwards your SSH agent <span class="m">(Tunnels)</span>';

export default sheet("The approval card in the editor", "At the top of the Advanced page of SSH, RDP and VNC, for what a shared connection does with this computer.", cols([
  item("Off", on(off("These settings from the Team share act on your computer:", ["Runs the proxy command", agent], [btn("Allow on this computer"), hint("Asked again whenever one of them changes.")]))),
  item("Off, from an import, in My connections", on(off("This command came with an import.", ["Runs the proxy command"], [btn("Allow on this computer"), hint("Asked again whenever one of them changes.")]))),
], [
  item("Allowed", on(note("check", "pos", [strong("Allowed on this computer on 22 December"), hint("Runs the proxy command, forwards your SSH agent", { style: "margin-top:3px" })], { center: true, end: btn("Withdraw", { size: "md" }) }))),
  item("Changed since", on(note("tri", "warn", [strong("Changed since you allowed it on 22 December"), bullets([`Runs the proxy command ${tag("Changed", "new")}`, agent, `Opens port 5433 <span class="m">(Tunnels)</span> ${tag("New", "new")}`]), btn("Allow on this computer"), hint("Asked again whenever one of them changes.")]))),
  item("Edited, not saved", on(off("These settings from the Team share act on your computer:", ["Runs the proxy command", agent], [btn("Allow on this computer", { off: true }), hint("Save first, then allow what you saved.")]))),
], [
  item("Cannot be allowed, on RDP's Advanced page", on(note("tri", "warn", [strong("Folder missing"), `<div class="m12 s" style="margin:4px 0 10px">~/Shared/win-jump</div>`, row([btn("Choose…"), btn("Allow on this computer", { off: true })])]))),
  item("After Withdraw", message("web-02 may no longer use your computer.", ["<span>Undo</span>"], { style: "box-shadow:none" })),
  item("After Withdraw, while its session is open", message("web-02 may no longer use your computer.<br>The open session keeps what it has until it ends.", ["<span>Undo</span>"], { style: "box-shadow:none;padding-top:10px;padding-bottom:10px;gap:14px" })),
]));
