// D7: everything allowed on this computer, to see and take back. The other kinds are on settings-states.
import { field, gap, icon, row, settings, window } from "../kit/kit.mjs";
import { connections, kinds } from "../kit/allowed.mjs";

export default window({ over: settings("Security", [
  `<div class="row ui-strong s" style="gap:4px;margin:-4px 0 6px -4px"><span class="m">${icon("left")}</span>Security</div>`,
  row(['<div class="title-l grow">Allowed on this computer</div>', field({ ph: "Filter", icon: "filter", w: 220 })], { style: "margin-bottom:12px" }),
  kinds(0), gap(14), connections(),
]) });
