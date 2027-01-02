// D7: everything allowed on this computer, to see and take back.
import { field, gap, icon, row, seg, settings, window } from "../kit/kit.mjs";
import { connections } from "../kit/allowed.mjs";

export default window({ over: settings("Security", [
  `<div class="row ui-strong s" style="gap:4px;margin:-4px 0 6px -4px"><span class="m">${icon("left")}</span>Security</div>`,
  `<div class="title-l" style="margin-bottom:16px">Allowed on this computer</div>`,
  row([seg([["Connections", 3], ["Credentials", 7], ["Server keys", 41], ["Certificates", 4]], 0, { w: 530 }), '<span class="grow"></span>', field({ ph: "Filter", icon: "filter", w: 220 })]),
  gap(14), connections(),
]) });
