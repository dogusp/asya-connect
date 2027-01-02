// A1: a file is chosen and asks for its password.
import { btn, card, field, gap, group, icon, importFrame, row, window } from "../kit/kit.mjs";

export default window({ over: importFrame(3, [
  `<div class="title-s">mRemoteNG</div><div class="small m" style="margin:4px 0 16px">Choose confCons.xml, or an export from mRemoteNG 1.75 or later.</div>`,
  card(row([`<span class="s">${icon("file", { size: 20 })}</span>`, `<div class="grow"><div class="body-strong">confCons.xml</div><div class="small m" style="line-height:16px">214 KB</div></div>`, btn("Choose another…", { size: "md" })], { gap: 12 }), { style: "height:56px;padding:9px 12px 9px 15px" }),
  gap(16),
  group("File password", row([field({ hidden: 11, focus: true, caret: true, w: 330 }), btn("Open the file", { style: "height:32px" })]), "The password set in mRemoteNG for this file. It is used once and not kept."),
  `<div style="position:absolute;left:22px;bottom:18px">${group("Import into", field({ v: "My connections › Imported from mRemoteNG", list: true, w: 340 }))}</div>`,
], ["Nothing is written until you press Import.", "Import", true]) });
