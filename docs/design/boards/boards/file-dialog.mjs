// While the system's file window is open, and when it hangs: our window says that it waits, and the user can stop waiting.
import { btn, cols, icon, item, message, ring, sheet } from "../kit/kit.mjs";
import { filesPane, shopWith } from "../kit/files.mjs";

const msg = (t, acts = [], o = {}) => message(t, acts, { style: "box-shadow:none;max-width:587px;padding-top:10px;padding-bottom:10px", ...o });
const area = (inner, edge) => `<div class="onpane" style="width:587px"><div style="height:132px;border:1px solid var(--${edge});border-radius:8px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;text-align:center">${inner}</div></div>`;
const drop = `<span class="m">${icon("import", { size: 24 })}</span><span class="ui s">Drop the file here</span>${btn("Choose a file…", { focus: true })}`;
const waits = `${ring()}<span class="ui t">Waiting for the system's file window</span><span class="small m">It may be behind this one.</span>${btn("Stop waiting", { size: "md" })}`;

export default sheet("The system's file window", "Asya Connect has no file window of its own. The system's belongs to another program: it can hang, or be lost behind ours.", cols([
  item("In a dialog: the waiting stands in the place of the button that opened it", area(waits, "border")),
  item("After Stop waiting: as it was before, with the focus on the button", area(drop, "faint")),
  item("Chosen, and gone again before it was opened", area(`<span class="warn">${icon("tri", { size: 24 })}</span><span class="ui t">report.xml isn't there any more.</span>${btn("Choose another…", { focus: true })}`, "faint")),
], [
  item("Outside a dialog, as for Upload… in the Files pane: a message, until the file window is closed", [
    `<div style="border:1px solid var(--border);border-radius:8px;overflow:hidden;width:462px;margin-bottom:12px">${filesPane({ rows: shopWith({}).slice(1, 4) })}</div>`,
    msg(`<span class="row" style="gap:12px">${ring("s14")}<span>Waiting for the system's file window.<br>It may be behind this one.</span></span>`, ["<span>Stop waiting</span>"], { close: false }),
  ]),
  item("Another one is wanted while it is open", msg("The system's file window is open already. Finish there first.", ["<span>Stop waiting</span>"])),
  item("What it was for is gone: the connection was closed meanwhile", msg("Nothing was uploaded: web-01 was closed meanwhile.")),
]));
