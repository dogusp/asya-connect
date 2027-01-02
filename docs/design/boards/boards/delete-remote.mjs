// Deleting on a server can't be undone, so it asks.
import { body, btn, btns, question, sp, window } from "../kit/kit.mjs";
import { beside, filesPane, running, shopWith } from "../kit/files.mjs";

export default window({
  session: beside(filesPane({ rows: shopWith({ releases: { sel: true } }), transfers: running })),
  over: question({ w: 500, title: "Delete releases from web-01?", ic: "trash", icColor: "neg" }, body("It holds 214 files. They can't be brought back."), btns([sp, btn("Cancel", { focus: true }), btn("Delete", { kind: "neg" })])),
});
