// The Files pane of sftp.png with the menu of a file open.
import { at, menu, window } from "../kit/kit.mjs";
import { beside, filesPane, running, shopWith } from "../kit/files.mjs";

export const fileMenu = [{ t: "Download", k: "Ctrl Enter" }, { t: "Download to…" }, "-", { t: "Rename", k: "F2" }, { t: "Permissions…", k: "Alt Enter" }, { t: "Copy path", k: "Ctrl C" }, "-", { t: "New folder", k: "Ctrl Shift N" }, "-", { t: "Delete…", k: "Delete", neg: true }];

export default window({
  session: beside(filesPane({ rows: shopWith({ "deploy.sh": { sel: true, target: true } }), transfers: running })),
  float: at(880, 345, `<div data-lint class="shadow" style="border-radius:8px">${menu(fileMenu)}</div>`),
});
