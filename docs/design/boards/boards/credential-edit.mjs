// I4: adding, changing and replacing a credential, and the encrypted file: export and import. The words are those of
// app/src/view/vault/credentials.rs where it has them.
import { btn, btns, card, check, cols, field, gap, group, icon, item, menu, message, note, progress, question, row, seg, sheet, small, sp, table } from "../kit/kit.mjs";

const kinds = ["Password", "SSH key", "Key passphrase", "Token"];
const q = (title, ...x) => question({ shadow: false, w: 560, title }, ...x);
const save = btns([sp, btn("Cancel"), btn("Save", { kind: "accent", key: "Enter" })]);
const withBtn = (f, b) => row([`<div class="grow" style="min-width:0">${f}</div>`, b]);
const wide = { style: "height:32px" };
const notes = group("Notes", field({ ph: "Optional" }), "", { sec: true });
const add = (kind, name, user, parts, o = {}) => q("Add a credential", group("Kind", seg(kinds, kind, { w: 496 })), gap(16), group("Name", field({ v: name, mono: true, err: !!o.taken }), "", { err: o.taken }), gap(16), user === null ? "" : group("User name", field(user ? { v: user } : { ph: "Optional" }), "Used when a connection gives none") + gap(16), parts.join(gap(16)), gap(16), notes, save);
const key = (o = {}) => [
  group("Key", row([btn("Choose a file…", wide), btn("Paste", wide)]) + (o.bad ? "" : `<div class="row" style="gap:8px;margin-top:8px"><span class="pos">${icon("check")}</span><span class="small s nw">ED25519&nbsp; <span class="m12 t">SHA256:7fQx2cV4yLs9hWb0Kp6rTe1aJ3uN8dGiZoXmNq1LmZQ</span></span></div>`), "", { err: o.bad }),
  ...(o.bad ? [] : [group("Passphrase", field({ hidden: 14, eye: true, err: !!o.pass }), "", { err: o.pass })])];
const pick = (on, name, about) => `<div class="row" style="padding:7px 0;gap:12px">${check(on, `<span class="mono">${name}</span>`)}<span class="small m" style="margin-left:auto">${about}</span></div>`;

const msg = (t, acts = []) => message(t, acts, { style: "box-shadow:none;max-width:560px;padding-top:10px;padding-bottom:10px" });
const ui = (t, c = "s") => `<span class="ui ${c}" style="white-space:normal">${t}</span>`;
const two2 = (name, user) => `<div class="m13 t">${name}</div>${user ? small(user, { style: "line-height:15px" }) : ""}`;
const list = (v) => field({ v, list: true, style: "min-height:28px;padding:4px 8px 4px 10px" });

export default sheet("Adding, changing, exporting and importing credentials", "Over Settings › Credentials. Deleting acts at once, with Undo.", cols([
  item("A password", add(0, "db-readonly", "readonly", [group("Password", withBtn(field({ v: "vK7mQx2RtLp9WnZc4HsB", mono: true, eye: true }), btn("Make one", wide)), "20 characters. It is shown this once.")])),
  item("The passphrase of a key file", add(2, "laptop-key", null, [group("Key file", withBtn(field({ v: "~/.ssh/id_ed25519", mono: true }), btn("Choose a file…", wide))), group("Passphrase", field({ hidden: 16, eye: true }))])),
  item("In HashiCorp Vault: a path in place of the secret", q("Add a credential", group("Kind", seg(kinds, 0, { w: 496 })), gap(16), group("Name", field({ v: "prod-admin", mono: true })), gap(16), group("Path", withBtn(field({ v: "kv/ops/prod-admin", mono: true }), btn("Choose…", wide)), "Read from HashiCorp Vault at every connection. Nothing of it is kept here."), gap(16), notes, save)),
  item("Show, on a private key: asked once in 5 minutes", q("Enter your vault password to show the key", group("Vault password", field({ caret: true, focus: true, eye: true })), btns([sp, btn("Cancel"), btn("Show", { kind: "accent", key: "Enter" })]))),
  item("After Delete", message("team-deploy deleted. 14 connections now ask when they connect.", ["<span>Undo</span>"], { style: "box-shadow:none" })),
], [
  item("An SSH key", add(1, "team-deploy", "deploy", key())),
  item("A name that is taken, and a token", add(3, "team-deploy", null, [group("Token", field({ hidden: 26, eye: true }))], { taken: "You have a credential called team-deploy." })),
  item("The key is not one, or its passphrase is wrong", card([...key({ bad: "This isn't a private key. Did you choose the .pub file?" }), gap(16), key({ pass: "This passphrase doesn't open the key." })[1]].join(""), { style: "width:560px" })),
  item("Replace key…", q("Replace the key of team-deploy", note("info", "acc", "14 connections use it. Put the new public key on their servers first."), gap(16), key().join(gap(16)), btns([sp, btn("Cancel"), btn("Replace", { kind: "accent" })]))),
  item("Edit: the user name and the notes change without typing the secret again", q("Edit win-operator", group("Name", field({ v: "win-operator", mono: true })), gap(16), group("User name", field({ v: "operator", caret: true, focus: true }), "Used when a connection gives none"), gap(16), group("Password", row([`<span class="ui s grow">Stays as it is</span>`, btn("Replace…", wide)])), gap(16), notes, save)),
]), cols([
  item("Export, encrypted…", q("Export credentials", card([pick(true, "team-deploy", "SSH key"), pick(true, "win-operator", "Password"), pick(false, "kiosk-vnc", "Password")], { style: "padding:5px 15px;margin-bottom:16px" }), `<div class="row" style="gap:12px;align-items:flex-start"><div class="grow">${group("Password for the file", field({ hidden: 18, eye: true }))}</div><div class="grow">${group("Repeat", field({ hidden: 18 }))}</div></div>`, row([`<div style="width:160px">${progress(85)}</div>`, '<span class="small pos">Strong</span>'], { style: "margin:10px 0 16px" }), note("info", "acc", "Whoever has the file and this password has these credentials."), gap(16), group("Vault password", field({ hidden: 14, eye: true })), btns([sp, btn("Cancel"), btn("Save the file…", { kind: "accent" })]))),
  item("Exported. When it is on a memory stick, and when others may read it", [msg("2 credentials exported to ~/Documents/Asya Connect credentials."), gap(8), msg("2 credentials exported to /media/stick/Asya Connect credentials.<br>If it is on a memory stick, eject that before you pull it out."), gap(8), msg("2 credentials exported to /srv/share/Asya Connect credentials.<br>Others may be able to read this file, so only its password protects<br>it. Delete it when you don't need it any more.")]),
], [
  item("Import: the file was chosen, and has a password of its own", q("Import credentials", `<div class="m12 m" style="margin:-10px 0 16px">~/Documents/Asya Connect credentials</div>`, group("Password of this file", field({ caret: true, focus: true, eye: true }), "The one it was exported with, not your vault's."), btns([btn("Choose another file…", { kind: "plain flush" }), sp, btn("Cancel"), btn("Continue", { kind: "accent", key: "Enter" })]))),
  item("The wrong one, and a file that is something else", card([group("Password of this file", field({ caret: true, err: true, eye: true }), "", { err: "This is not the password of this file." }), gap(16), note("tri", "neg", "This file was written by a newer Asya Connect. Update Asya Connect to read it.")].join(""), { style: "width:560px" })),
  item("After the import. Undo gives back what was replaced; what was added stays", [msg("3 credentials added to your vault.", []), gap(8), msg("2 credentials added to your vault, 1 replaced.", ["<span>Put the replaced one back</span>"]), gap(8), msg("1 credential has again what was there before.")]),
  item("The vault changed while the list was open", msg("Your vault has changed since the file was read. Read the file<br>again. Nothing was imported.", ["<span>Read again</span>"])),
]), cols([
  item("What becomes of each. Nothing of yours is replaced unless you choose it", question({ shadow: false, w: 860, title: "Import 5 credentials" }, `<div class="body s">A name you have already gets a free one beside yours. To put the file's in place of yours, choose Replace mine.</div>`, gap(16),
    table([{ t: "In the file" }, { w: 130, t: "Kind" }, { w: 220, t: "In your vault" }, { w: 200, t: "Import" }], [
      [two2("backup-key", "deploy"), ui("SSH key"), ui("Not there"), list("Add")],
      [two2("bank", "operator"), ui("Password"), ui("Yours has another user name and secret."), list("Add as bank (2)")],
      [two2("win-operator", "operator"), ui("Password"), ui("Yours has another secret."), list("Replace mine")],
      [two2("team-deploy", "deploy"), ui("SSH key"), ui("The same"), ui("Left out", "m")],
      [two2("bad\\u{202e}", ""), ui("Password"), `<span class="ui warn" style="white-space:normal">Its name has signs that can't be used.</span>`, ui("Can't be imported", "m")],
    ], { h: 52 }), btns([small("3 are imported, 1 replaces yours."), sp, btn("Cancel", { focus: true }), btn("Import 3", { kind: "accent" })]))),
], [
  item("The choices of a row", menu([{ t: "Add as bank (2)", on: true }, { t: "Add under another name…" }, { t: "Replace mine" }, "-", { t: "Leave out" }], { w: 250 })),
]));
