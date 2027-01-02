// The vault's password: checking it, a new one in place of a forgotten one with a security key, and turning on the
// keyring, which asks for it. The words are those of app/src/view/vault.rs where it has them.
import { body, btn, btns, cols, error, field, gap, group, icon, item, message, note, progress, question, row, sheet, small, sp, sw } from "../kit/kit.mjs";
import { rows } from "../kit/settings.mjs";

const q = (title, ...x) => question({ shadow: false, w: 500, title }, ...x);
const md = (t) => btn(t, { size: "md" });
const go = (t, o = {}) => btn(t, { kind: "accent", key: "Enter", ...o });
const msg = (t, acts = []) => message(t, acts, { style: "box-shadow:none;max-width:560px;padding-top:10px;padding-bottom:10px" });
const mine = (o = {}) => group("Vault password", field({ caret: true, focus: !o.err, eye: true, err: !!o.err }), "", { err: o.err });
const fresh = (o = {}) => [group("New password", field({ hidden: 19, eye: true })), row([`<div style="width:160px">${progress(85)}</div>`, '<span class="small pos">Strong</span>'], { style: "margin:10px 0 16px" }), group("Repeat", field({ hidden: o.err ? 17 : 19, err: !!o.err }), "", { err: o.err })].join("");
const forgot = btn("I forgot it…", { kind: "plain flush" });
const check = (err) => q("Check your vault password", body("To see whether you still know it. Nothing is changed."), gap(16), mine({ err }), btns([forgot, sp, btn("Cancel"), go("Check")]));
const keyring = (text, err) => q("Let this computer open the vault", body(text), gap(16), mine({ err }), btns([sp, btn("Cancel"), go("Turn on")]));

export default sheet("The vault's password", "From Settings › Security, Your vault. The password is the only way back if the others are lost.", cols([
  item("The rows of the page while the password wasn't typed since the vault was opened", `<div style="width:586px">${rows([
    ["Password", "You haven't typed your vault's password since it was opened. If you lose this key, only the password opens the vault. Check that you still know it.", md("Check…") + md("Change…")],
    ["This computer", "Opens by itself when you log in. The key is in your desktop's keyring.", sw(false)],
  ], 72)}</div>`),
  item("Check…", check()),
  item("It isn't", check("The password is wrong.")),
  item("It is", msg("That is your vault's password.")),
  item("The keyring is turned on: it asks for the password", keyring("The vault then opens by itself when you log in. Whoever can use your account here can open it.")),
  item("On Windows, and on a Mac: the same with their names", `<div class="card" style="width:500px;padding:9px 15px">${["The key is in Windows Credential Manager.", "The key is in your Mac's Keychain."].map((t) => `<div class="ui s" style="padding:4px 0">${t}</div>`).join("")}</div>`),
  item("On, and when the keyring didn't take it", [msg("The vault opens by itself on this computer from now on."), gap(8), msg("This computer's credential store didn't take the change yet.", ["<span>Try again</span>"])]),
], [
  item("I forgot it…, with a security key that opens the vault", q("Set a new vault password", body("Blue key opens the vault, so it can also set a new password. The forgotten one then opens nothing any more, but older copies."), gap(16), fresh(), btns([sp, btn("Cancel"), go("Continue")]))),
  item("The two aren't the same", q("Set a new vault password", fresh({ err: "This isn't the same as above." }), btns([sp, btn("Cancel"), btn("Continue", { off: true })]))),
  item("Then the key's PIN and one touch, as on security-key; its last step", q("Touch your key once more", body("It allows the new password."), `<div class="row" style="gap:10px;margin-top:16px"><span class="spin s14"></span><span class="ui s">Waiting for the key · 60 seconds</span></div>`, btns([sp, btn("Cancel", { focus: true })]))),
  item("Done. If older copies still open with the old one, the question of vault-copies follows", msg("The vault password was changed.")),
  item("I forgot it…, without a security key", q("A forgotten password can't be replaced", body("Only a security key that opens the vault could set a new one, and you have none. Changing the password, exporting and adding a key all ask for the old one."), gap(14), note("info", "m", "The vault still opens on this computer. Write down what you need from it while it does, then start a new vault."), btns([sp, btn("Close", { kind: "accent", focus: true })]))),
]));
