// H1: a FIDO2 key that opens the vault: adding it, using it, and what goes wrong.
import { btn, btns, cols, field, gap, group, icon, item, message, mono, ring, sep, sessionCard, sheet, small, sp, steps, table, row } from "../kit/kit.mjs";
import { big, toast } from "../kit/big.mjs";

const go = (t) => btn(t, { kind: "accent", key: "Enter" });
const link = (t) => `<span class="link">${t}</span>`;
const waiting = (t) => `<div class="row" style="gap:10px;margin-top:16px">${ring("s14")}<span class="ui s">${t}</span></div>`;
const pin = (o = {}) => big({ w: o.w, title: o.title ?? "Enter the key's PIN" }, "", gap(16), group("PIN", field({ hidden: o.err ? 0 : 6, caret: true, focus: !o.err, err: !!o.err }), o.err ? "" : "The PIN of the key itself. Asya Connect doesn't keep it.", { err: o.err }), btns(o.end ?? [sp, btn("Cancel"), go("Continue")]));
const troubles = [["None found", "No key found. Put it in, or try another port."], ["Several", "Several keys are in. Touch the one you want."], ["Another key", "This is not a key that opens this vault."],
  ["Not capable", `This key can't open a vault: it lacks “hmac-secret”. Keys made for FIDO2 usually have it.`], ["No PIN", `This key has no PIN. Set one first, then add it. ${link("How")}`], ["Three wrong in a row", "Take the key out and put it in again before the next try."],
  ["Key locked", "The key has locked itself. Only a reset opens it, which erases what is on it. Use your password."], ["No touch", `Nobody touched the key. ${link("Try again")}`], ["Taken out", "The key was taken out. Put it in again."],
  ["No right to use it (Linux)", `This computer doesn't let you use the key. The guide says which udev rule is missing. ${link("Open the guide")}`], ["Added already", "Blue key opens this vault already."]];

export default sheet("A security key that opens the vault", "Added in Settings › Security. The password always works too.", cols([
  item("Adding, 1", big({ title: "Add a security key" }, "It opens the vault instead of the password. The password keeps working, so a lost key locks nobody out.", gap(16), group("Vault password", field({ hidden: 14, eye: true })), gap(16), group("Name", field({ v: "Blue key", caret: true, focus: true })), btns([sp, btn("Cancel"), go("Continue")]))),
  item("Adding, 3", pin()),
  item("Adding, 5: done", message("Blue key now opens the vault. Keep a second key<br>somewhere safe.", ["<span>Add another</span>"], { style: "box-shadow:none;width:500px;justify-content:space-between;padding-top:10px;padding-bottom:10px" })),
], [
  item("Adding, 2", big({ title: "Put in your key and touch it" }, "", waiting("Waiting for the key · 60 seconds"), btns([sp, btn("Cancel", { focus: true })]))),
  item("Adding, 4", big({ title: "Touch it once more" }, "So the key can make the secret that opens the vault.", waiting("Waiting for the key · 60 seconds"), btns([sp, btn("Cancel", { focus: true })]))),
  item("Windows: steps 2 to 4 are Windows' own window, and ours stays behind it", big({ title: "Add a security key" }, "Follow Windows' window.", btns([sp, btn("Cancel", { focus: true })]))),
]), cols([
  item("Unlocking, no key in the computer", big({ w: 440, title: "The vault is locked", ic: "lock" }, "Locked after 15 minutes without use. Open sessions keep running.", gap(16), group("Vault password", field({ ph: "Vault password", caret: true, focus: true })), btns([btn("Change the lock settings", { kind: "plain flush" }), sp, go("Unlock")], { style: "margin-top:16px" }), sep(20), btn("Use the security key", { icon: "usbkey", style: "width:100%;justify-content:center" }))),
  item("Unlocking, the key is in: its PIN first", pin({ w: 440, title: "Touch Blue key to unlock", end: [btn("Use the password", { kind: "plain flush" }), sp, go("Continue")] })),
  item("Then the touch", big({ w: 440, title: "Touch Blue key to unlock" }, "", waiting("Waiting for the key · 60 seconds"), btns([btn("Use the password", { kind: "plain flush" }), sp, btn("Cancel", { focus: true })]))),
], [
  item("The wrong PIN", pin({ err: "The PIN is wrong. 5 tries left, then the key locks itself." })),
  item("An SSH key that lives on a security key, in the connecting card", sessionCard({ w: 500, title: "Connecting to web-01", ic: "terminal" }, steps([["ok", "Reached web-01.example.internal", "through bastion-01"], ["ok", "Host key matches the saved one"], ["now", "Touch your key to sign in to web-01"]]), `<div style="margin:-4px 0 0 28px">${small("Only if you started this connection.")}</div>`, btns([btn("Show log"), sp, btn("Cancel", { focus: true })]))),
  item("The same while Asya Connect is not in front", toast("A connection waits for your security key", "web-01")),
]), cols([item("What can go wrong, said in the place of the waiting line", table([{ t: "What happened", w: 240 }, { t: "What is said" }], troubles.map(([a, c]) => [`<span class="s">${a}</span>`, `<span class="t">${c}</span>`]), { h: 40, style: "width:1206px" }))]));
