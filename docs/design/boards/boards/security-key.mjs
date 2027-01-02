// H1: a FIDO2 key that opens the vault: adding it, using it, and what goes wrong.
// The order is the one of crates/fido: put in, choose among several, PIN, touch.
import { btn, btns, card, cols, field, gap, group, item, message, ring, sep, sessionCard, sheet, small, sp, steps, table } from "../kit/kit.mjs";
import { big, toast } from "../kit/big.mjs";

const go = (t) => btn(t, { kind: "accent", key: "Enter" });
const link = (t) => `<span class="link">${t}</span>`;
const waiting = (t) => `<div class="row" style="gap:10px;margin-top:16px">${ring("s14")}<span class="ui s">${t}</span></div>`;
const wait = (title, text = "", o = {}) => big({ w: o.w, title }, text, waiting("Waiting for the key · 60 seconds"), btns([...(o.first ?? []), sp, btn("Cancel", { focus: true })]));
const pin = (o = {}) => big({ w: o.w, title: "Enter the key's PIN" }, "", gap(16), group("PIN", field({ hidden: o.err ? 0 : 6, caret: true, focus: !o.err, err: !!o.err }), o.err ? "" : "The PIN of the key itself. Asya Connect doesn't keep it.", { err: o.err }), btns(o.end ?? [sp, btn("Cancel"), go("Continue")]));
const password = [btn("Use the password", { kind: "plain flush" })];
const troubles = [["None found", "No key found. Put it in, or try another port."], ["Another key", "This is not a key that opens this vault."],
  ["Not capable", "This key can't open a vault: it lacks “hmac-secret”. Keys made for FIDO2 usually have it."], ["No PIN", `This key has no PIN. Set one first, then add it. ${link("How")}`], ["PIN must be changed", `This key wants a new PIN before it does anything else. ${link("How")}`],
  ["PIN too short", "This PIN is too short. It has at least 4 characters. No try was lost."], ["Three wrong in a row", "Take the key out and put it in again before the next try."],
  ["Key locked", "The key has locked itself. Only a reset opens it, which erases what is on it. Use your password."], ["No touch", `Nobody touched the key. ${link("Try again")}`], ["Taken out", "The key was taken out. Put it in again."],
  ["Refused on the key", `You refused on the key. ${link("Try again")}`], ["In use", "Another program is using the key. Close it and try again."], ["Full", "The key has no room left. Remove something from it with its maker's program."],
  ["No right to use it (Linux)", `This computer doesn't let you use the key. The guide says which udev rule is missing. ${link("Open the guide")}`], ["An old Windows", "This Windows can't get a secret from a security key. Windows 11 with its updates can."], ["Added already", "Blue key opens this vault already. (On Windows: This key opens this vault already.)"]];

export default sheet("A security key that opens the vault", "Added in Settings › Security. The password always works too. Adding takes the PIN and two touches, unlocking the PIN and one.", cols([
  item("Adding, 1", big({ title: "Add a security key" }, "It opens the vault instead of the password. The password keeps working, so a lost key locks nobody out.", gap(16), group("Vault password", field({ hidden: 14, eye: true })), gap(16), group("Name", field({ v: "Blue key", caret: true, focus: true })), btns([sp, btn("Cancel"), go("Continue")]))),
  item("Adding, 2: only while no key is in", wait("Put in your security key")),
  item("Only with several keys in: one more touch chooses", wait("Touch the key you want", "Several keys are in this computer.")),
], [
  item("Adding, 3: the PIN, before any touch", pin()),
  item("Adding, 4", wait("Touch your key", "It makes an entry for this vault. One more touch follows.")),
  item("Adding, 5", wait("Touch it once more", "So the key can make the secret that opens the vault.")),
  item("Adding, 6: done", message("Blue key now opens the vault. Keep a second key<br>somewhere safe.", ["<span>Add another</span>"], { style: "box-shadow:none;width:500px;justify-content:space-between;padding-top:10px;padding-bottom:10px" })),
]), cols([
  item("Unlocking, no key in the computer", big({ w: 440, title: "The vault is locked", ic: "lock" }, "Locked after 15 minutes without use. Open sessions keep running.", gap(16), group("Vault password", field({ ph: "Vault password", caret: true, focus: true })), btns([btn("Change the lock settings", { kind: "plain flush" }), sp, go("Unlock")], { style: "margin-top:16px" }), sep(20), btn("Use the security key", { icon: "usbkey", style: "width:100%;justify-content:center" }))),
  item("Unlocking, the key is in: its PIN first", pin({ w: 440, end: [...password, sp, go("Continue")] })),
  item("Then the touch. Now it is known which key it is", wait("Touch Blue key to unlock", "", { w: 440, first: password })),
], [
  item("The wrong PIN", pin({ err: "The PIN is wrong. 5 tries left, then the key locks itself." })),
  item("Windows: Windows' own windows ask for PIN and touch. Ours stays behind them, for adding…", big({ title: "Add a security key" }, "Follow Windows' window.", btns([sp, btn("Cancel", { focus: true })]))),
  item("…and for unlocking, which begins with the button: Windows doesn't say whether a key is in", big({ w: 440, title: "Unlock with a security key" }, "Follow Windows' window.", btns([...password, sp, btn("Cancel", { focus: true })]))),
  item("An SSH key that lives on a security key, in the connecting card", sessionCard({ w: 500, title: "Connecting to web-01", ic: "terminal" }, steps([["ok", "Through bastion-01", "host key matches · signed in as deploy"], ["ok", "Host key matches the saved one"], ["now", "Touch your key to sign in to web-01"]]), `<div style="margin:-4px 0 0 28px">${small("Only if you started this connection.")}</div>`, btns([btn("Show log"), sp, btn("Cancel", { focus: true })]))),
  item("In the Flatpak, until it may see security keys", big({ w: 540, title: "Flatpak doesn't let Asya Connect see security keys", color: "warn" }, "Allow it once, in a terminal. Then start Asya Connect again.", card(`<div class="row" style="gap:12px"><span class="m12 t grow wrap">flatpak override --user --device=all io.github.dogusp.AsyaConnect</span>${btn("Copy", { size: "sm", focus: true })}</div>`, { style: "margin-top:14px;padding:9px 8px 9px 15px" }), small("This lets it use every device of this computer, as Flatpak has no smaller permission that is enough.", { style: "margin-top:10px" }), btns([...password, sp, btn("Close")]))),
  item("Copied", message("The command was copied.", [], { style: "box-shadow:none" })),
  item("A connection waits for the key while Asya Connect is not in front", toast("A connection waits for your security key", "web-01")),
]), cols([item("What can go wrong, said in the place of the waiting line", table([{ t: "What happened", w: 240 }, { t: "What is said" }], troubles.map(([a, c]) => [`<span class="s">${a}</span>`, `<span class="t">${c}</span>`]), { h: 40, style: "width:1206px" }))]));
