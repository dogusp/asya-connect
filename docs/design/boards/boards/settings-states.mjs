// Extra to D2 and D4 to D8: the states of the settings pages that the screens can't show at once.
import { btn, btns, card, cols, field, gap, group, icon, item, message, note, progress, question, ring, row, seg, sheet, small, sp, sw, toggle } from "../kit/kit.mjs";
import { sign, stateCard } from "../kit/settings.mjs";
import { certificates, credentials, keys, kinds, questions, vaultServers } from "../kit/allowed.mjs";

const W = 586;
const w = (inner) => `<div class="onpane" style="width:${W}px;padding:15px">${Array.isArray(inner) ? inner.join(gap(8)) : inner}</div>`;
const q = (title, ...x) => question({ shadow: false, w: 500, title }, ...x);
const md = (t, o = {}) => btn(t, { size: "md", ...o });
const above = (s) => small(s, { style: "margin-bottom:8px" });
const allowed = (n, inner, counts) => `<div style="width:782px"><div style="margin-bottom:10px">${kinds(n, counts)}</div>${inner}</div>`;

export default sheet("Settings: the other states", "Of Sessions, Appearance, Keyboard, Security, Allowed on this computer and About.", cols([
  item("Sessions: a time that isn't possible", w(group("Wait for an answer", field({ v: "300", suf: "seconds", w: 120, err: true }), "", { err: "Choose 5 to 120 seconds." }))),
  item("Sessions: the video decoder", w([
    stateCard(sign("check", "pos"), "Cisco's decoder", "Downloaded on 3 January", md("Remove")), stateCard(sign("info", "m"), "Not installed", "Screens use another format, which needs more data.", md("Get Cisco's decoder…")),
    stateCard(ring("s14"), "Downloading… 0.6 of 1.1 MB", "") + "", stateCard(sign("tri", "neg"), "The download failed", "The file isn't the one Cisco signed. Nothing was installed.", md("Try again"))])),
  item("Appearance: a contrast theme of Windows, and a new size", [w([note("info", "m", "Windows uses the contrast theme Dusk. Asya Connect follows it."), group("Contrast", seg(["As the system", "More"], 0, { off: true }))]), gap(8), message("Keep this size?", ["<span>Keep</span>", "<span>Go back</span>"], { close: false, style: "box-shadow:none;padding-right:16px" })]),
  item("Keyboard: on a Mac", w([group("Let go of the keyboard with", field({ v: "Right ⌘", list: true, w: 240 }), "Press and release it alone. Together with another key it goes to the remote side."), toggle(true, "⌘C, ⌘V, ⌘X, ⌘A and ⌘Z act as Ctrl", "Every other ⌘ is the Windows key."), note("tri", "warn", "macOS keeps ⌘Tab and ⌘Space until you allow Asya Connect under Privacy & Security › Accessibility.", { end: btn("Open System Settings", { size: "sm" }) })])),
  item("Keyboard: trying the key, and what a system keeps", w([row([field({ ph: "Press the key here", w: 240 }), `<span class="pos">${icon("check")}</span><span class="small s">That works</span>`]), row([field({ ph: "Press the key here", w: 240 }), `<span class="warn">${icon("tri")}</span><span class="small s">This keyboard sent Right Alt.</span>`]), note("info", "m", "This desktop keeps its own shortcuts. They don't reach the remote screen."), small("Windows always keeps Ctrl+Alt+Del and Windows+L. Send keys has them.")])),
  item("About: after Check for a new version", w([
    stateCard(ring("s14"), "Asking GitHub…", ""), stateCard(sign("check", "pos"), "You have the newest version", "Checked just now."),
    stateCard("", "Version 1.1.0 is out, from 3 March", "Install it the way you installed this one.") .replace(/<\/div>$/, `<div class="row" style="gap:8px;margin-top:10px">${md("What's new", { end: "out" })}${md("Open the download page", { end: "out" })}</div></div>`),
    stateCard(sign("tri", "warn"), "GitHub didn't answer", "Are you online?", md("Try again")), stateCard(sign("tri", "warn"), "GitHub takes no more questions from your network for now", "Try again in an hour."),
    stateCard(sign("tri", "warn"), "GitHub's answer couldn't be read", "", md("Open the download page", { end: "out" }))])),
], [
  item("Security: Change password", q("Change the vault password", group("Password now", field({ hidden: 14, eye: true })), gap(16), group("New password", field({ hidden: 19, eye: true })), row([`<div style="width:160px">${progress(85)}</div>`, '<span class="small pos">Strong</span>'], { style: "margin:10px 0 16px" }), group("Repeat", field({ hidden: 19 })), gap(16), note("info", "m", "Older copies of the vault keep the old password. Afterwards you can see which, and delete them."), btns([btn("I forgot it…", { kind: "plain flush" }), sp, btn("Cancel"), btn("Change password", { kind: "accent", key: "Enter" })]))),
  item("While it works, and done", [w(row([btn("Change password", { off: true, busy: true }), '<span class="small s">Encrypting again…</span>'], { gap: 12 })), gap(8), message("The vault password was changed.", [], { style: "box-shadow:none" })]),
  item("Security: turning “This computer” off, or removing a key", q("Enter your vault password to take this away", group("Vault password", field({ caret: true, focus: true, eye: true })), btns([sp, btn("Cancel"), btn("Take it away", { kind: "accent", key: "Enter" })]))),
  item("Security: the vault's other states", w([stateCard(sign("lock", "m"), "You have no vault yet.", "", md("Create a vault")), `<div data-off>${stateCard("", "This computer", "This desktop has no keyring (Secret Service).", sw(false, { off: true }))}</div>`, stateCard(sign("tri", "warn"), "The keyring no longer opens the vault.", "", md("Set it up again"))])),
]), cols([
  item("Allowed on this computer: credentials, two of them chosen", allowed(1, credentials(true) + `<div class="row" style="margin-top:10px;justify-content:flex-end">${btn("Withdraw 2")}</div>`)),
  item("Server keys, one that the server announced among them", allowed(2, above("Keys in ~/.ssh/known_hosts are used too, and only read.") + keys())),
  item("Certificates, and a server without one", allowed(3, certificates())),
  item("HashiCorp Vault", allowed(4, above("Your sign-in goes only to these. Withdrawing one signs you out there.") + vaultServers())),
  item("Questions that can be switched off. The number counts the ones that are off", allowed(5, questions())),
  item("None", allowed(0, card(small("Nothing allowed yet. Asya Connect asks when a connection needs it.")), [0, 0, 0, 0, 0, 0])),
  item("After Withdraw, and after Ask again", [message("vault.example.internal is no longer allowed. You were signed out there.", ["<span>Undo</span>"], { style: "box-shadow:none" }), gap(8), message("Asya Connect asks again before it pastes line breaks into web-01.", ["<span>Undo</span>"], { style: "box-shadow:none" })]),
]));
