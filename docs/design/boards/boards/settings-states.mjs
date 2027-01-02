// Extra to D2 and D4 to D8: the states of the settings pages that the screens can't show at once.
import { btn, btns, card, check, cols, error, field, gap, group, icon, item, key, message, mono, note, progress, question, ring, row, seg, sheet, small, sp, sw, toggle } from "../kit/kit.mjs";
import { rows, sign, stateCard } from "../kit/settings.mjs";
import { certificates, connections, credentials, keys } from "../kit/allowed.mjs";

const W = 586;
const w = (inner) => `<div class="onpane" style="width:${W}px;padding:15px">${Array.isArray(inner) ? inner.join(gap(8)) : inner}</div>`;
const q = (title, ...x) => question({ shadow: false, w: 500, title }, ...x);
const md = (t, o = {}) => btn(t, { size: "md", ...o });
const ok = (t) => `<div class="row" style="gap:10px;padding:5px 0"><span class="pos">${icon("check")}</span>${t}</div>`;
const fact = (t, names) => ok(`<span class="ui t grow">${t}</span><span class="m12 m">${names}</span>`);
const allowed = (n, counts, inner, above = "") => `<div style="margin-bottom:10px">${seg([["Connections", counts[0]], ["Credentials", counts[1]], ["Server keys", counts[2]], ["Certificates", counts[3]]], n)}</div>${above}${inner}`;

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
  item("Security: isolation that isn't there, or is weaker", w([
    card([row([sign("tri", "neg"), `<div class="grow"><div class="ui-strong t">Sessions can't start on this computer</div>${small("The kernel has neither Landlock 4 nor user namespaces, so a session can't be locked in.")}</div>`, md("Details")], { gap: 12 }), `<div style="margin:12px 0 0 28px">${toggle(false, "Allow weaker isolation")}</div>`], { style: "padding:11px 15px" }),
    stateCard(sign("shieldOpen", "warn"), "Sessions are only partly locked in", "You allowed this on 3 January.", md("Details")),
    note("tri", "warn", "This system lets your programs look into each other. Set kernel.yama.ptrace_scope to 1 to stop that.")])),
  item("Security: allowing it", q("Allow weaker isolation?", '<div class="body s">A server that takes over its session could then reach your files. Every session will say so.</div>', btns([sp, btn("Cancel", { focus: true }), btn("Allow it")]))),
  item("Security: Details of the isolation", w(card([fact("No files", "Landlock"), fact("No connections of its own", "Landlock, network namespace"), fact("Only the system calls it needs", "seccomp"), fact("No other processes", "PID namespace, no_new_privs")], { style: "padding:6px 15px" }))),
  item("Security: Change password", q("Change the vault password", group("Password now", field({ hidden: 14, eye: true })), gap(16), group("New password", field({ hidden: 19, eye: true })), row([`<div style="width:160px">${progress(85)}</div>`, '<span class="small pos">Strong</span>'], { style: "margin:10px 0 16px" }), group("Repeat", field({ hidden: 19 })), gap(16), note("info", "m", "A copy of the vault made before today still opens with the old password, as it was then."), btns([sp, btn("Cancel"), btn("Change password", { kind: "accent", key: "Enter" })]))),
  item("While it works, and done", [w(row([btn("Change password", { off: true, busy: true }), '<span class="small s">Encrypting again…</span>'], { gap: 12 })), gap(8), message("The vault password was changed.", [], { style: "box-shadow:none" })]),
  item("Security: turning “This computer” off, or removing a key", q("Enter your vault password to take this away", group("Vault password", field({ caret: true, focus: true, eye: true })), btns([sp, btn("Cancel"), btn("Take it away", { kind: "accent", key: "Enter" })]))),
  item("Security: the vault's other states", w([stateCard(sign("lock", "m"), "You have no vault yet.", "", md("Create a vault")), `<div data-off>${stateCard("", "This computer", "This desktop has no keyring (Secret Service).", sw(false, { off: true }))}</div>`, stateCard(sign("tri", "warn"), "The keyring no longer opens the vault.", "", md("Set it up again")), stateCard(sign("info", "m"), "2 damaged copies of the vault are kept.", "", md("Show") + md("Delete…", { kind: "neg" }))])),
]), cols([
  item("Allowed on this computer: credentials, two of them chosen", `<div style="width:782px">${row([`<div class="grow">${seg([["Connections", 3], ["Credentials", 7], ["Server keys", 41], ["Certificates", 4]], 1)}</div>`, btn("Withdraw 2")], { style: "margin-bottom:10px" })}${credentials(true)}</div>`),
  item("Server keys", `<div style="width:782px">${allowed(2, [3, 7, 41, 4], keys(), small("Keys in ~/.ssh/known_hosts are used too, and only read.", { style: "margin-bottom:8px" }))}</div>`),
  item("Certificates", `<div style="width:782px">${allowed(3, [3, 7, 41, 4], certificates())}</div>`),
  item("None", `<div style="width:782px">${allowed(0, [0, 0, 0, 0], card(small("Nothing allowed yet. Asya Connect asks when a shared connection needs it.")))}</div>`),
]));
