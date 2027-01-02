// How well a session is locked in on this computer: Settings › Security after Check, allowing weaker isolation, and
// where that stays visible. The facts are those of crates/sandbox (Support, Why) and ARCHITECTURE 2.2.
import { body, btn, btns, card, cols, gap, icon, item, message, mono, note, question, ring, row, sheet, small, sp, table, toggle } from "../kit/kit.mjs";
import { sign, stateCard } from "../kit/settings.mjs";
import { head, tip } from "../kit/header.mjs";

const w = (inner) => `<div class="onpane" style="width:586px;padding:15px">${inner}</div>`;
const md = (t, o = {}) => btn(t, { size: "md", ...o });
const fact = (ok, text, names) => `<div class="row" style="gap:10px;padding:5px 0"><span class="${ok ? "pos" : "warn"}">${icon(ok ? "check" : "tri")}</span><span class="ui t grow">${text}</span><span class="m12 m">${names}</span></div>`;
const facts = (list) => `<div style="border-top:1px solid var(--border);margin-top:11px;padding-top:7px">${list.map((f) => fact(...f)).join("")}</div>`;
const found = (ic, color, title, about, list, more = "") => card([row([sign(ic, color), `<div class="grow"><div class="ui-strong t">${title}</div>${small(about)}</div>`, md("Check again")], { gap: 12 }), facts(list), more], { style: "padding:11px 15px" });
const allow = (on, h) => `<div style="border-top:1px solid var(--border);margin-top:7px;padding-top:12px">${toggle(on, "Allow weaker isolation", h)}</div>`;
const calls = [true, "It can't start programs or look into others", "seccomp"];
const files = [true, "It can't reach your files", "Landlock"];
const msg = (t, acts) => message(t, acts, { style: "box-shadow:none;max-width:586px;padding-top:10px;padding-bottom:10px" });

export default sheet("How well a session is locked in", "Settings › Security, Session isolation. Check starts a process as a session does, without a connection, and says what held.", cols([
  item("While it checks", w(stateCard(ring("s14"), "Checking…", "Takes a second. Nothing is connected."))),
  item("Everything holds", w(found("shieldOk", "pos", "Every session is locked in", "Checked just now. A server that takes over its session gets no further.", [files, [true, "It can't open connections of its own", "Landlock, network namespace"], calls]))),
  item("The same on Windows, and on a Mac", w([
    found("shieldOk", "pos", "Every session is locked in", "Checked just now. A server that takes over its session gets no further.", [[true, "It can't reach your files", "AppContainer"], [true, "It can't open connections of its own", "AppContainer"], [true, "It can't start programs or look into others", "Job object"]]), gap(10),
    found("shieldOk", "pos", "Every session is locked in", "Checked just now. A server that takes over its session gets no further.", [[true, "It can't reach your files", "Seatbelt"], [true, "It can't open connections of its own", "Seatbelt"], [true, "It can't start programs or look into others", "Seatbelt"]])].join(""))),
  item("A wall is missing. In the Flatpak on a Linux before 6.7, for example", w(found("tri", "neg", "Sessions can't start on this computer", "One wall is missing, so Asya Connect opens no session.", [files, [false, "It could open connections of its own", "needs Linux 6.7"], calls],
    note("info", "m", "With Linux 6.7 or newer every wall is there. Until then, the .rpm, .deb or AppImage of Asya Connect can build this one itself; the Flatpak can't.", { style: "margin-top:8px" }) + `<div style="margin-top:12px">${allow(false, "Every session then says that it is only partly isolated.")}</div>`))),
], [
  item("Turning it on asks, and names what is missing here", question({ shadow: false, w: 540, title: "Allow weaker isolation?", ic: "shieldOpen", icColor: "warn" }, body("A server that takes over its session could then open connections of its own, into your network too. Your vault and other sessions stay out of its reach."), gap(12), small("It counts for every connection on this computer, until you switch it off. Every session will say so."), btns([sp, btn("Cancel", { focus: true }), btn("Allow it")]))),
  item("The other two sentences", card(["A server that takes over its session could then read your files.", "A server that takes over its session could then read your files, and open connections of its own, into your network too."].map((t) => `<div class="ui s" style="padding:4px 0">${t}</div>`).join(""), { style: "width:540px;padding:9px 15px" })),
  item("Allowed", w(found("shieldOpen", "warn", "Sessions are only partly locked in", "You allowed this on 3 January.", [files, [false, "It could open connections of its own", "needs Linux 6.7"], calls], allow(true, "Switched off, no new session starts. Open ones go on.")))),
  item("It stays in the header of every session, with its words behind it", [head({ w: 586, buttons: ["Files"], about: "web-01.example.internal", warn: "partly isolated" }), tip("Partly isolated · You allowed weaker isolation in Settings › Security.")]),
  item("Something nobody can allow", w(stateCard(sign("tri", "neg"), "Sessions can't start on this computer", "The system doesn't limit what a program may ask of it (seccomp). Without that nothing is locked in, and it can't be allowed.", md("Check again")))),
  item("After an update every wall is there again", msg("Every session can be locked in now. Weaker isolation isn't<br>needed any more.", ["<span>Switch it off</span>"])),
]), cols([
  item("Why a wall is missing on Linux, and what is said in the blue note", table([{ w: 330, t: "What was found" }, { t: "What is said" }], [
    ["Inside Flatpak, Linux before 6.7", "With Linux 6.7 or newer every wall is there. Until then, the .rpm, .deb or AppImage of Asya Connect can build this one itself; the Flatpak can't."],
    [`${mono("user.max_user_namespaces")} is 0`, `This system forbids what the missing wall is built with. Set ${mono("user.max_user_namespaces")} to more than 0, or use Linux 6.7 or newer.`],
    [`${mono("kernel.unprivileged_userns_clone")} is 0`, `This system forbids what the missing wall is built with. Set ${mono("kernel.unprivileged_userns_clone")} to 1, or use Linux 6.7 or newer.`],
    ["AppArmor restricts user namespaces (Ubuntu)", "AppArmor forbids what the missing wall is built with. Linux 6.7 or newer doesn't need it."],
  ].map(([a, c]) => [`<div class="ui s" style="white-space:normal;padding:8px 0">${a}</div>`, `<div class="ui t" style="white-space:normal;padding:8px 0">${c}</div>`]), { style: "width:1206px" })),
  item("Under the card, when it applies", `<div style="width:1206px">${note("tri", "warn", `This system lets your programs look into each other. Set ${mono("kernel.yama.ptrace_scope")} to 1 to stop that.`)}</div>`),
]));
