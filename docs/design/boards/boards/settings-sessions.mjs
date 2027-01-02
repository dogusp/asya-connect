// D2: how every connection connects, and the defaults of files and remote screens.
import { btn, col, field, group, seg, settings, toggle, window } from "../kit/kit.mjs";
import { section, sign, stateCard } from "../kit/settings.mjs";

export default window({ over: settings("Sessions", [
  `<div class="title-l">Sessions</div><div class="body s" style="margin:4px 0 18px">For every connection. What you change in a connection goes before this.</div>`,
  `<div class="row" style="gap:24px;align-items:flex-start">`,
  col([
    section("Connecting", "", { col: true }),
    group("Wait for an answer", field({ v: "15", suf: "seconds", w: 120 }), "From 5 to 120. Then the connection counts as failed."),
    toggle(true, "Reconnect when a connection is lost", "Five tries, each after a longer pause."),
    toggle(true, "Share jump hosts between tabs", "So a code or password there is asked for once."),
    toggle(true, "Ask before closing a window with open sessions"),
    `<div class="sepl"></div>`,
    section("Files", "", { col: true }),
    group("Save downloads in", field({ v: "Downloads", list: true })),
    toggle(false, "Show hidden files", "Names that start with a dot"),
    group("When a file of that name is already there", field({ v: "Ask me", list: true })),
  ], { style: "width:379px" }),
  col([
    section("Remote screens (RDP and VNC)", "", { col: true }),
    group("Picture", seg(["Automatic", "Best", "Least data"], 0), "Automatic follows the speed of the line."),
    toggle(true, "Send the system's shortcuts to the remote screen", "Alt+Tab, Super and others, while it has the keyboard. Right Ctrl lets go."),
    toggle(true, "Show the bar in full screen for two seconds"),
    `<div class="sepl"></div>`,
    section("Video decoder (H.264)", "", { col: true }),
    stateCard(sign("check", "pos"), "Your graphics card decodes it", "Intel · used for remote screens since it is there."),
  ], { style: "width:379px" }),
  `</div>`,
]) });
