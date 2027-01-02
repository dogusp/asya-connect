// D6: the vault, locking, isolation and what was allowed.
import { btn, field, gap, group, icon, settings, sw, toggle, window } from "../kit/kit.mjs";
import { rows, section, sign, stateCard } from "../kit/settings.mjs";

export default window({ over: settings("Security", [
  `<div class="title-l" style="margin-bottom:12px">Security</div>`,
  `<div class="row" style="align-items:baseline;gap:8px;margin-bottom:10px"><span class="body-strong">Your vault</span><span class="m12 m">~/.local/share/asya-connect/vault.asyc</span><span class="small m">· 23 credentials · saved today at 10:41</span></div>`,
  rows([
    ["Password", "Always works, and is the only way back if the others are lost.", btn("Check…", { size: "md" }) + btn("Change…", { size: "md" })],
    ["This computer", "Opens by itself when you log in. The key is in your desktop's keyring.", sw(true)],
    ["Security key", "Blue key, added on 3 January", `<span class="ib s" style="margin-right:-7px">${icon("more")}</span>${btn("Add a key…", { size: "md" })}`],
    ["Older copies", "3 copies, 412 KB. Show says what opens each.", btn("Show", { size: "md" })],
  ], 54),
  gap(14),
  `<div class="row" style="gap:24px;align-items:flex-start"><div style="width:379px">${group("Lock the vault", field({ v: "After 15 minutes without use", list: true }), "Open sessions keep running.")}</div><div style="width:379px;padding-top:29px">${toggle(true, "When the screen locks or the computer sleeps", "This desktop tells Asya Connect when it locks.")}</div></div>`,
  gap(14),
  section("Session isolation"),
  stateCard(sign("shieldOk", "pos"), "Every session is locked in", "A server that takes over its session can't reach your files, your vault or other sessions.", btn("Check", { size: "md" })),
  gap(14),
  section("Allowed on this computer"),
  stateCard("", "4 connections, 7 credentials for servers, 41 server keys and 6 more", "", btn("Show", { size: "md" })),
]) });
