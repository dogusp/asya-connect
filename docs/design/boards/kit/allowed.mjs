// The tables of Security › Allowed on this computer (D7).
import { btn, seg, sw, table } from "./kit.mjs";

const two = (a, c, mono) => `<div class="${mono ? "m13" : "ui-strong"} t cut">${a}</div>${c ? `<div class="small m cut" style="line-height:15px">${c}</div>` : ""}`;
const ui = (s, c = "s") => `<span class="ui ${c}">${s}</span>`;
const act = (s) => btn(s, { size: "sm" });
/** The kinds with how many there are of each, over the whole width. The last counts the questions that are switched off. */
export const counts = [4, 7, 41, 4, 1, 1];
export const kinds = (active, n = counts) => seg(["Connections", "Credentials", "Server keys", "Certificates", "HashiCorp Vault", "Questions off"].map((t, i) => [t, n[i]]), active, { w: 782 });
export const connections = () => table([{ w: 236, t: "Connection" }, { t: "May" }, { w: 92, t: "Since" }, { w: 90, end: true }], [
  [two("web-02", "Team › Production › Web"), ui("Runs a command, forwards your SSH agent"), ui("22 December"), act("Withdraw")],
  [two("win-jump", "Team › Production"), ui("Shares a folder, shares your printers"), ui("2 December"), act("Withdraw")],
  [two("db", "In your ~/.ssh/config"), ui("Runs a command"), ui("2 December"), act("Withdraw")],
  [two("build-01", '<span class="m">No longer there</span>'), ui("Runs a command"), ui("18 November"), act("Withdraw")],
]);
export const credentials = (chosen) => table([{ w: 190, t: "Credential" }, { t: "For" }, { w: 92, t: "Since" }, { w: 90, end: true }], [
  ["team-deploy", "web-02.example.internal, port 22, SSH", "22 December"], ["team-deploy", "web-01.example.internal, port 22, SSH", "2 December"], ["win-operator", "win-jump.example.internal, port 3389, RDP", "2 December"], ["kiosk-vnc", "kiosk-lobby.example.internal, port 5901, VNC", "2 December"],
].map(([a, c, d], n) => ({ cells: [`<span class="m13 t">${a}</span>`, ui(c), ui(d), act("Withdraw")], cls: chosen && n < 2 ? "sel" : "" })));
export const keys = () => table([{ w: 200, t: "Server" }, { t: "Key" }, { w: 86, t: "Since" }, { w: 72, end: true }], [
  ["web-01.example.internal", "ED25519 SHA256:7fQx…LmZQ", "2 December"], ["web-01.example.internal", "ED25519 SHA256:Hq81…Ck1c", "3 January", "Announced by the server. You are asked when it uses it."], ["bastion-01.example.internal", "ED25519 SHA256:Xb7R…Wx0S", "2 December"],
].map(([a, c, d, about]) => [`<span class="ui t">${a}</span>`, `<div class="m12 s cut">${c}</div>${about ? `<div class="small m cut" style="line-height:15px">${about}</div>` : ""}`, ui(d), act("Forget")]));
export const certificates = () => table([{ w: 236, t: "Server" }, { t: "Certificate" }, { w: 86, t: "Since" }, { w: 72, end: true }], [
  ["win-jump.example.internal:3389", "SHA256:4Lw9…pQ2e", "2 December"], ["kiosk-lobby.example.internal:5901", "SHA256:9Kd2…x7Rb", "2 December"], ["kiosk-hall.example.internal:5900", "", "2 December"],
].map(([a, c, d]) => [`<span class="ui t">${a}</span>`, c ? `<span class="m12 s">${c}</span>` : ui("None: you allowed it without encryption"), ui(d), act("Forget")]));
export const vaultServers = () => table([{ w: 300, t: "Server" }, { t: "Trusted by" }, { w: 86, t: "Since" }, { w: 90, end: true }], [
  [two("https://vault.example.internal:8200", "Namespace ops", true), ui("This system"), ui("2 December"), act("Withdraw")],
]);
/** Every question that can be switched off: for every connection with its switch, for one connection with the way back. */
export const questions = () => table([{ w: 330, t: "Asya Connect asks" }, { t: "For" }, { w: 90, end: true }], [
  [ui("Each time a server uses your SSH agent", "t"), ui("Every connection"), `<span style="display:inline-block;vertical-align:middle">${sw(true)}</span>`],
  [ui("Before pasting text with line breaks", "t"), ui("Every connection"), `<span style="display:inline-block;vertical-align:middle">${sw(true)}</span>`],
  [ui("Before pasting text with line breaks: off", "t"), two("web-01", "Team › Production › Web"), act("Ask again")],
]);
