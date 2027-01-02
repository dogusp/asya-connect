// The tables of Security › Allowed on this computer (D7).
import { btn, table } from "./kit.mjs";

const two = (a, c, mono) => `<div class="${mono ? "m13" : "ui-strong"} t cut">${a}</div>${c ? `<div class="small m cut" style="line-height:15px">${c}</div>` : ""}`;
const ui = (s, c = "s") => `<span class="ui ${c}">${s}</span>`;
const act = (s) => btn(s, { size: "sm" });
export const connections = () => table([{ w: 236, t: "Connection" }, { t: "May" }, { w: 92, t: "Since" }, { w: 90, end: true }], [
  [two("web-02", "Team › Production › Web"), ui("Runs a command, forwards your SSH agent"), ui("22 December"), act("Withdraw")],
  [two("win-jump", "Team › Production"), ui("Shares a folder, shares your printers"), ui("2 December"), act("Withdraw")],
  [two("build-01", '<span class="m">No longer there</span>'), ui("Runs a command"), ui("18 November"), act("Withdraw")],
]);
export const credentials = (chosen) => table([{ w: 190, t: "Credential" }, { t: "For" }, { w: 92, t: "Since" }, { w: 90, end: true }], [
  ["team-deploy", "web-02.example.internal, port 22, SSH", "22 December"], ["team-deploy", "web-01.example.internal, port 22, SSH", "2 December"], ["win-operator", "win-jump.example.internal, port 3389, RDP", "2 December"], ["kiosk-vnc", "kiosk-lobby.example.internal, port 5901, VNC", "2 December"],
].map(([a, c, d], n) => ({ cells: [`<span class="m13 t">${a}</span>`, ui(c), ui(d), act("Withdraw")], cls: chosen && n < 2 ? "sel" : "" })));
export const keys = () => table([{ w: 200, t: "Server" }, { t: "Key" }, { w: 86, t: "Since" }, { w: 72, end: true }], [
  ["web-01.example.internal", "ED25519 SHA256:7fQx…LmZQ", "2 December"], ["bastion-01.example.internal", "ED25519 SHA256:Hq81…c0Vw", "2 December"],
].map(([a, c, d]) => [`<span class="ui t">${a}</span>`, `<span class="m12 s">${c}</span>`, ui(d), act("Forget")]));
export const certificates = () => table([{ w: 236, t: "Server" }, { t: "Certificate" }, { w: 86, t: "Since" }, { w: 72, end: true }], [
  ["win-jump.example.internal:3389", "SHA256:4Lw9…pQ2e", "2 December"], ["kiosk-lobby.example.internal:5901", "SHA256:9Kd2…x7Rb", "2 December"],
].map(([a, c, d]) => [`<span class="ui t">${a}</span>`, `<span class="m12 s">${c}</span>`, ui(d), act("Forget")]));
