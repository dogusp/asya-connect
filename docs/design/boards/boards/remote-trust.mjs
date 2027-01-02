// F3: certificates of RDP and VNC, VNC without encryption, the video decoder.
import { btn, btns, card, cols, field, gap, icon, item, mono, question, row, sep, sessionHead, sheet, small, sp } from "../kit/kit.mjs";

const q = (o, ...x) => question({ shadow: false, ...o }, ...x);
const P = (s, more = "") => `<div class="body s" style="${more}">${s}</div>`;
const print = "4Lw9ZtQ1vR7nXc3Ks8bYp0HdUe5mGa2JfTo6WiNpQ2e";
const fact = (k, v) => `<div class="row" style="gap:12px;padding-top:7px"><span class="small m" style="width:88px">${k}</span><span class="ui t">${v}</span></div>`;
const warn = (s) => `<div class="row small warn" style="gap:8px;margin-bottom:6px">${icon("tri", { size: 14 })}${s}</div>`;
const fresh = (issued, until, lines = "") => q({ title: "First connection to win-jump", ic: "shieldAsk" },
  P(`No authority this computer trusts vouches for ${mono("win-jump.example.internal", "t nw")}. That is usual inside a company. Compare this fingerprint with the one your administrator gave you.`),
  card([row(['<span class="small m grow">Certificate · SHA-256</span>', btn("Copy", { size: "sm" })]), `<div class="wrap t" style="font:400 14px/20px 'Ubuntu Sans Mono';margin:6px 0 4px">${print}</div>`, fact("Issued to", issued), fact("Issued by", "EXAMPLE-CA"), fact("Valid until", until)], { style: "margin:18px 0 14px;padding:11px 15px 14px" }),
  lines, small("On the server itself: certlm.msc › Remote Desktop › Certificates"),
  btns([btn("Trust once, don't save", { kind: "plain flush" }), sp, btn("Cancel"), btn("Trust and connect", { kind: "accent" })]));
const side = (label, color, fp, about, first) => `<div class="row" style="gap:0;align-items:flex-start;padding:12px 14px;${first ? "" : "border-top:1px solid var(--border)"}"><span class="small ${color}" style="width:96px;flex:none">${label}</span><div class="grow"><div class="m13 t wrap">${fp}</div><div class="small m" style="margin-top:3px">${about}</div></div></div>`;

export default sheet("Trusting a remote screen", "A certificate an authority vouches for, with the right name, asks nothing. A smart card's PIN is asked by the remote screen itself.", cols([
  item("A new certificate (RDP, its gateway, VNC with TLS)", fresh("win-jump.example.internal", "14 March 2028")),
  item("A new certificate, for another name and expired", fresh("WIN-7F3", "2 December 2026", warn("The certificate is for WIN-7F3, not for win-jump.example.internal.") + warn("It expired on 2 December."))),
  item("VNC's header, after “Connect anyway”", `<div style="width:540px;border:1px solid var(--border);border-bottom:0;border-radius:8px 8px 0 0;overflow:hidden">${sessionHead({ ic: "shieldOpen", icColor: "warn", who: "kiosk-lobby", about: 'kiosk-lobby.example.internal:5901 · <span class="warn">not encrypted</span>', buttons: [] })}</div>`),
], [
  item("A changed certificate", q({ w: 560, title: "The certificate of win-jump has changed", ic: "tri", icColor: "neg" },
    P("Someone may be intercepting the connection, or the server made a new one. Asya Connect stopped before sending your password."),
    `<div class="card" style="padding:0;margin:18px 0 14px">${side("Saved", "m", "SHA256:" + print, "Pinned on 2 December 2026 after you checked it", true)}${side("Offered now", "neg", "SHA256:Xb7Rk2mVq9LwT4sNc1Yp6ZdHf8Ua3EoJg5iKtBvWx0S", "Issued by Example CA on 29 December 2026")}</div>`,
    `<div class="row small s" style="gap:8px;align-items:flex-start"><span class="m" style="margin-top:1px">${icon("info", { size: 14 })}</span>The new one is signed by Example CA, which this computer trusts.</div>`,
    btns([btn("Copy details"), sp, btn("Close", { kind: "accent", key: "Enter", focus: true })], { style: "margin-top:18px" }), sep(16),
    `<div class="lab">To replace the saved certificate, type win-jump</div>`, row([`<div class="grow">${field({ ph: "win-jump" })}</div>`, btn("Replace it and connect", { off: true, style: "height:32px" })]))),
  item("VNC without encryption", q({ w: 560, title: "kiosk-lobby isn't encrypted", ic: "tri", icColor: "warn" },
    P("Anyone between you and kiosk-lobby.example.internal can see the screen and read what you type, your password there included."),
    small("Asked once for this server.", { style: "margin-top:12px" }),
    btns([btn("Send it through SSH…"), sp, btn("Cancel", { focus: true }), btn("Connect anyway")]))),
  item("The video decoder, asked once", q({ w: 560, title: "Get Cisco's video decoder?", ic: "film" },
    P("win-jump can send its screen as H.264 video, which needs less data. Your graphics card can't decode it here. Cisco offers a decoder free of charge; it pays the patent fees. Without it everything works, with more data."),
    card(row([`<div class="grow"><div class="ui t">OpenH264 Video Codec provided by Cisco Systems, Inc.</div>${small("1.1 MB · from ciscobinary.openh264.org")}</div>`, btn("Licence", { size: "md", end: "out" })]), { style: "margin-top:16px;padding:11px 15px" }),
    btns([sp, btn("Not now", { focus: true }), btn("Download", { kind: "accent" })]))),
]));
