// C1: signing in to HashiCorp Vault another way than the browser, and what is said when it fails.
import { btn, btns, card, cols, field, gap, group, icon, item, mark, menu, message, mono, note, question, ring, row, seg, sheet, small, sp, two } from "../kit/kit.mjs";

const q = (o, ...x) => question({ shadow: false, w: 500, ...o }, ...x);
const pane = (w, inner) => `<div class="onpane" style="width:${w}px;padding:15px">${inner}</div>`;
const state = (left, title, about, button, color = "t") => card(row([left, `<div class="grow"><div class="body-strong ${color}">${title}</div><div class="small m">${about}</div></div>`, button], { gap: 12 }), { style: "padding:11px 15px" });
const addr = `<div class="m12 m" style="margin:-10px 0 16px">https://vault.example.internal:8200</div>`;
const fail = (s, end) => note("tri", "neg", s, { end });
const password = (o = {}) => q({ title: "Sign in to HashiCorp Vault" }, addr, o.note ? o.note + gap(16) : "",
  group("User name", field({ v: "ops-user" })), gap(16), group("Password", field({ hidden: o.hidden ?? 0, caret: !o.busy, focus: !o.busy, eye: true })),
  small("The password is used once and not kept.", { style: "margin-top:6px" }),
  btns([sp, btn("Cancel"), btn("Sign in", o.busy ? { off: true, busy: true } : { kind: "accent", key: "Enter" })]));
const methods = ["OIDC", "LDAP", "User name", "Token"];
const mounted = "Where the method is mounted. Leave it if nobody told you otherwise.";

export default sheet("Signing in to HashiCorp Vault", "What changes on Settings › HashiCorp Vault, and the dialogs. The browser way is vault-sign-in.png.", cols([
  item("The card at the top of the page: signed out", pane(760, state(`<span class="m">${icon("lock")}</span>`, "Not signed in", "Connections that use it ask you to sign in.", btn("Sign in", { kind: "accent" })))),
  item("Ending, and Vault won't renew it", pane(760, state(`<span class="warn">${icon("tri")}</span>`, "Signed in as ops-user until 17:40", "Vault won't renew it again. Sign in before then to keep working.", btn("Sign in again")))),
  item("Cannot be reached", pane(760, state(`<span class="warn">${icon("tri")}</span>`, "vault.example.internal doesn't answer", "You are still signed in. Trying again in 30 seconds.", btn("Try again")))),
  item("Fields of the other methods", pane(760, [
    row([seg(methods, 1, { w: 360 })], { style: "margin-bottom:12px" }), two(group("User name", field({ v: "ops-user" })), group("Sign-in path", field({ v: "ldap", mono: true }), mounted), { gap: 20 }),
    `<div class="sepl" style="margin:16px 0"></div>`, row([seg(methods, 2, { w: 360 })], { style: "margin-bottom:12px" }), two(group("User name", field({ v: "ops-user" })), group("Sign-in path", field({ v: "userpass", mono: true }), mounted), { gap: 20 }),
    `<div class="sepl" style="margin:16px 0"></div>`, row([seg(methods, 3, { w: 360 }), `<span class="small m">You paste the token when you sign in.</span>`]),
  ].join(""))),
], [
  item("Address: refused", pane(400, [
    group("Address", field({ v: "http://vault.example.internal:8200", err: true }), "", { err: "http:// would send your sign-in unencrypted. Use https://." }), gap(16),
    group("Address", field({ v: "vault.example.internal:8200", err: true }), "", { err: "The address must start with https://." }), gap(16),
    group("Address", field({ v: "https://ops:…@vault.example.internal", err: true }), "", { err: "Leave the user name and password out of the address." }),
  ].join(""))),
  item("Address: on this computer", pane(400, group("Address", field({ v: "http://localhost:8200" }), "Not encrypted, but it stays on this computer."))),
  item("Server certificate, in the Flatpak", pane(400, group("Server certificate", field({ v: "Trusted by this system", list: true, focus: true }), "") + menu([{ t: "Trusted by this system", on: true, sel: true }, { t: "Signed by a file I choose…" }], { w: 368, style: "margin-top:4px" }) + small("Your company's own authority may be unknown here. Then choose its file.", { style: "margin-top:8px" }))),
  item("Check the connection", pane(400, row([btn("Check the connection"), `<span class="pos">${icon("check")}</span><span class="small s">Working: Vault answers and its certificate is trusted.</span>`], { gap: 10 }))),
]), cols([
  item("LDAP or user name", password()),
  item("LDAP or user name, refused: the name stays, the password goes", password({ note: fail("Vault didn't accept this user name and password.") })),
  item("While it signs in", password({ hidden: 14, busy: true })),
], [
  item("Token", q({ title: "Sign in to HashiCorp Vault" }, addr, group("Token", field({ hidden: 26, caret: true, focus: true, eye: true }), "Kept only in your desktop's keyring. Sign out removes it and ends it at the server."), btns([sp, btn("Cancel"), btn("Sign in", { kind: "accent", key: "Enter" })]))),
  item("Token, once Vault said it is a root token", q({ title: "Sign in to HashiCorp Vault" }, addr, note("tri", "warn", "This is a root token. It can do everything. A token of your own is safer."), btns([sp, btn("Cancel", { focus: true }), btn("Use it")]))),
  item("The other failures, each in the same place in the dialog", `<div class="dialog" style="width:500px;padding:15px">${[
    "Vault doesn't know this token, or it has ended.",
    "Vault asks for a second factor, which Asya Connect can't give. Sign in with OIDC or a token.",
    "This computer doesn't trust the server's certificate. If your company has its own authority, choose its file under Server certificate.",
    "The certificate is for another name.", "The certificate expired on 2 December.",
    "Vault is sealed. Whoever runs it has to unseal it.",
    "The server sent us to another server, vault-2.example.internal. Use that address, or the load balancer's.",
    "vault.example.internal didn't answer within 15 seconds.",
    "There is no keyring on this desktop to keep the sign-in. It lasts until you close Asya Connect.",
  ].map((s, n) => note("tri", n === 8 ? "warn" : "neg", s, { style: n ? "margin-top:8px" : "" })).join("")}</div>`),
], ), cols([
  item("The browser way: refused", q({ title: "Finish signing in to HashiCorp Vault in your browser" }, fail("Your browser came back without a sign-in. The provider said: access_denied."), btns([sp, btn("Cancel"), btn("Open the browser again")]))),
  item("The browser way: another program has the port", q({ title: "Finish signing in to HashiCorp Vault in your browser" }, fail("Another program uses port 8250, which the sign-in needs. Close it and try again."), btns([sp, btn("Cancel"), btn("Try again", { kind: "accent" })]))),
], [
  item("The browser way: time ran out", q({ title: "Finish signing in to HashiCorp Vault in your browser" }, fail("Nobody signed in within 5 minutes."), btns([sp, btn("Cancel"), btn("Try again", { kind: "accent" })]))),
  item("After Sign out, when Vault could not be told", message("Signed out here. Vault didn't answer, so the token<br>stays valid there until 17:40.", [], { style: "box-shadow:none;padding-top:10px;padding-bottom:10px;width:500px;justify-content:space-between" })),
]));
