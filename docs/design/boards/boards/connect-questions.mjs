// B3: what is asked while connecting.
import { b, btn, btns, card, check, cols, field, gap, group, icon, item, mono, note, question, ring, row, sep, sheet, small, sp, two } from "../kit/kit.mjs";
import { side, sides } from "../kit/trust.mjs";

const q = (o, ...x) => question({ shadow: false, ...o }, ...x);
const P = (s) => `<div class="body s">${s}</div>`;
const server = (text) => `<div class="card m13 t" style="margin:14px 0 16px;white-space:pre-wrap">${text}</div>`;
/** The agent's question (docs/SSH.md 10.5): for what, and what else is known. */
const agent = (what, more) => q({ title: "web-01 wants to use your key", ic: "key", icColor: "warn" },
  P(`Someone on web-01 asks ${what}. If that isn't you, refuse.`),
  sides(side("Your key", "m", "ED25519 · SHA256:7fQx2cV4yLs9hWb0Kp6rTe1aJ3uN8dGiZoXmNq1LmZQ", "From your SSH agent", true), ...more),
  btns([small("Refused by itself in 30 seconds"), sp, btn("Refuse", { focus: true }), btn("Use it once")], { style: "margin-top:20px" }));
const signIn = (o) => q({ title: "Sign in to win-jump", ic: "user" },
  P("win-jump.example.internal, port 3389 · certificate checked"), gap(16),
  o.refused ? note("tri", "warn", "win-jump didn't accept this user name and password.") + gap(16) : "",
  two(group("User name", field({ v: "operator" })), group("Domain", field({ v: "EXAMPLE" }))), gap(16),
  group("Password", field({ hidden: o.refused ? 0 : 12, eye: true, focus: true, caret: true })), gap(16),
  o.keep ? check(true, "Keep it in my vault") + `<div style="margin:12px 0 0 26px">${group("Name", field({ v: "win-jump", mono: true }), "Only you get it. The Team share keeps just the name.")}</div>` : check(false, "Keep it in my vault"),
  btns([sp, btn("Cancel"), btn("Connect", { kind: "accent", key: "Enter" })]));

export default sheet("Questions while connecting", "In this order, each only when it applies. Cancel stops the connection; its tab stays, with Try again.", cols([
  item("A credential this server has not had before", q({ title: "Send team-deploy to web-02?", ic: "key" },
    P("You haven't used this credential with web-02.example.internal, port 22. Whoever runs that server will see its public key and can't copy the private one."),
    btns([sp, btn("Cancel", { focus: true }), btn("Send and connect", { kind: "accent" })]))),
  item("Password, kept in the vault", signIn({ keep: true })),
  item("Password, refused", signIn({ refused: true })),
  item("The SSH agent is asked: to sign in on a server whose key you have saved", agent(`to sign in as ${b("root")} on a server with this key`, [side("Server", "m", "SHA256:Hq81nZ5tVw3KbYc9Lm2RsXd7PfGj4QaUe6TiOo0Ck1c", "You saved this key for db-primary.example.internal")])),
  item("To sign in, and it isn't known where", agent(`to sign in as ${b("root")} somewhere. web-01 doesn't say where`, [])),
], [
  item("The SSH agent is asked to sign a file", agent(`to sign a file (${b("git")})`, [])),
  item("Asked for something else", agent("to sign something Asya Connect doesn't know", [])),
  item("The server asks (keyboard-interactive)", q({ title: "web-01 asks you something", ic: "info" },
    small("This text comes from the server."), server("Two-factor sign-in for deploy.\nEnter the code from your app, or press 1 for a push."),
    group("Verification code:", field({ focus: true, caret: true, hidden: 4 })),
    btns([sp, btn("Cancel"), btn("Answer", { kind: "accent", key: "Enter" })]))),
  item("The key's passphrase, after a wrong one", q({ title: "Unlock your key", ic: "key" },
    P(`web-01 signs in with ${mono("~/.ssh/id_ed25519")}, which has a passphrase.`), gap(16),
    group("Passphrase", field({ eye: true, err: true, focus: false, caret: true }), "", { err: "This passphrase doesn't open the key." }), gap(16),
    check(false, "Keep it in my vault"),
    btns([sp, btn("Cancel"), btn("Unlock and connect", { kind: "accent", key: "Enter" })]))),
  item("The vault is locked", `<div class="dialog" style="width:440px;padding:31px"><span class="circle" style="width:44px;height:44px">${icon("lock", { size: 20 })}</span><div class="title-l" style="margin:16px 0 14px">The vault is locked</div>${P("web-01 signs in with team-deploy, which is in your vault.")}<div style="height:14px"></div>${group("Vault password", field({ ph: "Vault password", focus: true }))}${btns([btn("Change the lock settings", { kind: "plain flush" }), sp, btn("Unlock", { kind: "accent", key: "Enter" })], { style: "margin-top:16px" })}${sep(18)}${btn("Use the security key", { icon: "usbkey", style: "width:100%" })}</div>`),
  item("Signed out of HashiCorp Vault", q({ title: "Sign in to HashiCorp Vault first", ic: "lock" },
    P("web-01 takes its certificate from vault.example.internal. Your sign-in there has ended."),
    btns([sp, btn("Cancel"), btn("Sign in", { kind: "accent" })]))),
  item("While it waits for the server's answer", q({ title: "web-01 asks you something", ic: "info" },
    row([ring(), '<span class="ui s">web-01 is checking your answer…</span>'], { gap: 10 }), btns([sp, btn("Cancel"), btn("Answer", { off: true, busy: true })]))),
]));
