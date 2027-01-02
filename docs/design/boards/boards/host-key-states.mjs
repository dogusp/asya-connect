// Host keys: the other forms of the four screens.
import { body, btn, btns, cols, gap, item, message, mono, question, sessionCard, sheet, small, sp } from "../kit/kit.mjs";
import { closeRow, newKey, say, side, sides, typed } from "../kit/trust.mjs";

const q = (title, ...x) => question({ shadow: false, w: 560, title, ic: "tri", icColor: "neg" }, ...x);
const msg = (t, acts = []) => message(t, acts, { style: "box-shadow:none;max-width:560px;padding-top:10px;padding-bottom:10px" });
const print = "Hq81nZ5tVw3KbYc9Lm2RsXd7PfGj4QaUe6TiOo0Ck1c";
const fresh = (o) => newKey({ shadow: false, print, ...o });

export default sheet("Host keys: the other states", "The screens are host-key-new, host-key-changed, host-key-revoked and known-hosts-damaged.", cols([
  item("A new key of a jump host: the question names both", fresh({ name: "bastion-01", under: `<span class="t">On the way to web-01.</span> ` })),
  item("A new key, beside a certificate that does not hold", fresh({ name: "app-03", lines: say("tri", "warn", "It also showed a certificate, which expired on 2 December. It doesn't count, so the key itself has to be checked.") })),
  item("The other reasons, in the same place", `<div class="card" style="width:540px;padding:13px 15px 5px">${["The certificate was signed by an authority you don't trust for this server. It doesn't count, so the key itself has to be checked.", "The certificate is for app-3.example.internal, not for app-03.example.internal. It doesn't count, so the key itself has to be checked.", "The certificate isn't valid before 4 January. Is this computer's clock right?"].map((t) => say("tri", "warn", t)).join("")}</div>`),
  item("A new key that the server announced while its old one was verified", question({ shadow: false, w: 540, title: "web-01 has a new key", ic: "shieldAsk" }, body("It announced it on 3 January, when its old key was verified."), sides(side("New key", "m", `ED25519 · SHA256:${print}`, "Announced on 3 January 2027", true)), btns([sp, btn("Cancel", { focus: true }), btn("Use the new key", { kind: "accent" })]))),
  item("A new key after Repair", fresh({ name: "web-01", lines: say("info", "acc", "You repaired your saved host keys today. You may have known this server before, with another key.") })),
], [
  item("A changed key of a “localhost” behind a jump host", q("The host key of build-vm has changed", body("build-vm is “localhost” behind bastion-01, and another connection uses the name “localhost” too. This may be that other computer. Asya Connect stopped before sending anything."),
    sides(side("Saved key", "m", `ED25519 · SHA256:${print}`, "Saved for localhost on 2 December 2026", true), side("Offered now", "neg", "ED25519 · SHA256:Zb1rK8mQ0wPy5Hc7LdTn2Vf4sXg9JeUaO6iRtB3kYhM", "A different key")),
    small("If so, give build-vm a name of its own under Advanced, Look up its host key as."), closeRow(btn("Copy details"), btn("Edit connection")), typed("build-vm"))),
  item("The authority behind a certificate was withdrawn", q("The authority behind web-02 was withdrawn", body("The authority that signed web-02's certificate is listed as one never to trust again. Asya Connect stopped before sending anything."),
    sides(side("Authority", "neg", "ED25519 · SHA256:Xb7Rk2mVq9LwT4sNc1Yp6ZdHf8Ua3EoJg5iKtBvWx0S", "Example host authority", true), side("Listed in", "m", "~/.ssh/revoked_keys", "Line 1")), closeRow(btn("Copy details"), btn("Edit connection")))),
  item("The list of withdrawn keys can't be read", sessionCard({ w: 560, title: "The list of withdrawn keys can't be read", ic: "tri", icColor: "neg" }, body(`${mono("~/.ssh/revoked_keys")} isn't there. Without it web-02 can't be checked, so Asya Connect doesn't connect.`), btns([btn("Show log"), sp, btn("Edit connection"), btn("Try again", { kind: "accent", key: "Enter" })]))),
  item("Saved with a kind of key this version doesn't know: nothing is damaged, and Repair would not help", q("web-01's saved key can't be compared", body("It is of a kind this Asya Connect doesn't know, perhaps saved by a newer one. Asya Connect stopped before sending anything."),
    sides(side("Saved key", "m", "ssh-example-next", "Line 8 of your saved host keys", true), side("Offered now", "neg", `ED25519 · SHA256:${print}`, "Compare it with the one your administrator gave you")), closeRow(btn("Copy details")), typed("web-01"))),
]), cols([
  item("After Repair", msg("2 lines were taken out of your saved host keys.", ["<span>Show the file</span>"])),
  item("The file changed while it was shown: the new lines are shown", msg("Your saved host keys changed meanwhile. Look at the lines again.")),
], [
  item("Trusted, and not saved", msg("web-01's key wasn't saved: the disk is full. You will be asked again.")),
  item("Replaced, and not sure the disk has it", msg("web-02's key was replaced. If the power fails in the next few<br>seconds, the old one may count again.")),
]));
