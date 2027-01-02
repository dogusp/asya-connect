// auth-failed.png with what the server said, folded.
import { body, btn, btns, gap, sessionCard, sp, steps } from "../kit/kit.mjs";
import { inPlace, says } from "../kit/connecting.mjs";

export default inPlace("failed", sessionCard({ title: "db-primary refused the sign-in", ic: "tri", icColor: "neg" },
  body("The server accepted the connection but not the certificate for the user postgres."), gap(14), steps([
    ["ok", "Through bastion-01", "host key matches · signed in as deploy"],
    ["ok", "Got a certificate from HashiCorp Vault", "for ops · valid 10 min"],
    ["bad", "Sign-in refused", "db-primary takes: a key or a certificate"],
  ]), gap(4), says("db-primary"), btns([sp, btn("Show log"), btn("Edit connection"), btn("Try again", { kind: "accent" })], { style: "margin-top:20px" })), "3 sessions");
