// connecting.png for a way through a jump host: a hop that is done is one line, and its host key and sign-in are named.
import { btn, btns, sessionCard, sp, steps } from "../kit/kit.mjs";
import { inPlace } from "../kit/connecting.mjs";

export default inPlace("ring", sessionCard({ title: "Connecting to db-primary" }, steps([
  ["ok", "Through bastion-01", "host key matches · signed in as deploy"],
  ["ok", "Reached db-primary.example.internal", "from bastion-01 · port 22"],
  ["ok", "Host key matches the saved one", "ED25519 SHA256:k3Hq0vR…T9tWc"],
  ["now", "Getting a signed certificate from HashiCorp Vault", "ssh-client-signer · role ops · valid 10 min"],
  ["next", "Open the shell"],
]), btns([sp, btn("Show log"), btn("Cancel")], { style: "margin-top:8px" })), '3 sessions<span class="m12" style="margin-left:16px">connecting…</span>');
