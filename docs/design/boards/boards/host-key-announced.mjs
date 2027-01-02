// A new key that the server announced while its old one was verified (docs/SSH.md 4.4): the mild one of the host key's
// questions. No red, and no name to type.
import { body, btn, btns, question, small, sp, window } from "../kit/kit.mjs";
import { side, sides } from "../kit/trust.mjs";

export default window({ over: question({ w: 560, title: "web-01 has a new key", ic: "shieldAsk" },
  body("It announced it on 3 January, when its old key was verified."),
  sides(side("New key", "m", "ED25519 · SHA256:Hq81nZ5tVw3KbYc9Lm2RsXd7PfGj4QaUe6TiOo0Ck1c", "Announced on 3 January 2027", true)),
  small("The old key stays saved beside it. Settings › Security › Allowed on this computer can forget it."),
  btns([sp, btn("Cancel", { focus: true }), btn("Use the new key", { kind: "accent" })])) });
