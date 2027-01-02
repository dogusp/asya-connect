// The approved host-key-changed.png with the product's name; nothing else is changed.
import { body, btn, question, small, window } from "../kit/kit.mjs";
import { closeRow, side, sides, typed } from "../kit/trust.mjs";

export default window({ over: question({ w: 580, title: "The host key of web-02 has changed", ic: "tri", icColor: "neg" },
  body("Someone may be intercepting the connection, or the server was reinstalled. Asya Connect stopped before sending anything."),
  sides(side("Saved key", "m", "ED25519 · SHA256:7fQx2cV4yLs9hWb0Kp6rTe1aJ3uN8dGiZoXmNq1LmZQ", "Saved on 2 December 2026 after you checked it", true), side("Offered now", "neg", "ECDSA · SHA256:Zb1rK8mQ0wPy5Hc7LdTn2Vf4sXg9JeUaO6iRtB3kYhM", "A different key and a different key type")),
  small("Ask whoever runs web-02 before you replace the saved key."), closeRow(btn("Copy details")), typed("web-02")) });
