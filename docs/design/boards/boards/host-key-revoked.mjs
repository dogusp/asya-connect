// A key that is listed as withdrawn: as host-key-changed.png, without a way on.
import { body, btn, question, small, window } from "../kit/kit.mjs";
import { closeRow, side, sides } from "../kit/trust.mjs";

export default window({ treeSel: "web-02", over: question({ w: 580, title: "web-02's key was withdrawn", ic: "tri", icColor: "neg" },
  body("It is listed as a key never to trust again, as one is when it was stolen. Whoever answers may not be web-02. Asya Connect stopped before sending anything."),
  sides(side("Offered now", "neg", "ED25519 · SHA256:7fQx2cV4yLs9hWb0Kp6rTe1aJ3uN8dGiZoXmNq1LmZQ", "The key you saved on 2 December 2026", true), side("Listed in", "m", "~/.ssh/revoked_keys", "Line 3 · set in the connection, on Advanced")),
  small("There is no way to connect with this key. Ask whoever runs web-02 to give the server a new one."), closeRow(btn("Copy details"), btn("Edit connection"))) });
