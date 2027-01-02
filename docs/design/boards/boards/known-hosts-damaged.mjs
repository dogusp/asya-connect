// Lines of Asya Connect's own known-hosts file that can't be read, and what Repair takes away.
import { body, btn, btns, note, question, small, sp, window } from "../kit/kit.mjs";

const bad = (n, why, text, first) => `<div style="padding:9px 14px 10px;${first ? "" : "border-top:1px solid var(--border)"}"><div class="small m">Line ${n} · ${why}</div><div class="m12 t cut" data-cut data-long style="margin-top:2px">${text}</div></div>`;

export default window({ over: question({ w: 600, title: "Your saved host keys are damaged", ic: "tri", icColor: "neg" },
  body("2 lines can't be read, and web-01 could be in them. Asya Connect stopped before sending anything."),
  `<div class="card" style="padding:0;margin:16px 0 14px">${bad(12, "it ends before its key", "bastion-01.example.internal ssh-ed", true)}${bad(31, "its key can't be read", "@revoked web-0?.example.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI?????Yw9fQ2mT7kXv4bNs8cLr1pHd0")}</div>`,
  note("tri", "warn", [`<div class="ui-strong">Repair forgets what these lines said</div>`, `<div class="ui s" style="margin-top:3px">A server saved in them counts as new again. A key that was withdrawn in them is no longer refused. So compare the fingerprint of every server you are asked about afterwards.</div>`]),
  small("The lines are kept beside the file, as known_hosts.damaged-1798884000. Nothing reads them there.", { style: "margin-top:12px" }),
  btns([btn("Copy the lines"), sp, btn("Repair", { kind: "neg" }), btn("Close", { kind: "accent", key: "Enter", focus: true })], { style: "margin-top:20px" })) });
