// editor-advanced.png with the product's name, the time after which a silent server counts as lost (docs/SSH.md 7.5)
// and the switch for older host keys (4.3).
import { btn, editor, field, group, head, hint, note, toggle, two, window } from "../kit/kit.mjs";

export default window({ treeSel: "web-02", over: editor({ proto: "ssh", page: "Advanced", crumb: "Team › Production › Web", saved: "Saved as web-02.toml in the Team share.", head: head("Advanced", "For special cases. An import from ~/.ssh/config fills these in.") }, [
  group("Proxy command", field({ mono: true, v: "nc -X connect -x<br>proxy.example.internal:3128 %h %p" }), "Runs without a shell; %h and %p become the host and port."),
  group("Look up its host key as", field({ ph: "web-02.example.internal, its host" }), "That name's saved key then vouches for this server."),
  group("Known-hosts files it reads", [field({ mono: true, ph: "~/.ssh/known_hosts ~/.ssh/known_hosts2", style: "margin-bottom:6px" }), field({ mono: true, ph: "/etc/ssh/ssh_known_hosts …" })], "Empty: as OpenSSH. Only read: keys you trust go into Asya Connect's own file."),
  group("Revoked keys", field({ ph: "None" }), "Keys never to trust. Set but missing: nothing connects."),
], [
  note("tri", "warn", ['<div class="ui-strong">Off until you allow it on this computer</div><div class="ui s" style="margin-top:6px">These settings from the Team share act on your computer:</div><div class="ui" style="margin:4px 0 11px;padding-left:16px"><div style="display:list-item">Runs the proxy command</div><div style="display:list-item">Forwards your SSH agent <span class="m">(Tunnels)</span></div></div>', btn("Allow on this computer"), hint("Asked again whenever one of them changes.")]),
  `<div>${two(group("Keep-alive every", field({ v: "30", suf: "seconds" })), group("Give up after", field({ v: "3", suf: "missed" })))}${hint("No answer: shown as lost after about 90 seconds.")}</div>`,
  toggle(false, "Accept older host keys (ssh-rsa)", "They can be forged. For old devices only."),
  group("Settings this version does not know", field({ ro: true, mono: true, v: "ssh.compression<br>ssh.request_tty" }), "Kept in the file unchanged, for a newer Asya Connect."),
]) });
