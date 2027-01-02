// I5: a vault that was damaged, is newer, is open elsewhere or can't be saved. In place of unlock.png.
import { btn, btns, cols, item, message, mono, row, sheet, sp, card } from "../kit/kit.mjs";
import { big } from "../kit/big.mjs";

const v = (title, color, text, ...acts) => big({ w: 540, title, ic: "lock", color }, text, ...acts);
const go = (t) => btn(t, { kind: "accent" });
export default sheet("When the vault has trouble", "In the place of the unlock dialog. Connections and open sessions are never affected.", cols([
  item("Recovered from its copy", v("Your vault was damaged and has been restored", "warn", "The copy from today, 10:12, was opened. Changes after that are lost: look at what you added last. The damaged file is kept.", btns([btn("Show the file"), sp, go("Go on")]))),
  item("Damaged, and no copy", v("Your vault can't be read", "neg", `The file is damaged, and so is its copy. If you have a backup, put it back at ${mono("~/.local/share/asya-connect/vault.asyc", "t nw")}. Your connections are not affected.`, btns([btn("Open folder"), sp, btn("Start a new vault…"), go("Go on without the vault")]))),
  item("Saved by a newer version", v("This vault was saved by a newer Asya Connect", "warn", "Update Asya Connect to open it. Nothing was changed.", btns([btn("About"), sp, go("Go on without the vault")]))),
  item("A message, once", message("What was kept about recent connections was damaged and<br>starts anew. Shared connections will ask again before they<br>use your computer.", [], { style: "box-shadow:none;width:540px;justify-content:space-between;padding-top:12px;padding-bottom:12px" })),
], [
  item("Open in another place", v("Your vault is open elsewhere", "warn", "Another Asya Connect of yours has it open, perhaps in another session.", btns([sp, go("Try again")]))),
  item("Changed on disk, when saving", v("The vault file was changed by something else", "neg", "Your last change isn't saved. A sync program may have put an older file there.", btns([btn("Save mine over it", { kind: "neg" }), sp, btn("Cancel", { focus: true }), go("Open what is there")]))),
  item("Save mine over it, when the two versions open with different passwords or keys: asked once more", v("The password and security keys of this version will count", "warn", "The two versions don't open with the same password or keys. Whatever opened this one will open the vault again: a password you changed or a security key you removed in the other version would count again. Change or remove it once more afterwards.", btns([btn("Save mine over it", { kind: "neg" }), sp, btn("Cancel", { focus: true })]))),
  item("Afterwards, in one message", message(`The other version of your vault is kept as<br>${mono("vault.asyc.kept-1798848000")}. It opens with the password and<br>the keys it had.`, ["<span>Show</span>"], { style: "box-shadow:none;width:540px;justify-content:space-between;padding-top:12px;padding-bottom:12px" })),
  item("Its folder is open to others", v("The vault's folder isn't private", "neg", "Others can write to the vault's folder. Make it yours alone.", card(row([`<span class="mono t grow">chmod 700 ~/.local/share/asya-connect</span>`, btn("Copy", { size: "sm" })]), { style: "margin-top:12px;padding:8px 8px 8px 15px" }), btns([sp, go("Try again")]))),
  item("Too little memory", v("Not enough memory to open the vault", "warn", "Opening the vault needs 256 MB of free memory; 140 MB are free. Close something and try again.", btns([sp, go("Try again")]))),
]));
