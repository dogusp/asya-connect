# S6: signing with an SSH key on a security key

**Not measured yet, and not built yet** (written 2027-01-02). docs/SSH.md sections 5.3 and 13. For the owner: it needs a
security key and hands.

```bash
./run.sh      # about ten touches
```

There is no program of its own here: `crates/fido/tests/live.rs` already signs with such a key by the product's own code
and checks the signature with the public key. This makes the keys with OpenSSH, of both kinds and with and without
`verify-required`, and runs that test for each. The message is no text, as Windows wants one in JSON from web pages.

| | Linux | macOS | Windows (`webauthn.dll`) |
| --- | --- | --- | --- |
| `ed25519-sk` | | | |
| `ed25519-sk`, `verify-required` | | | |
| `ecdsa-sk` | | | |
| `ecdsa-sk`, `verify-required` | | | |

Apple's `ssh-keygen` has no support for security keys: the key files are made on Linux, or with Homebrew's OpenSSH.

**What the answer decides.** Where Windows refuses the message or the application `ssh:`, security keys work there only
through an agent, and the text of H1 says so. A signature that is made and doesn't hold is a fault of ours. That a
server takes it is seen in the live tests, on `current` of `tools/live/ssh`.
