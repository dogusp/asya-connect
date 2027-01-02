# S4: russh at the edges

**Not measured yet, and not built yet** (written 2027-01-02). docs/SSH.md sections 2.1, 5.3, 7.3 and 13.

```bash
./run.sh      # Linux, macOS, and Windows in Git's bash; about a minute, no port, no server to start
```

Seven questions, one line each. `STILL WAITS` is a fault of russh's that the product has to end itself, `OTHER
BYTES` one that would break the check of a certificate's signature.

| Question | What the product expects | Measured with 0.67.1 |
| --- | --- | --- |
| Message 60 after a password | nothing comes back, and the next attempt works | |
| A prompt that is not UTF-8 | the connection ends | |
| OpenSSH 7.4's two known lists | `Some(Some(Sha512))` for the first, `Some(None)` for the second | |
| A write without window, and the channel closes | the write ends with an error | |
| Half closes, from both sides | everything after one side's end still arrives | |
| Small pieces into a channel nobody reads | the other channel goes on | |
| A host certificate's bytes, eight of them | the same | |

**What the answer decides.** A wrong one goes upstream first.

- Message 60: if the next attempt works, the limit of 60 s can be shorter for passwords; if nothing works after it,
  the connection is given up at once when that limit is over.
- A prompt that is not UTF-8: if it ends the connection without a word, the words for it go into section 11.
- The lists: `Sha1Only` from a server that calls itself `OpenSSH_7.4` is taken for `Unknown` (5.3), or that rule goes.
  Which of the two a real 7.4 sends is seen in the live tests (`tools/live/ssh`, server `7.4`).
- The write: if it still waits, `Pumped` keeps its own end for it; otherwise that can go.
- Small pieces: if the other channel stands still, `channel_buffer_size` is no protection, and the reading task takes
  such pieces and joins them itself.
- Certificates: if the bytes differ, `check_server_key` can't be used for `SshEvent::HostKey`, and the blob has to come
  from `agent_session_binding`.

The first run writes `Cargo.lock`: it is committed with the results.
