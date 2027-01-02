# S5: what agents make of session-bind

**Not measured yet, and not built yet** (written 2027-01-02). docs/SSH.md sections 5.3 and 13.

```bash
./run.sh openssh-own                       # an agent of its own with a made-up key
./run.sh gcr                               # the user's own, as the product finds it
./run.sh gpg-agent "$(gpgconf --list-dirs agent-ssh-socket)"
./run.sh 1password "$HOME/.1password/agent.sock"
```

It asks for the list, binds a made-up session and asks for the list again, twice: once with a signature that holds and
once with one of another session. It asks for no signature and says only how many keys there are. An agent that is
locked may ask the user to unlock it.

| Agent | A binding that holds | Another session's | The list after it |
| --- | --- | --- | --- |
| OpenSSH (Linux) | success | failure | the same |
| Apple's (launchd) | | | |
| OpenSSH for Windows, the service | | | |
| gpg-agent | | | |
| GNOME's (gcr-ssh-agent) | | | |
| KeePassXC (a client of OpenSSH's agent: ask that one) | | | |
| 1Password | | | |
| Pageant | | | |

The first line is what OpenSSH's source says; it is the control.

**What the answer decides.** `failure` of either kind is fine: the product goes on without the binding. An agent that
closes the connection, or lists nothing after it, is asked without: then `credentials::agent` connects anew and leaves
the binding out, and the agent is named in the guide.

The first run writes `Cargo.lock`: it is committed with the results.
