# S10: what the systems ask about the network

**Not measured yet, and not built yet** (written 2027-01-02). docs/SSH.md sections 10.7 and 13. Windows and macOS.

```bash
./run.sh loopback
./run.sh everyone                     # only in a network of one's own; it takes no data
./run.sh connect 192.0.2.10:22        # a computer in the same network
```

Somebody sits at the computer and writes down whether the system asked, when, with which name and which words, and
what happens after "no". The program's own lines say whether anybody came and what the error was. Afterwards what was
answered is taken back: Windows' firewall, "Allowed apps", `listen-prompts`; macOS, System Settings, Privacy and
Security, Local Network, and Network, Firewall, Options.

| | asked? | when | name and words | after "no" |
| --- | --- | --- | --- | --- |
| Windows, loopback | expected: no | | | |
| Windows, everyone, as administrator | | | | |
| Windows, everyone, ordinary user | | | | |
| macOS, loopback | expected: no | | | |
| macOS, everyone, firewall off | | | | |
| macOS, everyone, firewall on | | | | |
| macOS 15 or later, connect | | | | |

The very names are seen with the packages (`asya-connect.exe`, Asya Connect): once more there, with one local tunnel for
everyone and one connection in the local network.

**What the answer decides.** Only words: the hint in the tunnel's row and the card of a connection that macOS blocked
(the error's number, so that it says "macOS doesn't let Asya Connect into your network yet" and not "no answer").
