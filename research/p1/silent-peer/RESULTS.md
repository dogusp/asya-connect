# N1: when does a connection end whose other side went silent?

**Not measured yet, and not built yet** (written 2027-01-02). Nine connections at once, with and without the
options of PORT.md 6.1. Then a filter drops what arrives (Windows Filtering Platform; the packet filter on
macOS), and the program first proves that it does.

```bash
./run.sh                            # the other side is within the program
./run.sh --peer=ADDRESS:PORT        # on another computer, where `silent-peer serve PORT` runs
./run.sh --limit=600                # wait longer than 300 s
```

It needs an administrator on Windows, and sudo on macOS. The filters go away with the program on Windows; on
macOS `sudo ./target/release/silent-peer cleanup` takes them away after a run that was killed.

The design wants 120 s. 110 to 190 s count as designed, because the systems look at their timers in steps.

| Seconds until the end | windows-2025 | windows-11-arm | macOS 26 | macOS 15, Intel |
| --- | --- | --- | --- | --- |
| as designed, idle | | | | |
| as designed, sends once | | | | |
| as designed, sends every second | | | | |
| keep-alive alone, idle | | | | |
| keep-alive alone, sends once | | | | |
| time for unanswered data alone, idle | | | | |
| time for unanswered data alone, sends once | | | | |
| no options, idle | | | | |
| no options, sends once | | | | |
