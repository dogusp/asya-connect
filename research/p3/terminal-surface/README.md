# S7: the terminal under load, and for a screen reader

**Not measured yet** (written 2027-01-02). docs/SSH.md sections 8.1, 8.2 and 13. It measures the product itself, so it
comes after the window runs: this computer's own screen, a release build, the server `current` of `tools/live/ssh`.

1. Start Asya Connect with made-up data in folders of its own (the `testing` skill) and with
   `QSG_RENDER_TIMING=1 QT_FORCE_STDERR_LOGGING=1 QT_LOGGING_RULES='qt.scenegraph.time.renderloop=true'`, which makes Qt say how long each frame
   took; its output goes into `results/raw/`, which git does not take.
2. Bring `far_side.sh` to the server with Asya Connect's own Files, and run it there with `bash far_side.sh …`.
3. Meanwhile, on this computer: `python3 processor_time.py PID 10`.

| At 240 × 67 | Linux, Wayland | Linux, X11 | Windows | macOS |
| --- | --- | --- | --- | --- |
| `flood`: frames a second while it runs | | | | |
| `flood`: Ctrl+C to the prompt (250 ms at most) | | | | |
| `flood`: processor, program and session | | | | |
| `flood`: another tab can be used meanwhile | | | | |
| `file`: 100 MB | | | | |
| `colours`: 100 MB | | | | |
| `vim`, a file of 10,000 lines, Ctrl+F held down: frames a second | | | | |
| `vim`, nothing pressed for 10 s: processor (0) | | | | |

The same once with the window over a whole 4K screen. On Windows the processor time is Task Manager's ("Details").

With a screen reader (Orca, NVDA, VoiceOver), each once:

| | Orca | NVDA | VoiceOver |
| --- | --- | --- | --- |
| The terminal says what it is and the connection's name | | | |
| What is typed is read, a password at `sudo` is not | | | |
| The answer of `ls` is read once | | | |
| The screen can be read line by line | | | |
| `flood` doesn't make it speak without end, and Ctrl+C silences it | | | |

**What the answer decides.**

- Under 30 frames a second, or the prompt later than 250 ms: fewer frames while much comes (8.1), then smaller queues
  between session and window.
- The program over one whole core: what is drawn anew is looked at first (rows that did not change).
- A screen reader that reads nothing or everything: 8.2's "at most once a second" is changed, and the role.
